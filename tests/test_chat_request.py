"""The chat card's helper (chat_request.py), served by the real inlined front in front of the real relay.

Run: uv run --with cryptography==50.0.2 python -m unittest tests.test_chat_request -v
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import client  # noqa: E402
import server  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def inlined_front() -> str:
    """Exactly what a box runs: the block in the compose file."""
    text = (ROOT / "runtipi/docker-compose.yml").read_text()
    block = re.search(r"# BEGIN MCP FRONT[^\n]*\n\s*- \|\n(.*?)\n\s*# END MCP FRONT", text, re.S).group(1)
    return textwrap.dedent(block)


def seal(public: bytes, info: str, value: str) -> str:
    suite, _, _, X25519PublicKey = client._crypto()
    return client.b64u(suite.encrypt(value.encode(), X25519PublicKey.from_public_bytes(public), info=info.encode()))


class ChatRequest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="sd-chat-"))
        (self.tmp / "data").mkdir()
        engine_port, self.port = free_port(), free_port()
        self.engine = server.Server(server.Config.from_env({
            "SECRET_DROP_DATA_DIR": str(self.tmp / "data"), "SECRET_DROP_BIND": "127.0.0.1", "SECRET_DROP_PORT": str(engine_port)}))
        threading.Thread(target=self.engine.serve_forever, daemon=True).start()
        (self.tmp / "front.py").write_text(inlined_front())
        self.front = subprocess.Popen([sys.executable, str(self.tmp / "front.py")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={
            "PATH": os.environ.get("PATH", ""), "WIZARD_APP": "secret-drop", "FRONT_PORT": str(self.port),
            "UPSTREAM_HOST": "127.0.0.1", "UPSTREAM_PORT": str(engine_port)})
        self.relay = f"http://127.0.0.1:{self.port}"
        for _ in range(100):
            try:
                urllib.request.urlopen(self.relay + "/health", timeout=2).read()
                break
            except OSError:
                time.sleep(0.05)
        # What the agent does once: fetch both scripts from the app, make its key.
        for path, name in (("/client.py", "secret_drop_client.py"), ("/chat_request.py", "chat_request.py")):
            (self.tmp / name).write_bytes(urllib.request.urlopen(self.relay + path, timeout=5).read())
        self.key = self.tmp / "agent.key"
        self.public = client.unb64u(client.keygen(self.key)["public_key"])
        # What the Agent Service does.
        code, self.made = client.call(self.relay, "POST", "/api/v1/requests", {
            "key": "DUMMY_API_KEY", "label": "Dummy key", "requester": "Scout", "public_key": client.b64u(self.public)})
        self.assertEqual(code, 201)

    def tearDown(self) -> None:
        self.front.kill()
        self.front.wait()
        self.engine.shutdown()
        self.engine.server_close()

    def accept(self, sealed: str | None = None, key: str = "DUMMY_API_KEY", relays: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
        rid = self.made["request_id"]
        sealed = sealed or seal(self.public, f"wizard-secret-drop/v1/pickup|{rid}", self.made["pickup_secret"])
        args = [a for r in (*relays, self.relay) for a in ("--relay", r)]
        return subprocess.run([sys.executable, str(self.tmp / "chat_request.py"), *args, "--request-id", rid, "--key", key, f"--sealed={sealed}",
                               "--key-file", str(self.key), "--state", str(self.tmp / "r.json")], capture_output=True, text=True)

    def run_client(self, *args: str) -> dict:
        out = subprocess.run([sys.executable, str(self.tmp / "secret_drop_client.py"), *args], capture_output=True, text=True, check=True)
        return json.loads(out.stdout)

    def test_served_script_is_this_file(self):
        self.assertEqual((self.tmp / "chat_request.py").read_bytes(), (ROOT / "chat_request.py").read_bytes())
        head = urllib.request.urlopen(urllib.request.Request(self.relay + "/chat_request.py", method="HEAD"), timeout=5)
        self.assertEqual((head.status, head.read()), (200, b""))
        with self.assertRaises(urllib.error.HTTPError) as post:
            urllib.request.urlopen(urllib.request.Request(self.relay + "/chat_request.py", data=b"{}", method="POST"), timeout=5)
        self.assertEqual(post.exception.code, 404)

    def test_served_skill_is_this_version(self):
        served = urllib.request.urlopen(self.relay + "/SKILL.md", timeout=5).read()
        self.assertEqual(served, (ROOT / "SKILL.md").read_bytes())
        self.assertIn(b'FILES["/SKILL.md"]', (ROOT / "runtipi" / "docker-compose.yml").read_bytes())

    def test_sealed_request_is_picked_up_with_the_existing_client(self):
        done = self.accept(relays=(f"http://127.0.0.1:{free_port()}",))  # an address that is not reachable from here
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn(self.made["pickup_secret"], done.stdout + done.stderr)
        state = self.tmp / "r.json"
        self.assertEqual(state.stat().st_mode & 0o077, 0)
        self.assertEqual(self.run_client("status", "--state", str(state))["status"], "pending")
        # The person's side: sealed to the agent's key, sent with the capability only the Service holds.
        blob = client.unb64u(seal(self.public, self.made["info"], "dummy-value-123"))
        request = urllib.request.Request(self.relay + "/api/submit", method="POST", data=json.dumps({
            "version": 1, "suite": client.SUITE, "enc": client.b64u(blob[:32]), "ct": client.b64u(blob[32:])}).encode(), headers={
            "Content-Type": "application/json", "Origin": self.relay, "X-Secret-Drop-Capability": self.made["request_url"].partition("#c=")[2]})
        self.assertEqual(urllib.request.urlopen(request, timeout=5).status, 200)
        out = self.run_client("pickup", "--state", str(state), "--write-env", str(self.tmp / ".env"))
        self.assertEqual(out["value_sha256_prefix"], hashlib.sha256(b"dummy-value-123").hexdigest()[:12])
        self.assertEqual((self.tmp / ".env").read_text(), "DUMMY_API_KEY='dummy-value-123'\n")

    def test_a_block_that_starts_with_a_dash(self):
        info = f"wizard-secret-drop/v1/pickup|{self.made['request_id']}"
        sealed = next(s for s in iter(lambda: seal(self.public, info, self.made["pickup_secret"]), None) if s.startswith("-"))
        self.assertEqual(self.accept(sealed=sealed).returncode, 0)

    def test_a_block_for_another_request_or_a_wrong_name_is_refused(self):
        wrong = seal(self.public, "wizard-secret-drop/v1/pickup|" + "0" * 64, self.made["pickup_secret"])
        for done in (self.accept(sealed=wrong), self.accept(sealed="AAAA"), self.accept(key="OTHER_API_KEY")):
            self.assertEqual(done.returncode, 2)
            self.assertFalse((self.tmp / "r.json").exists())


if __name__ == "__main__":
    unittest.main()
