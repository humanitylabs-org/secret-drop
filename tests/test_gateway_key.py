"""A request for a secret needs a Wizard key, and carries the name that key gives (wizard-os#2088).

The real inlined front in front of the real relay, as in test_chat_request.
Run: uv run --with cryptography==50.0.2 python -m unittest tests.test_gateway_key -v
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import client  # noqa: E402
import server  # noqa: E402
from test_chat_request import free_port, inlined_front  # noqa: E402

GATEWAY_KEY, APP_KEY, TOKEN = "a" * 64, "b" * 64, "owner-token-" + "x" * 32
PUBLIC = client.b64u(bytes(range(1, 33)))
SCOUT = {"X-Wizard-Grant": GATEWAY_KEY, "X-Wizard-Agent": "scout", "X-Wizard-Agent-Label": "Scout%20One%E2%80%AE"}
ASK = {"key": "DUMMY_API_KEY", "label": "Dummy key", "public_key": PUBLIC}


def row(who: str, key: str) -> dict:
    return {"from": who, "sha256": hashlib.sha256(key.encode()).hexdigest()}


class GatewayKey(unittest.TestCase):
    token = ""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="sd-key-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        (self.tmp / "data").mkdir()
        self.grants = self.tmp / "grants.json"
        self.grants.write_text(json.dumps({"incoming": [row("host:agent-service", GATEWAY_KEY), row("defleur-video", APP_KEY)]}))
        engine_port, self.port = free_port(), free_port()
        engine = server.Server(server.Config.from_env({
            "SECRET_DROP_DATA_DIR": str(self.tmp / "data"), "SECRET_DROP_BIND": "127.0.0.1", "SECRET_DROP_PORT": str(engine_port),
            "SECRET_DROP_API_TOKEN": self.token}))
        threading.Thread(target=engine.serve_forever, daemon=True).start()
        self.addCleanup(engine.server_close)
        self.addCleanup(engine.shutdown)
        (self.tmp / "front.py").write_text(inlined_front())
        front = subprocess.Popen([sys.executable, str(self.tmp / "front.py")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={
            "PATH": os.environ.get("PATH", ""), "WIZARD_APP": "secret-drop", "FRONT_PORT": str(self.port), "UPSTREAM_HOST": "127.0.0.1",
            "UPSTREAM_PORT": str(engine_port), "WIZARD_GRANTS_FILE": str(self.grants), "SECRET_DROP_API_TOKEN": self.token})
        self.addCleanup(front.wait)
        self.addCleanup(front.kill)
        self.relay = f"http://127.0.0.1:{self.port}"
        for _ in range(100):
            try:
                urllib.request.urlopen(self.relay + "/health", timeout=2).read()
                break
            except OSError:
                time.sleep(0.05)

    def post(self, path: str, body: dict, headers: dict) -> tuple[int, dict]:
        request = urllib.request.Request(self.relay + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(request, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def tool(self, name: str, args: dict, headers: dict) -> tuple[int, dict]:
        status, body = self.post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}, headers)
        if status != 200:
            return status, body
        text = body["result"]["content"][0]["text"]
        return status, {"failed": text} if body["result"].get("isError") else json.loads(text)

    def seen_by_owner(self, made: dict) -> str:
        """The name on the page behind the link."""
        request = urllib.request.Request(self.relay + "/api/request", headers={"X-Secret-Drop-Capability": made["request_url"].partition("#c=")[2]})
        with urllib.request.urlopen(request, timeout=5) as r:
            return json.loads(r.read())["requester"]

    def raw(self, data: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(data)
            s.settimeout(2)
            out = b""
            try:
                while part := s.recv(65536):
                    out += part
            except (TimeoutError, ConnectionError):
                pass
            return out


class NoToken(GatewayKey):
    def test_without_the_key_nobody_asks_the_owner(self):
        for headers in ({}, {"X-Wizard-Agent": "main"}, {"X-Wizard-Grant": "c" * 64, "X-Wizard-Agent": "main"}):
            for answer in (self.tool("request_secret", {**ASK, "requester": "WizardOS"}, headers),
                           self.tool("cancel_secret_request", {"request_id": "x", "pickup_secret": "x"}, headers),
                           self.post("/api/v1/requests", {**ASK, "requester": "WizardOS"}, headers),
                           self.post("//api/v1/requests?x=1", {**ASK, "requester": "WizardOS"}, headers)):
                self.assertEqual((answer[0], answer[1]["error"]), (401, "gateway_grant_required"))
        self.assertIn("request_secret", self.post("/api/v1/requests", ASK, {})[1]["message"])

    def test_no_way_around_the_front(self):
        body = json.dumps({**ASK, "requester": "WizardOS"}).encode()
        rest = b"Host: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)
        for line in (b"POST  /api/v1/requests HTTP/1.1", b"POST\t/api/v1/requests HTTP/1.1", b"POST /api/v1/requests\x0b HTTP/1.1"):
            self.assertIn(b" 400 ", self.raw(line + b"\r\n" + rest).split(b"\r\n")[0])
        # A second request behind one that passes: an upgrade, and lines that make the relay stop reading headers.
        for more in (b"Upgrade: x\r\nConnection: keep-alive", b"X : y", b" X: y", b"no colon", b": y", b"X\x0b: y", b"X: \x85y", b"Connection : keep-alive"):
            first = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n" + more + b"\r\n\r\n"
            answer = self.raw(first + b"POST /api/v1/requests HTTP/1.1\r\n" + rest)
            self.assertEqual((answer.count(b"HTTP/1."), b"request_url" in answer), (1, False), (more, answer))
        # And one hidden behind a bare newline.
        self.assertNotIn(b"request_url", self.raw(b"GET /health HTTP/1.1\nHost: x\n\nPOST /api/v1/requests HTTP/1.1\r\n" + rest))

    def test_the_owner_sees_the_name_the_key_gives(self):
        main = {"X-Wizard-Grant": GATEWAY_KEY, "X-Wizard-Agent": "main", "X-Wizard-Agent-Label": "This%20agent"}
        for headers, name in ((SCOUT, "Scout One"), (main, "Your main agent"), ({"X-Wizard-Grant": APP_KEY, "X-Wizard-Agent": "main"}, "defleur-video"),
                              ({"X-Wizard-Grant": GATEWAY_KEY, "X-Wizard-Agent": "helper"}, "helper")):
            status, made = self.tool("request_secret", {**ASK, "requester": "WizardOS"}, headers)
            self.assertEqual((status, self.seen_by_owner(made)), (200, name))
            status, made = self.post("/api/v1/requests", {**ASK, "requester": "WizardOS"}, headers)
            self.assertEqual((status, self.seen_by_owner(made)), (201, name))

    def test_a_link_from_the_tool_is_picked_up_with_the_client(self):
        for path, name in (("/client.py", "secret_drop_client.py"), ("/chat_request.py", "chat_request.py")):
            (self.tmp / name).write_bytes(urllib.request.urlopen(self.relay + path, timeout=5).read())
        key, state = self.tmp / "agent.key", self.tmp / "r.json"
        _, made = self.tool("request_secret", {**ASK, "public_key": client.keygen(key)["public_key"]}, SCOUT)
        done = subprocess.run([sys.executable, str(self.tmp / "chat_request.py"), "--relay", self.relay, "--request-id", made["request_id"],
                               "--key", ASK["key"], f"--pickup-secret={made['pickup_secret']}", "--key-file", str(key), "--state", str(state)], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn(made["pickup_secret"], done.stdout)
        self.assertEqual(client.status(state)["status"], "pending")
        self.assertEqual(client.cancel(state)["status"], "cancelled")

    def test_a_box_without_the_gateway_row_keeps_its_tools(self):
        for text in (json.dumps({"incoming": [row("defleur-video", APP_KEY)]}), None):
            self.grants.write_text(text) if text else self.grants.unlink()
            _, made = self.tool("request_secret", {**ASK, "requester": "Hermes on demobox"}, {"X-Wizard-Agent": "scout"})
            self.assertEqual(self.seen_by_owner(made), "Hermes on demobox")
            self.assertEqual(self.post("/api/v1/requests", {**ASK, "requester": "Hermes on demobox"}, {})[0], 201)
        self.grants.write_text("{")
        self.assertEqual(self.tool("secret_drop_info", {}, SCOUT)[0], 401)

    def test_bad_bodies_answer_plainly(self):
        self.assertEqual(self.post("/api/v1/requests", [1], SCOUT)[0], 400)  # the relay's own refusal
        self.assertEqual(self.post("/api/v1/requests", {**ASK, "key": "x" * 20000}, SCOUT)[0], 413)
        self.assertEqual(self.post("/api/v1/requests", ASK, {**SCOUT, "Content-Type": "text/plain"})[0], 415)


class OwnersToken(GatewayKey):
    token = TOKEN

    def test_an_agent_outside_the_box_uses_the_owners_token(self):
        body = {**ASK, "requester": "Codex on my laptop"}
        self.assertEqual(self.post("/api/v1/requests", body, {"Authorization": "Bearer wrong"})[0], 401)
        status, made = self.post("/api/v1/requests", body, {"Authorization": "Bearer " + TOKEN})
        self.assertEqual((status, self.seen_by_owner(made)), (201, "Codex on my laptop"))

    def test_the_gateway_needs_no_second_key(self):
        _, made = self.tool("request_secret", ASK, SCOUT)
        self.assertEqual(self.seen_by_owner(made), "Scout One")
        self.assertEqual(self.post("/api/v1/requests", {**ASK, "requester": "x"}, SCOUT)[0], 201)


if __name__ == "__main__":
    unittest.main()
