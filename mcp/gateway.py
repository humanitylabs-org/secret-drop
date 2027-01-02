"""Who is calling this app's agent tools (wizard-os spec/PERMISSIONS.md layer 2, wizard-os#2088).

The same file, byte for byte, in transcriber and secret-drop (mcp/gateway.py) and wizard-voice-service
(voice_mcp/gateway.py): copy it to all three after a change. Same rules as `Grants` in wizard-mail app/agent_levels.py.

The name of a caller comes from a key, never from what it says about itself:
- The Agent Service gateway shows its key (`X-Wizard-Grant`, hashed in this app's grants file as
  `from: host:agent-service`). Only with that key is the agent in `X-Wizard-Agent` believed.
- An app the owner connected shows its own grant (`from: <app id>`).
- Anything else is refused once the gateway's row is in the file. A box whose App Manager has not written that row yet
  keeps its tools.
"""
import hashlib
import hmac
import json
import os
import re
import stat
import urllib.parse

GATEWAY = "host:agent-service"  # outside the app-id namespace: no app's grant can produce this row
GRANTS_FILE = os.environ.get("WIZARD_GRANTS_FILE") or "/wizard/grants.json"
KEY_REFUSED = "gateway_grant_required"
KEY_MESSAGE = "Agents reach this app through the Wizard gateway (mcp__wizard__...), not directly."
MAX_GRANTS_FILE = 256 * 1024
APP_ID = re.compile(r"[a-z0-9][a-z0-9-]{1,40}")
AGENT_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
KEY = re.compile(r"[A-Za-z0-9_.~+/=-]{16,512}")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
# Control characters, and the ones that turn the direction of text around.
UNPRINTABLE = re.compile("[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
MAIN_NAMES = ("", "main", "hermes")
NO_LABEL = "This agent"  # what the gateway sends for an agent without a label


class Refused(Exception):
    def __init__(self, status, code, message):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


def grant_rows(path):
    """{sha256: from} of the grants file; {} without a file; None when the file can't be trusted."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    except OSError:
        return None
    if not stat.S_ISREG(os.fstat(fd).st_mode):  # also a folder, which Docker makes for a missing mounted file
        os.close(fd)
        return None
    with os.fdopen(fd, "rb") as f:
        raw = f.read(MAX_GRANTS_FILE + 1)
    try:
        if len(raw) > MAX_GRANTS_FILE:
            return None
        return {r["sha256"]: r["from"] for r in json.loads(raw).get("incoming", [])
                if isinstance(r, dict) and SHA256_HEX.fullmatch(str(r.get("sha256")))
                and (r.get("from") == GATEWAY or APP_ID.fullmatch(str(r.get("from"))))}
    except (ValueError, TypeError, AttributeError, RecursionError):
        return None


def caller_name(headers, path=None):
    """The name the owner knows this caller by; None on a box without the gateway's row, where nobody can be told
    apart. Raises Refused. `headers` has lowercase names (or ignores case). The file is read for every call, so a new
    or withdrawn key counts at once."""
    rows, token, who = grant_rows(path or GRANTS_FILE), headers.get("x-wizard-grant") or "", None
    if KEY.fullmatch(token):
        digest = hashlib.sha256(token.encode()).hexdigest()
        for want, owner in (rows or {}).items():
            if hmac.compare_digest(want, digest):
                who = owner
    if who is None:
        if rows is None or GATEWAY in rows.values():
            raise Refused(401, KEY_REFUSED, KEY_MESSAGE)
        return None
    if who != GATEWAY:
        return who
    agent = (headers.get("x-wizard-agent") or "").strip().lower()
    if agent and not AGENT_ID.fullmatch(agent):
        raise Refused(400, "invalid_agent", "Invalid agent name.")
    label = UNPRINTABLE.sub(" ", urllib.parse.unquote(headers.get("x-wizard-agent-label") or ""))
    label = " ".join(label.split())[:60].strip()
    if label and label != NO_LABEL:
        return label
    return "Your main agent" if agent in MAIN_NAMES else agent
