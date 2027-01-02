#!/usr/bin/env python3
"""Takes over a credential request that the agent made with a tool of the Wizard gateway.

For a card in WizardOS chat (issue 3) the tool `wizard_secret_request` gives the agent an id and a sealed
block: the request's pickup secret, encrypted (HPKE) to the agent's own public key, so it is never readable in
the model's context. For a link the app's own tool `request_secret` gives the pickup secret itself, which opens
nothing without the agent's private key. This script writes the same private request file that
`secret_drop_client.py create` writes. `wait`, `pickup` and `cancel` of that client then work on it unchanged.

Keep it beside secret_drop_client.py. Prints no secret.

MIT License. Part of humanitylabs-org/secret-drop.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import secret_drop_client as client

PICKUP_RE = re.compile(r"[A-Za-z0-9_-]{43}")


def accept(relays: list[str], request_id: str, key: str, sealed: str | None, key_file: Path, state_path: Path,
           pickup: str | None = None) -> dict:
    if not client.REQUEST_ID_RE.fullmatch(request_id) or not client.ENV_KEY_RE.fullmatch(key):
        raise client.ClientError("The request id or key name is not valid. Copy the whole command again.")
    private = client.load_private(key_file)
    if sealed:
        blob = client.unb64u(sealed)
        pickup = client.decrypt(private, f"{client.INFO_PREFIX}/pickup|{request_id}", blob[:32], blob[32:])
    if not PICKUP_RE.fullmatch(pickup or ""):
        raise client.ClientError("That is not a pickup secret. Copy the whole command again.")
    failure = client.ClientError("Pass --relay.")
    for relay in (client.normalize_relay(url) for url in relays):
        try:
            code, status = client.call(relay, "GET", f"/api/v1/requests/{request_id}", pickup=pickup)
        except client.ClientError as exc:
            failure = exc
            continue
        if code != 200:
            failure = client._fail(code, status)
            continue
        if status.get("key") != key:
            raise client.ClientError("The relay has this request under another key name.")
        state = {"relay": relay, "request_id": request_id, "pickup_secret": pickup, "key": key,
                 "label": status.get("label"), "requester": status.get("requester"), "key_file": str(key_file),
                 "fingerprint": client.fingerprint(client.public_key_bytes(private)),
                 "expires_at": status.get("expires_at")}
        client._write_private(state_path, json.dumps(state, indent=2).encode("utf-8"), exclusive=False)
        return {"request_id": request_id, "key": key, "status": status.get("status"), "state_file": str(state_path)}
    raise failure


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="chat_request.py", description=(__doc__ or "").split("\n\n", 1)[0])
    parser.add_argument("--relay", action="append", required=True, help="Secret Drop address; repeat it, the first that answers is used")
    parser.add_argument("--request-id", required=True)
    parser.add_argument("--key", required=True, help="env var name the request fills")
    secret = parser.add_mutually_exclusive_group(required=True)
    secret.add_argument("--sealed", help="the sealed block from wizard_secret_request")
    secret.add_argument("--pickup-secret", help="pickup_secret from request_secret")
    parser.add_argument("--key-file", type=Path, required=True, help="the private key whose public key made the request")
    parser.add_argument("--state", type=Path, required=True, help="private request file to write")
    args = parser.parse_args(argv)
    try:
        out = accept(args.relay, args.request_id, args.key, args.sealed, args.key_file, args.state, args.pickup_secret)
    except client.ClientError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
