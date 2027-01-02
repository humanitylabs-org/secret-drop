# The MCP never sees a secret: it creates the request with the agent's PUBLIC key and reports status.
# Pickup and decryption stay in the agent's own client (GET /client.py), so plaintext only ever
# exists on the agent's side. That is the whole point of Secret Drop.


API_TOKEN = os.environ.get("SECRET_DROP_API_TOKEN", "").strip()  # the owner's token for agents outside the box, when he set one
CREATE_PATH = "/api/v1/requests"
MAX_CREATE = 16 * 1024


def _open(method, path, payload=None, pickup=None):
    """The relay's (status, body)."""
    headers = {"Content-Type": "application/json"}
    host = REQUEST.get().get("host")
    if host:
        headers["Host"] = host  # links point at the address the caller used (unless SECRET_DROP_PUBLIC_URL is set)
    auth = REQUEST.get().get("authorization")
    if API_TOKEN and CALLER.get():
        auth = "Bearer " + API_TOKEN  # a caller whose Wizard key was checked needs no second one
    if auth:
        headers["Authorization"] = auth  # the relay's own token, forwarded unchanged
    if pickup:
        headers["X-Secret-Drop-Pickup"] = str(pickup)
    body = None if payload is None else json.dumps(payload).encode()
    url = "http://%s:%d%s" % (up_addr(), UP_PORT, path)
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _relay(method, path, payload=None, pickup=None):
    status, raw = _open(method, path, payload, pickup)
    if status >= 400:
        raise RuntimeError("relay %d: %s" % (status, raw[:400].decode("utf-8", "replace")))
    return json.loads(raw or b"{}")


async def create_over_http(reader, writer, headers):
    """The same request without MCP: WizardOS chat's card, or an agent outside the box with the owner's token. Needs a
    key like the tools do; else anything on the network could ask the owner for a secret under a name it picks."""
    length = headers.get("content-length") or ""
    if not length.isdigit() or "transfer-encoding" in headers:
        return await respond(writer, 411, {"error": "length_required", "message": "Content-Length is required."})
    if int(length) > MAX_CREATE:
        return await respond(writer, 413, {"error": "too_large", "message": "Request body is too large."})
    raw = await reader.readexactly(int(length))
    if (headers.get("content-type") or "").split(";", 1)[0].strip().lower() != "application/json":
        return await respond(writer, 415, {"error": "json_required", "message": "Send application/json."})
    token = ("Bearer " + API_TOKEN).encode()
    outside = bool(API_TOKEN) and hmac.compare_digest(headers.get("authorization", "").encode(), token)
    try:
        caller = None if outside else caller_name(headers)
    except Refused as e:
        return await respond(writer, e.status, {"error": e.code, "message": e.message + " Make the request with the "
                             "request_secret tool. An agent outside this box needs the Agent API token from Secret Drop's settings."})
    try:
        payload = json.loads(raw)
    except ValueError:
        return await respond(writer, 400, {"error": "bad_json", "message": "Malformed JSON."})
    if caller and isinstance(payload, dict):
        payload["requester"] = caller
    REQUEST.set(headers)
    CALLER.set(caller)
    try:
        status, out = await asyncio.to_thread(_open, "POST", CREATE_PATH, payload)
    except OSError:
        return await respond(writer, 502, {"error": "%s is starting or not reachable" % APP})
    await respond(writer, status, out)


ROUTES["POST", CREATE_PATH] = create_over_http


@tool("secret_drop_info", "Relay version, limits, and where to download the client that decrypts pickups locally.")
def secret_drop_info():
    d = _relay("GET", "/api/v1/info")
    d["client"] = "GET /client.py on this app's address (check its sha256 against client_sha256)"
    d["skill"] = "GET /SKILL.md on this app's address"
    return d


@tool("request_secret", "Create a one-time link the human opens to type a credential. It is encrypted to your public key, and "
      "the page shows your agent name from WizardOS; you can't pick it. "
      "Send the human the full request_url and keep pickup_secret private. Decrypt with the Secret Drop client, never here.",
      {"key": {"type": "string", "description": "Env var to fill, uppercase, ending in _API_KEY, _TOKEN, _SECRET, _PASSWORD, _PASS, _URL, _URI or _CREDENTIAL"},
       "label": {"type": "string", "description": "What the human is asked for, e.g. 'OpenAI API key'"},
       "public_key": {"type": "string", "description": "Your X25519 public key, base64url (from the client's keygen)"},
       "ttl_minutes": {"type": "integer", "description": "5 to 300, default 120"}},
      ["key", "label", "public_key"])
def request_secret(key, label, public_key, ttl_minutes=None, requester=None):
    # `requester` is what an agent used to call itself. It counts only on a box that has no gateway key yet.
    payload = {"key": key, "label": label, "requester": CALLER.get() or requester or "Your main agent", "public_key": public_key}
    if ttl_minutes:
        payload["ttl_minutes"] = int(ttl_minutes)
    return _relay("POST", CREATE_PATH, payload)


@tool("secret_status", "Has the human submitted yet? Returns pending, submitted, picked up, expired or cancelled.",
      {"request_id": {"type": "string"}, "pickup_secret": {"type": "string"}}, ["request_id", "pickup_secret"])
def secret_status(request_id, pickup_secret):
    return _relay("GET", "/api/v1/requests/" + urllib.parse.quote(str(request_id), safe=""), pickup=pickup_secret)


@tool("cancel_secret_request", "Cancel a request that is no longer needed so its link stops working.",
      {"request_id": {"type": "string"}, "pickup_secret": {"type": "string"}}, ["request_id", "pickup_secret"])
def cancel_secret_request(request_id, pickup_secret):
    return _relay("DELETE", "/api/v1/requests/" + urllib.parse.quote(str(request_id), safe=""), pickup=pickup_secret)
