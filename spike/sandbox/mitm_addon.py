"""mitmproxy addon (spike) that decrypts only LLM hosts. Credential swapper (broker).
ASB_RULES(JSON): {"<host>": {"dummy": "<file>", "real": "<file>", "allow": ["/path", "/prefix/*"]}}
 - observe mode (ASB_SWAP unset): records only the path, method, status, and a hash of auth values (values are never printed).
 - swap mode (ASB_SWAP=1): replaces only an Authorization that matches the dummy with the real one. Paths are denied by default.
   Traffic without an auth header is passed through unchanged, but only for allowed paths."""
import hashlib, json, os
from mitmproxy import http

SWAP = os.environ.get("ASB_SWAP") == "1"
RULES = json.loads(os.environ.get("ASB_RULES", "{}"))
h8 = lambda v: hashlib.sha256(v.encode()).hexdigest()[:8]

import tempfile, threading, time, urllib.error, urllib.request
LOCK = threading.Lock()
MARGIN = int(os.environ.get("ASB_REFRESH_MARGIN", "600"))
BACKOFF = int(os.environ.get("ASB_REFRESH_BACKOFF", "300"))  # do not retry for this many seconds after a refresh failure
_fail_until = 0.0   # how many seconds before expiry to refresh

def real_token(rule):
    """Return the real access token. If rule["creds"] is set, refresh it on the host before expiry and write it back."""
    if "creds" not in rule:
        return open(rule["real"]).read().strip()
    global _fail_until
    with LOCK:
        d = json.load(open(rule["creds"])); o = d["claudeAiOauth"]
        if o["expiresAt"] / 1000 - time.time() < MARGIN:
            if time.time() < _fail_until:
                raise RuntimeError("refresh in backoff")
            cfg = rule["refresh"]
            body = json.dumps({"grant_type": "refresh_token", "refresh_token": o["refreshToken"],
                               "client_id": cfg["client_id"], "scope": cfg["scope"]}).encode()
            req = urllib.request.Request(cfg["url"], data=body, method="POST",
                                         headers={"Content-Type": "application/json", "User-Agent": "agent-sandbox-broker/0.1"})
            try:
                r = json.load(urllib.request.urlopen(req, timeout=30))
            except urllib.error.HTTPError as e:
                _fail_until = time.time() + BACKOFF
                print(f"  REFRESH FAILED http={e.code} (next attempt in {BACKOFF} s)", flush=True); raise
            now = time.time()
            o["accessToken"] = r["access_token"]; o["refreshToken"] = r["refresh_token"]
            o["expiresAt"] = int((now + r["expires_in"]) * 1000)
            if "refresh_token_expires_in" in r:
                o["refreshTokenExpiresAt"] = int((now + r["refresh_token_expires_in"]) * 1000)
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(rule["creds"])); os.close(fd)
            json.dump(d, open(tmp, "w")); os.chmod(tmp, 0o600); os.replace(tmp, rule["creds"])
            print(f"  REFRESHED expires_in={r['expires_in']} access#{h8(r['access_token'])} refresh#{h8(r['refresh_token'])}", flush=True)
        return o["accessToken"]

def ok_path(allow, p):
    return any(p == a or (a.endswith("*") and p.startswith(a[:-1])) for a in allow)

def request(flow: http.HTTPFlow):
    host = flow.request.pretty_host
    rule = RULES.get(host)
    path = flow.request.path.split("?")[0]
    auth = flow.request.headers.get("Authorization", "") or flow.request.headers.get("x-api-key", "")
    print(f"REQ {host} {flow.request.method} {path} auth#{h8(auth) if auth else '-'}", flush=True)
    if rule is None:
        flow.response = http.Response.make(403, b"host not allowed\n"); return
    if not SWAP: return
    if not ok_path(rule["allow"], path):
        print(f"  DENY path {host}{path}", flush=True)
        flow.response = http.Response.make(404, b"path not allowed\n"); return
    if not auth: return
    if auth != "Bearer " + open(rule["dummy"]).read().strip():
        print(f"  DENY dummy mismatch {host}", flush=True)
        flow.response = http.Response.make(403, b"dummy mismatch\n"); return
    try:
        tok = real_token(rule)
    except Exception as e:
        print(f"  ERROR token: {type(e).__name__}: {e}", flush=True)
        flow.response = http.Response.make(503, b"upstream credential unavailable (host-side refresh failed; re-login required)\n"); return
    flow.request.headers["Authorization"] = "Bearer " + tok

SAFE = {"grant_type", "client_id", "scope", "token_type", "expires_in", "error", "error_description"}
def _keys(raw):
    """Extract only key names and non-sensitive values from a JSON/form body (token values are never printed)."""
    try:
        import json
        d = json.loads(raw)
    except Exception:
        try:
            from urllib.parse import parse_qs
            d = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
        except Exception:
            return "(non-JSON)"
    if not isinstance(d, dict): return "(non-dict)"
    return ", ".join(f"{k}={d[k]}" if k in SAFE else k for k in d)

def response(flow: http.HTTPFlow):
    if os.environ.get("ASB_LOG_BODY") == "1" and "/oauth/" in flow.request.path:
        print(f"  BODY req[{flow.request.method} {flow.request.headers.get('content-type','')}]: {_keys(flow.request.content)}", flush=True)
        print(f"  BODY res[{flow.response.status_code}]: {_keys(flow.response.content)}", flush=True)
    print(f"  RES {flow.response.status_code} {flow.request.pretty_host}{flow.request.path.split('?')[0]}", flush=True)
