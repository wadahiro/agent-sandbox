import base64, json, os, secrets, shutil, time
def b64d(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def dummy_jwt(tok):
    h, p, _ = tok.split(".")
    pl = json.loads(b64d(p)); pl["exp"] = int(time.time()) + 365 * 86400
    return h + "." + b64e(json.dumps(pl, separators=(",", ":")).encode()) + "." + b64e(secrets.token_bytes(32))
src = os.path.expanduser("~/.codex/auth.json"); dst = os.path.expanduser("~/.codex-dummy")
os.makedirs(dst, exist_ok=True)
d = json.load(open(src)); t = d["tokens"]
t["access_token"] = dummy_jwt(t["access_token"])
t["id_token"] = dummy_jwt(t["id_token"])
t["refresh_token"] = "dummy-" + secrets.token_urlsafe(40)
d["last_refresh"] = time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime())
with open(os.path.join(dst, "auth.json"), "w") as f: json.dump(d, f)
os.chmod(os.path.join(dst, "auth.json"), 0o600)
for n in ("config.toml",):
    if os.path.exists(os.path.expanduser("~/.codex/" + n)): shutil.copy(os.path.expanduser("~/.codex/" + n), dst)
print(t["access_token"], end="")   # print only the dummy access token to stdout (non-sensitive)
