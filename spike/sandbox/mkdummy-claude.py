import json, os, sys, time
dummy = sys.stdin.read().strip()
src = os.path.expanduser("~/.claude/.credentials.json")
dst_dir = os.path.expanduser("~/.claude-dummy"); os.makedirs(dst_dir, exist_ok=True)
d = json.load(open(src)); o = d["claudeAiOauth"]
o["accessToken"] = dummy
o["refreshToken"] = dummy.replace("oat01", "ort01")
far = int((time.time() + 365 * 86400) * 1000)
o["expiresAt"] = far; o["refreshTokenExpiresAt"] = far
p = os.path.join(dst_dir, ".credentials.json")
with open(p, "w") as f: json.dump(d, f)
os.chmod(p, 0o600)
import shutil; shutil.copy(os.path.expanduser("~/.claude.json"), os.path.join(dst_dir, ".claude.json"))
print("dummy dir ready:", sorted(os.listdir(dst_dir)))
