#!/usr/bin/env python3
"""Stop hook: before the agent finishes, run the project's own verification command if there is one.

The command is `.asb/verify` (executable) in the project directory. It runs only when the working tree changed since
the last time it passed, so questions and no-op turns cost nothing. On failure the agent gets the tail of the output
and continues. Claude Code caps consecutive stop-hook continuations itself; stop_hook_active is also honoured.
"""
import hashlib, json, os, subprocess, sys

try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
if data.get("stop_hook_active"):
    sys.exit(0)
cwd = data.get("cwd") or os.getcwd()
try:
    root = subprocess.run(["git", "-C", cwd, "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True).stdout.strip()
except Exception:
    sys.exit(0)
script = os.path.join(root, ".asb", "verify")
if not (os.path.isfile(script) and os.access(script, os.X_OK)):
    sys.exit(0)

def git(*a):
    return subprocess.run(["git", "-C", root, *a], capture_output=True, text=True).stdout

h = hashlib.sha256((git("rev-parse", "HEAD") + git("status", "--porcelain") + git("diff", "HEAD")).encode())
for rel in git("ls-files", "-o", "--exclude-standard").splitlines()[:2000]:  # untracked files: diff does not show them
    try:
        h.update(rel.encode())
        h.update(open(os.path.join(root, rel), "rb").read(1 << 20))
    except OSError:
        pass
state = h.hexdigest()
stamp_dir = os.path.expanduser("~/.asb/state")
os.makedirs(stamp_dir, exist_ok=True)
stamp = os.path.join(stamp_dir, "verify-" + hashlib.sha256(root.encode()).hexdigest()[:16])
try:
    if open(stamp).read().strip() == state:
        sys.exit(0)
except FileNotFoundError:
    pass
try:
    r = subprocess.run([script], cwd=root, capture_output=True, text=True, timeout=840)
    out, rc = (r.stdout + r.stderr), r.returncode
except subprocess.TimeoutExpired:
    out, rc = "verification timed out after 840 s", 1
if rc == 0:
    open(stamp, "w").write(state)
    sys.exit(0)
tail = "\n".join(out.splitlines()[-40:])
print(f".asb/verify failed (exit {rc}). Last lines:\n{tail}\nFix the problem and finish again.", file=sys.stderr)
sys.exit(2)
