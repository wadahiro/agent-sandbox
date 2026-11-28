#!/usr/bin/env python3
"""SessionEnd hook: append one JSON line with token totals per model (main session and subagents) to ~/.asb/usage.jsonl."""
import glob, json, os, sys, time

try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
tp = data.get("transcript_path") or ""
if not os.path.isfile(tp):
    sys.exit(0)
files = [tp] + glob.glob(os.path.splitext(tp)[0] + "/subagents/*.jsonl")
msgs, agents = {}, {}
for f in files:
    sub = f != tp
    try:
        lines = open(f).read().splitlines()
    except OSError:
        continue
    for l in lines:
        try:
            m = (json.loads(l).get("message") or {})
        except Exception:
            continue
        u = m.get("usage")
        if m.get("role") == "assistant" and isinstance(u, dict) and m.get("id"):
            msgs[m["id"]] = (m.get("model") or "?", sub, u)  # streamed messages repeat; keep the last
        if isinstance(m.get("content"), list):
            for c in m["content"]:
                if isinstance(c, dict) and c.get("type") == "tool_use" and c.get("name") in ("Task", "Agent"):
                    t = (c.get("input") or {}).get("subagent_type") or "?"
                    agents[t] = agents.get(t, 0) + 1
tot = {}
for model, sub, u in msgs.values():
    k = tot.setdefault(model, {"input": 0, "output": 0, "cache_read": 0, "cache_write": 0, "messages": 0, "subagent_messages": 0})
    k["input"] += u.get("input_tokens") or 0
    k["output"] += u.get("output_tokens") or 0
    k["cache_read"] += u.get("cache_read_input_tokens") or 0
    k["cache_write"] += u.get("cache_creation_input_tokens") or 0
    k["messages"] += 1
    k["subagent_messages"] += 1 if sub else 0
rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "session": data.get("session_id"), "cwd": data.get("cwd"),
       "project": os.environ.get("ASB_PROJECT", ""), "reason": data.get("reason"), "models": tot, "subagent_calls": agents}
p = os.path.expanduser("~/.asb/usage.jsonl")
os.makedirs(os.path.dirname(p), exist_ok=True)
with open(p, "a") as fh:
    fh.write(json.dumps(rec) + "\n")
