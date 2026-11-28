#!/usr/bin/env python3
"""PreToolUse hook (Bash): ask the agent to run known noisy commands through asb-logged.

It blocks instead of rewriting: an allow decision attached to a rewritten command could skip the permission prompt.
Only simple single commands are checked; anything with pipes, redirects, chaining or backgrounding is left alone.
"""
import json, re, sys

NOISY = re.compile(
    r"^(mvn|mvnw|\./mvnw|gradle|gradlew|\./gradlew|npm (test|run|ci|install)|pnpm (test|run|install|build)|"
    r"yarn (test|build|install)|pytest|python3? -m pytest|go (test|build|vet)|cargo (test|build|clippy)|"
    r"docker (build|compose build|buildx build)|make|ctest|dotnet (test|build))\b"
)
SHELL_META = re.compile(r"[|;&<>`$()\n]")

try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
if data.get("tool_name") != "Bash":
    sys.exit(0)
inp = data.get("tool_input") or {}
cmd = (inp.get("command") or "").strip()
if inp.get("run_in_background") or not cmd or cmd.startswith("asb-logged") or SHELL_META.search(cmd):
    sys.exit(0)
if NOISY.match(cmd):
    print(f"This command is noisy. Re-run it as: asb-logged -- {cmd}\n"
          "It keeps the full output in a log file and returns only the result and, on failure, the last lines.",
          file=sys.stderr)
    sys.exit(2)
sys.exit(0)
