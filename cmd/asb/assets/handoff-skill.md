---
name: handoff
description: Write a handoff note so a new conversation (possibly on another provider or agent) can continue unfinished work. Only when the user asks for a handoff, or before the user clears or compacts a conversation with unfinished work. Not for finished tasks or routine summaries.
disable-model-invocation: true
---
Write the note for the repository you are working in (the git root of the current directory; if there is no
git repository, the current directory). Do not mix several repositories in one note: write one note per repository.

1. Collect the metadata with commands, do not guess:
   - `repo`: the last path element of `git remote get-url origin` without `.git`, else the directory name
   - `project`: `$ASB_PROJECT` (empty if unset)
   - `branch`: `git branch --show-current` (or `detached`)
   - `commit`: `git rev-parse --short HEAD`
   - `path`: the repository root
   - `updated`: current date and time with timezone
2. Choose the file: `<root>/.asb/handoff/<branch with "/" replaced by "-">.md`.
   If the directory cannot be written, use `$HOME/.asb/handoff/<repo>-<8 hex chars of a hash of the path>-<branch>.md`.
   Make sure `/.asb/handoff/` is listed in the file printed by `git rev-parse --path-format=absolute --git-path info/exclude`
   (append it if not; never edit tracked files for this). Do not exclude the whole `.asb/` directory: other files in it are meant to be committed.
3. Start the file with the metadata as a short YAML block, then these sections, each brief:
   - Goal
   - Current state (what works, what is half done, uncommitted changes)
   - Decisions made and why
   - Failed attempts (so they are not repeated)
   - Next step (one concrete action)
   - Commands to verify (exact commands, and what a good result looks like)
4. Overwrite the previous note of the same branch; keep it under about 60 lines. No secrets, tokens or credentials.
5. Tell the user the file path.
