# Design Notes (Decisions So Far)

Status: the spike and a prototype of the Go proxy are done. The `asb` main CLI is not implemented yet. The evidence is in `spike/FINDINGS.md`.

## Goal
Run coding agents (Claude Code and Codex, with either the vendor's SaaS or an alternative provider endpoint) in an isolated environment.
Targets range from simple libraries to monorepos that run a whole environment with docker compose.
The target machines are Apple Silicon and Intel Macs. It should also be usable by people who want to isolate worktrees with plain Docker on Linux / WSL2.

## Structure (2 layers)
- **core (worktree environment)**: Usable anywhere. It provides a compose project name per worktree, an FQDN variable (`WT_DOMAIN`),
  and an edge router on the VM/host ports 80/443 (dispatches by SNI, does not terminate TLS).
  Convention: `COMPOSE_PROJECT_NAME` / `WT_NAME` / `WT_DOMAIN` are passed through `.data/worktree.env`. The project parameterizes its FQDNs
  and restricts Traefik's Docker provider with `constraints=Label(com.docker.compose.project,...)`. Traefik must be a newer version that supports Docker 29.
- **sandbox (isolation)**: For Macs. One Lima (vz) sandbox VM per project. No sudo (the root provision removes the sudoers entry on every start),
  rootless Docker, and minimal host mounts. Egress is enforced with iptables and allowed only to the host's `asb proxy`.
  sbx (Docker Sandboxes) does not support Intel Macs and requires KVM on Linux, so we standardized on Lima.

## Egress Proxy (`asb proxy`, a single Go binary)
- **Transparent mode is the default** (some tools, such as Java/Maven, ignore HTTP_PROXY). It DNATs ports 80/443/53 of the non-root user.
  It decides by SNI for TLS and by Host for HTTP, and connects upstream by name. DNS returns a dummy IP only for allowed hosts (closing the DNS exfiltration path).
  An explicit proxy can be used alongside it.
- Credentials are **not kept in the sandbox VM**. The sandbox VM holds a dummy token, and the real one stays on the host. Only the LLM API hosts (api.anthropic.com, chatgpt.com) are decrypted for credential injection.
  All other hosts are handled by an SNI/hostname allow list only (TLS passes through untouched), so Dockerfiles and containers see no certificate problems.
  The CA is trusted only by the agent's process.
- Claude Code's OAuth token is refreshed by the host before it expires, and the result is written back (the rotated token is fully written before use; on failure, back off).
- Upstream proxy (for corporate use): http/https/socks5, authentication (auth_file), per-host routing (chain), no_proxy, direct, and additional root CAs. NTLM/Kerberos are not supported (put cntlm/px upstream).
- Safeguards: listen on loopback only, fixed destination for the real token, path normalization, constant-time comparison of the dummy token,
  and rejection of allowed hosts that resolve to local/private IPs. The sandbox VM is identified by the listening port (profile).

## Agent Installation
- Distribution sources are not put in the runtime allow list. Agents are installed **at install time** (by the root provision, or fetched and verified on the host and then copied to the sandbox VM).
- Claude Code uses the official native installer. Codex uses the official full package (the standalone binary alone does not run interactive mode).
  Fetch on the host, verify the checksum and the archive contents, then copy to the sandbox VM. The artifacts differ between arm64 and x86_64.

## Provider modes
- Two provider configurations are supported: the vendor's SaaS (OAuth login) and gateways declared under `providers:` in asb.yaml, which use a static key. A session picks one (`asb run NAME -provider P claude`, or the VM's `default_provider`); the client side is separated by config directory (`~/.asb/claude`, `~/.asb/claude-NAME`). The host's profile holds the rules for all of them at once, which is what lets two terminals use two providers in the same VM.
- For a gateway the key inside the VM is a dummy (`ANTHROPIC_AUTH_TOKEN`, sent as `Authorization: Bearer`; `ANTHROPIC_API_KEY` is unset because `x-api-key` would bypass the swap) and the host injects the real one from `key_file`. The gateway is plain http on port 80, so the rule is an `http` injection: nothing is decrypted, the name-constrained CA stays as it is, and a per-host chain can send just this host through its own proxy. An `https` gateway would need the CA to permit its name (regenerating it) and is not supported.
- The environment of a session is one script per provider in the VM (`~/.local/bin/claude-PROVIDER`), written by `asb up`, `asb install` and `asb run`. `asb run` only chooses which one to exec, so typing the command inside the VM behaves the same.
- The injection rule lets only `paths` through (default `/v1/messages`, `/v1/messages/count_tokens`): a gateway's key, user and model admin APIs stay closed to a compromised agent.
- Sharing settings: the project's `.claude/settings.json` is common to both modes. For user settings, `asb up` generates "a common base + per-mode differences".
  `CLAUDE.md` / `skills/` / `commands/` / `agents/` are shared (symbolic links).
- **Conversation history is separate per mode by default.** Sharing can be chosen in the settings. Resuming across providers (for example because of thinking block signatures)
  will be verified, and the default will change to shared if there are no problems.
  To hand work over across modes, write a summary to `.claude/handoff.md` and have the new conversation read it.

## Sandbox VM lifecycle (milestone 1)
- `asb up` writes `$ASB_HOME/vms/<name>/{state.json,lima.yaml}` and `$ASB_HOME/proxy/profiles.d/<name>.json`, starts (or reloads with SIGHUP) the single
  `asb proxy` daemon, then creates and starts the Lima instance `asb-<name>`. The Lima definition is generated in full (no Lima template).
- Every VM gets its own port range (19100 + 10 * slot): explicit proxy, transparent TLS, transparent HTTP, DNS, and one reserved for the login window.
  The VM is identified by the port it talks to. The proxy adds, removes and restarts profiles on SIGHUP without touching the other VMs' connections.
- Provision order (all but the last run as root): sudo deny + egress unit installed (enabled, not applied) -> until the bootstrap has finished once:
  egress rules in bootstrap mode (no root exemption, so even root goes through the asb proxy and its upstream proxy) -> bootstrap once (packages, Docker, sysctl;
  logged to /var/log/asb-bootstrap.log) -> final egress rules (root exempt) -> rootless Docker setup as the user. The proxy profile allows the installation hosts
  (`BootstrapAllow`: the Ubuntu archives on port 80, get.docker.com and download.docker.com on 443) only while `asb up` starts a VM whose bootstrap is pending,
  and closes them afterwards whether or not it worked; if the marker file is missing it prints the end of the log and the names the proxy refused. From the second boot on `asb-egress.service` applies the rules before networking
  and before any user session; the default policy is DROP before any rule is touched, so a partial failure stays closed.
- `packages:` in asb.yaml (apt names, validated against a strict pattern because they enter a root shell script) adds a root provision entry (index 6, set by `limactl edit` on an existing VM like `fs_cache_trim`). On a start where a declared package is not yet seen installed (`PackagesDone`), `asb up` opens the same `BootstrapAllow` window as the first boot; the script switches egress to bootstrap mode (root without exemption, so apt goes through the proxy and its upstream), installs, and restores the final rules on exit. `asb up` then checks with `dpkg -s`, records `PackagesDone` and reports failures with the log tail and the refused names. Nothing is ever uninstalled.
- sudo is denied for every user except root through a persistent sudoers file that sorts after cloud-init's (Lima runs the user-mode provision as root through `sudo -u`).
- Forwarded ports: none unless declared (`-forward guest:host`); a final rule ignores every other guest port. The Docker socket is not forwarded.
  Host ports >= 1024 bind 127.0.0.1. Ports below 1024 (80/443) bind the wildcard address, because that is the only form macOS allows without root (verified: `127.0.0.1:443` is refused, `*:443` works, and the VM's listener is then reachable at `127.0.0.1:443`). Such a forward is reachable from the LAN, so `asb up` warns. Ownership of a host port is first come, first served and checked when the VM is created.
- Mounts: none by default. `-mount` (read-write) and `-mount-ro` are refused when the path contains asb's state directory, the home directory, or the project directory of any VM.
- Project directory: `asb up` without a NAME reads `asb.yaml` (name, vm_type, cpus, memory, disk, mounts, mounts_ro (each "host" or "host:guest"; the guest path must be under /home/USER/..., /mnt, /opt, /srv, /Users or /Volumes so that it cannot hide files the lockdown relies on), upstream, allow, allow_presets, forwards, autonomy; unknown keys are errors) from the current directory or `-project DIR`. The directory is recorded in the VM state and is never mounted, neither by this VM nor by another one, so the agent cannot edit the file that decides what it reaches. Editing the file and running `asb up` again applies the difference: allow list and autonomy reload the proxy profile; mounts, forwards, CPUs and memory stop the VM, change Lima's own copy of the definition with `limactl edit` (the disk is kept) and start it again; vm_type and disk need a new VM. Flag mode (`asb up NAME -mount ...`) still works and its mounts stay fixed. `asb allow` and `asb autonomy` refuse to change a project VM, because the next `asb up` would undo it.
- `asb doctor` runs the in-VM checks; `-boot` installs three boot-time probes (systemd user unit, cron `@reboot`, `restart: always` container), reboots and reports any leak.
- Known limit: writable mounts are trusted by host tools (see README).

## Open / Unverified
- Natural expiry, Codex refresh (about 10 days), and how a refresh failure appears (on a 503, the client silently retries).
- Login mode (`asb login`: open a time window, move the credentials to the host, and replace the sandbox VM's copy with a dummy token), and storing the host's credentials in the keychain.
- Extra ports in transparent mode (for hosts that listen on ports other than 80/443), verification on a real Intel Mac, and behavior on WSL2/Linux.
- The location and effect of managed settings (`managed-settings.json`), the cache overlay, `refs` (read-only reference mounts), and multi-repository projects.
- Naming (repository `agent-sandbox`, command `asb`. Check for overlap with company names before release).
