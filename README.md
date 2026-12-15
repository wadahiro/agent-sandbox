# agent-sandbox (`asb`)

Run coding agents (Claude Code, Codex, ...) in an isolated Lima VM on macOS, with their network access, credentials and
worktree environments under your control. Status: early prototype (milestone 1).

## What it does today

- `asb up NAME` creates a hardened VM (rootless Docker, no sudo, no host mounts unless you ask for them) and makes the
  host-side egress proxy serve it. Everything the VM user does on ports 80, 443 and 53 is redirected to that proxy;
  everything else is blocked. Names are resolved only for hosts on the allow list.
- `asb doctor NAME` verifies the isolation from the inside. `asb doctor NAME -boot` additionally reboots the VM and proves
  that nothing is reachable during the first seconds after boot.
- `asb shell`, `asb down`, `asb destroy`, `asb ls` manage the VMs. asb only ever touches VMs it created (`asb-` prefix and a state file).

See `docs/DESIGN.md` for the design and `spike/FINDINGS.md` for what was verified and what was not.

## Quick start

Requires macOS, [Lima](https://lima-vm.io) 2.x. Get `asb` from the [releases](https://github.com/wadahiro/agent-sandbox/releases) (macOS and Linux, amd64 and arm64; `asb version` prints the version), or build it with Go (see `mise.toml`).

```sh
# from a release: pick the archive for your OS and CPU, then
tar -xzf asb_VERSION_darwin_arm64.tar.gz && mv asb ~/.local/bin/    # macOS may ask you to allow it once: xattr -d com.apple.quarantine ~/.local/bin/asb
# or from source
go build -o asb ./cmd/asb
./asb up dev -memory 4 -mount "$PWD"      # first boot installs Docker and takes a few minutes
./asb doctor dev                           # 22 checks, all must pass
./asb doctor dev -boot                     # ~4 minutes; reboots the VM and probes the boot window
./asb shell dev
./asb destroy dev -y
```

- State lives in `~/.local/share/asb` (override with `ASB_HOME`). Do not mount your home directory into VMs; asb refuses mounts that contain its state directory (CA key, credentials).
- On macOS versions or Intel Macs where Lima's `vz` is not available, use `asb up NAME -vm-type qemu`.
- Allow more hosts with `-allow '^github\.com$:443'` (repeatable). Docker Hub is allowed by default.

## Project directory (asb.yaml)

Keep the VM's settings in a directory of its own, outside everything you mount. `asb init ~/asb/myproj -mount ~/src/app` writes a commented starting point (`-mount` and `-mount-ro` are optional and repeatable); the file looks like this:

```yaml
# ~/asb/myproj/asb.yaml
name: myproj          # default: the directory name
memory: 4             # GiB; cpus and disk (GiB) also; vm_type: vz | qemu
mounts:    [~/src/app, ~/src/lib]   # read-write; ~ and paths relative to this directory work
mounts_ro: [~/src/reference]
# "host:guest" shows a directory at another path in the VM, for scripts that expect it there (guest: absolute,
# under /home/USER/..., /mnt, /opt, /srv). Example: mounts: ['~/.m2/repository:/home/me.guest/.m2/repository']
allow_presets: [mise, npm]
mise_tools: [yq]                     # installed by asb up when missing, also in a new VM
packages: [libxml2-utils]            # apt packages (xmllint); added later, the VM restarts once and installs what is missing
upstream: http://localhost:3128      # optional: the host proxy reaches the internet through this proxy
allow: ['^github\.com$:443']
forwards: ["443:443"]               # guest:host
autonomy: ask
fs_cache_trim: 10m                  # optional, default off: see "Known limits"
claude_settings:                    # optional: merged into Claude Code's settings.json in the VM at every asb up
  attribution: {commit: "", pr: ""} # for example: no "Co-Authored-By" trailer
```

```sh
cd ~/asb/myproj && asb up   # creates the VM; run it again after editing the file
```

Mounts, forwards, CPUs and memory are applied by stopping the VM, changing it and starting it again (asb asks first; `-y` skips the question). The disk and everything installed in the VM stay. `vm_type` and `disk` can only change in a new VM. asb refuses to mount a directory that contains a project directory, so the agent cannot edit `asb.yaml`.

`packages:` takes apt package names and works on a VM that already exists: edit the file, run `asb up`, and the VM restarts once. A root script in the VM installs what is missing with the Ubuntu archives open in the proxy profile for that one start only, then the egress rules close again. Taking a name out of the list does not uninstall it. If a name is wrong, `asb up` prints the end of `/var/log/asb-packages.log`; fix the name and run `asb down NAME && asb up`. CLI tools that are not apt packages go under `mise_tools: [yq, node@22]`: every `asb up` runs `mise use -g` for the ones the VM lacks (as the VM user, through the proxy, so `allow_presets: [mise]` is needed), and a new VM gets them from the same file.

`claude_settings:` is applied to the settings of every Claude Code configuration in the VM (`claude` and each `claude-PROVIDER`), so a new VM gets the same settings. Maps are merged, lists are unioned and anything else replaces what is there; as lists are unioned, the permissions asb denies by default cannot be removed from here. It reloads without a restart.

## Claude Code: the vendor's SaaS and a gateway side by side

```sh
asb install dev claude && asb login dev claude   # SaaS: log in once; the real tokens stay on this Mac
asb run dev claude                               # SaaS (or the VM's default_provider)
asb run dev -provider litellm claude                    # a gateway declared in asb.yaml
```

Declare a gateway (LiteLLM, for example) in `asb.yaml`; the key lives in a file on this Mac and never enters the VM:

```yaml
default_provider: saas                 # or a name under providers; what asb run uses without -p
providers:
  litellm:
    base_url: http://gateway.example.com      # plain http on port 80, host name only (no path, no IP address)
    key_file: ~/.config/asb/litellm.key       # on this Mac, outside every mount; chmod 600
    proxy: http://localhost:11081             # optional: reach this host through its own proxy
    # paths: [/v1/messages, /v1/messages/count_tokens]   # the default; the gateway's admin API stays closed
    # env:                          # variables for sessions on this provider, for example Claude Code's model names
    #   ANTHROPIC_DEFAULT_SONNET_MODEL: team-sonnet
    #   CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY: "1"
```

- The VM holds a dummy key; the asb proxy swaps in the real one for that host only. The gateway is plain http, so nothing is decrypted and no CA is involved. The key then travels unencrypted from this Mac to the gateway (through `proxy`, if set): use a key made for this VM, with a budget and an expiry.
- Every provider has its own Claude config directory (`~/.asb/claude`, `~/.asb/claude-litellm`) and its own command in the VM: `claude-saas`, `claude-litellm`. Typing one inside `asb shell` gives the same environment as `asb run`, and two terminals can use two providers at once. `CLAUDE.md`, agents, skills and hooks are shared; logins and conversations are not.
- `env:` values are visible to everything in the VM, so they are not for secrets. The variables asb sets itself (`ANTHROPIC_BASE_URL`, the dummy key, the config directory, proxy and CA settings, `PATH`, `LD_*`, `NODE_*`) are refused. Model discovery asks the gateway for `/v1/models`, which `paths` must then allow.
- `asb up` applies a changed `providers:` without restarting the VM. `https` gateways are not supported yet.

## Worktrees with their own compose project

Inside a repository that is mounted read-write, `asb wt -vm dev new BRANCH` adds a git worktree under `.worktrees/`, prepares its compose project and routes `*.BRANCH.REPO.localhost` to it through the always-on router. asb never starts the project: inside the worktree you run plain `docker compose up -d` (after a build, if the images need one), `docker compose down -v` and so on, and the route is there while the entry container runs. Running `asb wt new BRANCH` again (or `asb wt new` with no argument inside the worktree) repeats the preparation (init script, env files, the override that drops host ports) after you change `.asb/worktree.yaml` or the init script; it never touches the running containers. Host ports are dropped from the project so that worktrees run side by side. A repository describes what asb cannot guess in `.asb/worktree.yaml`; the copy in the worktree is read first, so a branch can bring its own:

```yaml
compose_files: [deployer/local/docker-compose.yml]   # relative to the worktree; default: compose.yaml / docker-compose.yml at its root
entry: load-balancer                                 # the service that publishes 80/443 (default: the one that publishes 443)
init: .asb/init.sh                                   # runs in the worktree before compose up; must be idempotent (copy secrets here)
domain: myapp.localhost                              # host names are <name>.<domain>; default: <repo>.localhost; must end in .localhost
env_files: [deployer/local/.env]                     # default: the .env beside the first compose file
env:                                                 # variables of this worktree, after the env files
  SSO_FQDN: sso.${WT_DOMAIN}                         # ${WT_NAME}, ${WT_DOMAIN} and ${COMPOSE_PROJECT_NAME} are expanded
```

`asb wt new BRANCH -alias ALIAS` sets the first label of the host names, so that a long branch such as `TICKET-1234_local-env` is reached as `https://app.ticket-1234.myapp.localhost/`; the directory and compose project keep the branch-derived name. The alias is kept in `.data/alias` of the worktree. Two worktrees cannot share host names: `wt new` refuses a second one.

`env:` values are written to `.data/worktree.env` in single quotes. Names asb or the shell depend on (`COMPOSE_*`, `WT_*`, `ASB_*`, `PATH`, `LD_*`, `DOCKER_HOST`, ...) are refused. The files that `.gitignore` leaves out of a fresh checkout (secrets, generated certificates) are not in a worktree: have `init` copy or create them.

### Without a VM (Linux, WSL2)

`asb wt` also works against the Docker on the machine it runs on: leave out `-vm NAME` (`asb wt new BRANCH`, `asb wt ls`, `asb wt rm`, `asb edge ...`). The router `asb-edge` then listens on `127.0.0.1:80` and `127.0.0.1:443` (`ASB_EDGE_HTTP` and `ASB_EDGE_HTTPS` change the host ports), so nothing is exposed to the network. The sandbox, proxy and credentials are not involved; only the worktree and router parts are used, and `.asb/worktree.yaml` and its scripts are the same.

- Use the `linux` archive of the releases, or build with `go build -o asb ./cmd/asb`, on Linux or WSL2 (Windows itself is not supported). Needs `docker`, `git` and `bash` on the PATH.
- `*.localhost` names resolve to 127.0.0.1 in browsers, including on Windows, so no hosts file is needed. Tools that use the system resolver (`curl` in a minimal WSL2 distribution) may not resolve them: use `curl --resolve NAME:443:127.0.0.1` or add the name to `/etc/hosts`.
- Without a VM nothing watches Docker for you: run `asb edge watch` in a terminal (or `asb wt sync` after each `docker compose up`) so that the route follows the entry container. In a VM the watcher is started with the VM.
- One Docker daemon has one `asb-edge`, which owns that daemon's ports 80 and 443. Do not run `asb wt` without `-vm` against the Docker of a sandbox VM.
- asb does not change your shell. To make a plain `docker compose` follow the worktree of the current directory, add `eval "$(asb-wt-env)"` to your prompt command (`PROMPT_COMMAND` in bash).
- The same hook gives the main checkout its own variables: `KEY=VALUE` lines in `.asb/main.env` (a plain file, since the hook has no YAML parser) are exported while the current directory is in the main checkout, and removed when you leave it. Use it for what the main stack needs to coexist with worktrees, such as ports that keep it off the router's 80 and 443. A worktree never inherits them.
- Checked on Linux/amd64 inside a container with its own Docker daemon (create, two worktrees side by side, routing by host name, remove); not yet on a real WSL2 installation.

## Known limits

- A writable mount is trusted by the host: files the agent writes there (`.git/config`, git hooks, `mise.toml`, ...) may later be used by tools running on the host.
- In flag mode (`asb up NAME -mount ...`) mounts and forwards are fixed when the VM is created. Declare the VM in an `asb.yaml` instead (see below) to change them later. asb forwards nothing to the host unless you pass `-forward guest:host`. Host ports >= 1024 listen on 127.0.0.1 only. macOS lets an unprivileged process bind a port below 1024 only on the wildcard address, so `-forward 443:443` makes the VM's port reachable from your network as well (asb warns). A host port can be owned by one VM at a time; `asb up` refuses a port that another VM or process already uses.
- Run one VM per machine for now. The edge router (`asb-edge`) lives inside each VM and owns the VM's ports 80 and 443, and a host port can be owned by one VM at a time, so two VMs cannot both be reached on host 443. Each VM also keeps its own Docker image cache, so extra VMs duplicate images and downloads. Use one VM with a compose project per worktree; add a VM only when you need a separate allow list.
- A compose stack that runs its own reverse proxy cannot publish ports 80/443 inside the VM, because `asb-edge` already holds them. Override the stack's `ports` (compose `ports: !reset []`) and route its host names with `asb edge add HOST:443 PROJECT/SERVICE:443`; `asb-edge` passes TLS through by SNI. The VM runs rootless Docker, so a container that reads the Docker socket needs `$XDG_RUNTIME_DIR/docker.sock` mounted at `/var/run/docker.sock`.
- A mounted directory that a build reads in bulk (a Maven repository) can exhaust the Mac's file-descriptor and vnode tables ("too many open files in system" in other host tools): with virtiofs the host holds an entry for every inode the VM caches. `fs_cache_trim: 10m` installs a timer in the VM that drops its cached directory entries and inodes at that interval (the VM restarts once to get it), at the cost of slower directory walks right after. Raising `kern.maxvnodes` on the Mac is the other lever.
- Codex has no provider setting: it uses its own login (`asb login NAME codex`).
- A gateway's key is used by every process in the VM that holds the dummy key, on the allowed paths: a budget on the gateway side is the limit.

## License

MIT. See [LICENSE](LICENSE).
