// asb creates and manages sandbox VMs for coding agents and runs the egress proxy they are confined to.
package main

import (
	"fmt"
	"os"
	"runtime/debug"
)

// version is set at release time (-X main.version=...); a build from source reports what Go recorded.
var version = ""

func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

const usage = `usage: asb <command> [arguments]

commands:
  init [DIR] [-name N] [-mount P]...   write an asb.yaml for a new project directory
  up [NAME] [flags]     create (or start) a sandbox VM and make the proxy serve it; without NAME, from ./asb.yaml (-project DIR)
  down NAME             stop the VM (state and disk are kept)
  destroy NAME [-y]     delete the VM and its state
  install NAME [what]   install claude, codex, ast-grep and/or mise (fetched and verified on the host, then copied into the VM)
  autonomy NAME [LEVEL]   show or set the VM's default autonomy for run (ask, edits, allowlist, auto, full)
  port NAME publish|unpublish|ls   forward a VM port to the host's 127.0.0.1 while the VM runs (no restart)
  edge [-vm NAME] add|rm|ls|sync   route host names (port 443/80) to compose projects through the always-on router
  wt [-vm NAME] new [BRANCH] [-alias A] [-from REF]|stop|rm|ls|sync   worktree environments on this machine or in a VM (run inside the repository)
  allow NAME [-preset P] [-remove] [REGEX[:ports]...]   show or change the VM's allow list (applied immediately)
  login NAME AGENT      open a login window, log in inside the VM, move the real credentials to the host
  run NAME [-a ask|edits|allowlist|auto|full] [-provider saas|P] AGENT [...]   run claude or codex in the VM with dummy credentials (the proxy injects the real ones); -provider picks a gateway declared in asb.yaml (flags go before AGENT: after it they belong to Claude Code)
  shell NAME [cmd...]   open a shell (or run a command) in the VM
  ls                    list the VMs asb manages
  doctor NAME [-boot]   verify the isolation of a running VM (-boot: also probe the boot window, ~4 min)
  proxy                 run the egress proxy in the foreground (normally started by "up")
  version               print the version

run "asb <command> -h" for the flags of a command.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "init":
		err = cmdInit(args)
	case "up":
		err = cmdUp(args)
	case "down":
		err = cmdDown(args)
	case "destroy":
		err = cmdDestroy(args)
	case "allow":
		err = cmdAllow(args)
	case "autonomy":
		err = cmdAutonomy(args)
	case "edge":
		err = cmdEdge(args)
	case "port":
		err = cmdPort(args)
	case "wt":
		err = cmdWt(args)
	case "install":
		err = cmdInstall(args)
	case "login":
		err = cmdLogin(args)
	case "run":
		err = cmdRun(args)
	case "shell":
		err = cmdShell(args)
	case "ls":
		err = cmdLs(args)
	case "doctor":
		err = cmdDoctor(args)
	case "proxy":
		err = cmdProxy(args)
	case "version", "-v", "--version":
		fmt.Println("asb", versionString())
		return
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "asb:", err)
		os.Exit(1)
	}
}
