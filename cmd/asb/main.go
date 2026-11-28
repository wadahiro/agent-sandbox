// asb creates and manages sandbox VMs for coding agents and runs the egress proxy they are confined to.
package main

import (
	"fmt"
	"os"
)

const usage = `usage: asb <command> [arguments]

commands:
  up NAME [flags]       create (or start) a sandbox VM and make the proxy serve it
  down NAME             stop the VM (state and disk are kept)
  destroy NAME [-y]     delete the VM and its state
  shell NAME [cmd...]   open a shell (or run a command) in the VM
  ls                    list the VMs asb manages
  doctor NAME [-boot]   verify the isolation of a running VM (-boot: also probe the boot window, ~4 min)
  proxy                 run the egress proxy in the foreground (normally started by "up")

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
	case "up":
		err = cmdUp(args)
	case "down":
		err = cmdDown(args)
	case "destroy":
		err = cmdDestroy(args)
	case "shell":
		err = cmdShell(args)
	case "ls":
		err = cmdLs(args)
	case "doctor":
		err = cmdDoctor(args)
	case "proxy":
		err = cmdProxy(args)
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
