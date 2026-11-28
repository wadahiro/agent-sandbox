// Package home resolves the directories asb keeps its state in.
//
// Everything lives under one root (ASB_HOME, default ~/.local/share/asb):
//
//	ca/                 proxy CA (the private key must stay on the host)
//	proxy/config.json   proxy main configuration
//	proxy/profiles.d/   one <vm>.json per VM, reloaded by the proxy on SIGHUP
//	proxy/proxy.{pid,log}
//	vms/<name>/         state.json and the generated lima.yaml of one VM
//
// Note: other VMs that mount the host home directory (for example a general purpose Lima VM)
// can read this tree. Do not mount the home directory into VMs that run untrusted code.
package home

import (
	"os"
	"path/filepath"
)

func Root() string {
	if v := os.Getenv("ASB_HOME"); v != "" {
		return v
	}
	h, err := os.UserHomeDir()
	if err != nil {
		h = "."
	}
	return filepath.Join(h, ".local", "share", "asb")
}

func CADir() string             { return filepath.Join(Root(), "ca") }
func ProxyDir() string          { return filepath.Join(Root(), "proxy") }
func ProxyConfig() string       { return filepath.Join(ProxyDir(), "config.json") }
func ProfilesDir() string       { return filepath.Join(ProxyDir(), "profiles.d") }
func ProxyPID() string          { return filepath.Join(ProxyDir(), "proxy.pid") }
func ProxyLog() string          { return filepath.Join(ProxyDir(), "proxy.log") }
func VMsDir() string            { return filepath.Join(Root(), "vms") }
func VMDir(n string) string     { return filepath.Join(VMsDir(), n) }
func StateFile(n string) string { return filepath.Join(VMDir(n), "state.json") }
func LimaYAML(n string) string  { return filepath.Join(VMDir(n), "lima.yaml") }
