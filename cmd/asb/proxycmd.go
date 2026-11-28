package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wadahiro/agent-sandbox/internal/home"
	"github.com/wadahiro/agent-sandbox/internal/proxy"
)

// cmdProxy runs the proxy in the foreground. SIGHUP re-reads the configuration (profiles can be added,
// removed or changed without a restart); SIGINT/SIGTERM stop it.
func cmdProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	cfgPath := fs.String("config", home.ProxyConfig(), "configuration file (JSON)")
	debug := fs.Bool("debug", false, "debug logging (never logs tokens)")
	fs.Parse(args)
	cfg, err := proxy.LoadConfig(*cfgPath)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	lvl := slog.LevelInfo
	if *debug {
		lvl = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	s := proxy.New(cfg, log)
	addrs, err := s.Start()
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	for name, a := range addrs {
		log.Info("listening", "profile", name, "addr", a)
	}
	log.Info("ca", "pem", filepath.Join(cfg.CA.Dir, "ca.pem"))
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for sg := range sig {
		if sg != syscall.SIGHUP {
			break
		}
		next, err := proxy.LoadConfig(*cfgPath)
		if err != nil {
			log.Error("reload: keeping the current configuration", "err", err.Error())
			continue
		}
		if _, err := s.Reload(next); err != nil {
			log.Error("reload finished with errors", "err", err.Error())
			continue
		}
		log.Info("reloaded", "profiles", len(next.Profiles))
	}
	s.Close()
	return nil
}

// ---- daemon management used by "up" / "destroy" ----

func ensureProxyConfig() error {
	for _, d := range []string{home.ProxyDir(), home.ProfilesDir(), home.CADir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if _, err := os.Stat(home.ProxyConfig()); err == nil {
		return nil
	}
	cfg := proxy.Config{
		CA: proxy.CAConfig{Dir: home.CADir(), NameConstraints: true,
			// The CA may only ever issue certificates for the hosts whose traffic is decrypted.
			PermittedDNS: []string{"api.anthropic.com", "chatgpt.com"}},
		ProfilesDir: home.ProfilesDir(),
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return os.WriteFile(home.ProxyConfig(), b, 0o600)
}

func readPID() int {
	b, err := os.ReadFile(home.ProxyPID())
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// proxyAlive is true when pid is a running "asb proxy" (a recycled pid of another program does not count).
func proxyAlive(pid int) bool {
	if pid <= 0 || syscall.Kill(pid, 0) != nil {
		return false
	}
	out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "command=").Output()
	return err == nil && strings.Contains(string(out), " proxy")
}

// ensureProxy starts the proxy if it is not running, or tells the running one to reload its profiles.
func ensureProxy() error {
	if err := ensureProxyConfig(); err != nil {
		return err
	}
	if pid := readPID(); proxyAlive(pid) {
		return syscall.Kill(pid, syscall.SIGHUP)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	logf, err := os.OpenFile(home.ProxyLog(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(exe, "proxy", "-config", home.ProxyConfig())
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := os.WriteFile(home.ProxyPID(), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// writeProfile (atomically) writes the proxy profile of a VM.
func writeProfile(name string, pc proxy.ProfileConfig) error {
	if err := os.MkdirAll(home.ProfilesDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(pc, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(home.ProfilesDir(), "."+name+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(home.ProfilesDir(), name+".json"))
}

func removeProfile(name string) error {
	err := os.Remove(filepath.Join(home.ProfilesDir(), name+".json"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// waitListening waits until the host accepts connections on 127.0.0.1:port.
func waitListening(port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
		if err == nil {
			c.Close()
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("the proxy did not start listening on port %d (see %s)", port, home.ProxyLog())
}
