package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func profileAllowing(name string, port int) ProfileConfig {
	return ProfileConfig{Name: name, Listen: "127.0.0.1:0",
		Allow: []AllowConfig{{Host: `^127\.0\.0\.1$`, Ports: []int{port}}}}
}

func connectOK(t *testing.T, proxyAddr string, echoPort int) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	target := fmt.Sprintf("127.0.0.1:%d", echoPort)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 12)
	if _, err := io.ReadFull(c, buf); err != nil {
		return false
	}
	return string(buf[9:12]) == "200"
}

func TestReloadAddsRemovesAndRestartsProfiles(t *testing.T) {
	ln := echoServer(t)
	port := portOf(ln)
	cfg := &Config{CA: CAConfig{Dir: t.TempDir()}, Profiles: []ProfileConfig{profileAllowing("a", port)}}
	s := New(cfg, nil)
	s.AllowLoopback = true
	addrs, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	aAddr := addrs["a"]
	if !connectOK(t, aAddr, port) {
		t.Fatal("profile a should allow the echo port")
	}

	// A connection that is already open must survive a reload that does not touch its profile.
	open, err := net.Dial("tcp", aAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	target := fmt.Sprintf("127.0.0.1:%d", port)
	fmt.Fprintf(open, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	hdr := make([]byte, 39)
	io.ReadFull(open, hdr)

	// add b
	cfg2 := &Config{CA: cfg.CA, Profiles: []ProfileConfig{profileAllowing("a", port), profileAllowing("b", port)}}
	addrs, err = s.Reload(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	if addrs["a"] != aAddr {
		t.Fatalf("an unchanged profile must keep its listener: %s -> %s", aAddr, addrs["a"])
	}
	if !connectOK(t, addrs["b"], port) {
		t.Fatal("the added profile should work")
	}
	open.Write([]byte("still-open"))
	buf := make([]byte, 10)
	open.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(open, buf); err != nil || string(buf) != "still-open" {
		t.Fatalf("the established tunnel of an unchanged profile was cut: %v %q", err, buf)
	}

	// change b (deny the port): it is restarted and now refuses
	cfg3 := &Config{CA: cfg.CA, Profiles: []ProfileConfig{profileAllowing("a", port), profileAllowing("b", port+1)}}
	addrs, err = s.Reload(cfg3)
	if err != nil {
		t.Fatal(err)
	}
	if connectOK(t, addrs["b"], port) {
		t.Fatal("the changed profile must use the new allow list")
	}

	// remove a: its listener goes away, b stays
	addrs, err = s.Reload(&Config{CA: cfg.CA, Profiles: []ProfileConfig{profileAllowing("b", port+1)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := addrs["a"]; ok {
		t.Fatal("removed profile still listed")
	}
	if c, err := net.DialTimeout("tcp", aAddr, 300*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("removed profile still listens")
	}
}

func TestLoadConfigReadsProfilesDir(t *testing.T) {
	dir := t.TempDir()
	pdir := filepath.Join(dir, "profiles.d")
	os.MkdirAll(pdir, 0o700)
	for _, n := range []string{"b", "a"} {
		b, _ := json.Marshal(ProfileConfig{Name: n, Listen: "127.0.0.1:0"})
		os.WriteFile(filepath.Join(pdir, n+".json"), b, 0o600)
	}
	main, _ := json.Marshal(Config{CA: CAConfig{Dir: dir}, ProfilesDir: pdir})
	os.WriteFile(filepath.Join(dir, "config.json"), main, 0o600)
	cfg, err := LoadConfig(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Profiles) != 2 || cfg.Profiles[0].Name != "a" {
		t.Fatalf("profiles = %+v", cfg.Profiles)
	}
	// an empty profiles directory is valid (the daemon can start before the first VM exists)
	os.Remove(filepath.Join(pdir, "a.json"))
	os.Remove(filepath.Join(pdir, "b.json"))
	if _, err := LoadConfig(filepath.Join(dir, "config.json")); err != nil {
		t.Fatalf("empty profiles dir: %v", err)
	}
}
