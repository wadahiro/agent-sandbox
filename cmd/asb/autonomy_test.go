package main

import (
	"strings"
	"testing"
)

func TestAutonomyClaude(t *testing.T) {
	if a := autonomyArgsClaude("ask", nil); len(a) != 0 {
		t.Fatalf("ask must add nothing: %v", a)
	}
	if a := strings.Join(autonomyArgsClaude("full", nil), " "); a != "--permission-mode bypassPermissions" {
		t.Fatalf("full: %q", a)
	}
	if a := strings.Join(autonomyArgsClaude("auto", nil), " "); a != "--permission-mode auto" {
		t.Fatalf("auto: %q", a)
	}
	a := autonomyArgsClaude("allowlist", nil)
	if len(a) != 4 || a[1] != "dontAsk" || a[2] != "--allowedTools" || !strings.Contains(a[3], "Bash(asb-logged -- mvn:*)") {
		t.Fatalf("allowlist: %v", a)
	}
	if strings.Contains(a[3], "Bash(asb-logged:*)") || strings.Contains(a[3], "Bash(mise:*)") {
		t.Fatalf("wrappers must not be allowed as a whole: %q", a[3])
	}
	if strings.Contains(a[3], "git push") || strings.Contains(a[3], "curl") {
		t.Fatalf("allowlist must not allow push or curl: %q", a[3])
	}
	// The caller's own choice wins.
	if a := autonomyArgsClaude("full", []string{"--permission-mode", "plan"}); len(a) != 0 {
		t.Fatalf("explicit flag must win: %v", a)
	}
	if a := autonomyArgsClaude("full", []string{"-p", "x", "--dangerously-skip-permissions"}); len(a) != 0 {
		t.Fatalf("explicit flag must win: %v", a)
	}
}

func TestAutonomyCodex(t *testing.T) {
	if a := strings.Join(autonomyArgsCodex("full", nil), " "); a != "--dangerously-bypass-approvals-and-sandbox" {
		t.Fatalf("full: %q", a)
	}
	// Codex's sandbox cannot start in the VM, so the other levels must switch it off and keep approvals.
	for _, lvl := range []string{"ask", "edits", "allowlist", "auto"} {
		if a := strings.Join(autonomyArgsCodex(lvl, nil), " "); a != "-s danger-full-access -a on-request" {
			t.Fatalf("%s: %q", lvl, a)
		}
	}
	if a := autonomyArgsCodex("full", []string{"-s", "read-only"}); len(a) != 0 {
		t.Fatalf("explicit flag must win: %v", a)
	}
}
