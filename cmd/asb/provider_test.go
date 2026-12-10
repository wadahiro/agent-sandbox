package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wadahiro/agent-sandbox/internal/vm"
)

func litellmProvider() *vm.Provider {
	return &vm.Provider{BaseURL: "http://gw.example.com", Host: "gw.example.com", KeyFile: "/k",
		Env: map[string]string{"ANTHROPIC_DEFAULT_SONNET_MODEL": "team-sonnet", "ANTHROPIC_DEFAULT_HAIKU_MODEL": "team'haiku",
			"CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY": "1", "TEAM_NOTE": "it's fine"}}
}

func TestSaaSWrapperKeepsTheOriginalDirectoryAndSetsNoGateway(t *testing.T) {
	w := claudeWrapper("dev", vm.SaaS, nil, "", "")
	for _, want := range []string{`CLAUDE_CONFIG_DIR="$HOME/.asb/claude"`, `NODE_EXTRA_CA_CERTS="$HOME/.asb/ca.pem"`, "asb-wt-env", wrapperMarker, "export ASB_PROJECT='dev'"} {
		if !strings.Contains(w, want) {
			t.Errorf("missing %q in:\n%s", want, w)
		}
	}
	for _, not := range []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"} {
		if strings.Contains(w, not) {
			t.Errorf("SaaS must not set %s", not)
		}
	}
}

func TestGatewayWrapperUsesItsOwnDirectoryAndTheDummyKey(t *testing.T) {
	w := claudeWrapper("dev", "litellm", litellmProvider(), "sk-asb-dummy-abc", "")
	for _, want := range []string{
		`CLAUDE_CONFIG_DIR="$HOME/.asb/claude-litellm"`,
		"ANTHROPIC_BASE_URL='http://gw.example.com'",
		"ANTHROPIC_AUTH_TOKEN='sk-asb-dummy-abc'",
		"unset ANTHROPIC_API_KEY", // x-api-key would bypass the proxy's swap
		"export ANTHROPIC_DEFAULT_SONNET_MODEL='team-sonnet'",
		`export ANTHROPIC_DEFAULT_HAIKU_MODEL='team'\''haiku'`,
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		"export CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY='1'",
		`export TEAM_NOTE='it'\''s fine'`,
	} {
		if !strings.Contains(w, want) {
			t.Errorf("missing %q in:\n%s", want, w)
		}
	}
	if strings.Contains(w, "OPUS") {
		t.Error("a variable that asb.yaml does not set must be left to Claude Code")
	}
}

func TestWrappersAreValidShellAndExportWhatTheyPromise(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// stand-ins for the real claude and for asb-wt-env: claude prints what it was started with
	os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\nprintf '%s|%s|%s|%s\\n' \"$CLAUDE_CONFIG_DIR\" \"$ANTHROPIC_BASE_URL\" \"$ANTHROPIC_AUTH_TOKEN\" \"$*\"\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "asb-wt-env"), []byte("#!/bin/sh\n:\n"), 0o755)
	for provider, pv := range map[string]*vm.Provider{vm.SaaS: nil, "litellm": litellmProvider()} {
		script := filepath.Join(dir, "claude-"+provider)
		if err := os.WriteFile(script, []byte(claudeWrapper("dev", provider, pv, "sk-asb-dummy-abc", "")), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", script, "--version")
		cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "ANTHROPIC_API_KEY=must-be-dropped"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", provider, err, out)
		}
		got := strings.TrimSpace(string(out))
		want := home + "/.asb/claude||| --version"
		if provider == "litellm" {
			want = home + "/.asb/claude-litellm|http://gw.example.com|sk-asb-dummy-abc| --version"
		}
		if got != strings.Replace(want, "| --version", "|--version", 1) {
			t.Errorf("%s: got %q want %q", provider, got, want)
		}
		if _, err := os.Stat(filepath.Join(home, ".asb", "claude-"+provider)); provider != vm.SaaS && err != nil {
			t.Errorf("the config directory must be created: %v", err)
		}
	}
}

func TestProviderKeyProblems(t *testing.T) {
	dir := t.TempDir()
	missing := vm.Provider{KeyFile: filepath.Join(dir, "none")}
	if err := providerKeyProblem(missing); err == nil || !strings.Contains(err.Error(), "never goes into the VM") {
		t.Errorf("missing: %v", err)
	}
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, nil, 0o600)
	if err := providerKeyProblem(vm.Provider{KeyFile: empty}); err == nil {
		t.Error("an empty key file must be refused")
	}
	ok := filepath.Join(dir, "key")
	os.WriteFile(ok, []byte("sk-real\n"), 0o600)
	if err := providerKeyProblem(vm.Provider{KeyFile: ok}); err != nil {
		t.Errorf("a key file is fine: %v", err)
	}
}

func TestWrapperWorksBeforeAsbWtEnvHasBeenInstalled(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	bin := filepath.Join(home, ".local", "bin")
	os.MkdirAll(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\necho started\n"), 0o755)
	script := filepath.Join(dir, "claude-saas")
	os.WriteFile(script, []byte(claudeWrapper("dev", vm.SaaS, nil, "", "")), 0o755)
	cmd := exec.Command("bash", script)
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "started" {
		t.Fatalf("typing claude-saas in a VM that asb run has not prepared yet must still start Claude Code: %v %q", err, out)
	}
}

func TestWrapperAppliesTheAutonomyOfTheVMUnlessTheCallerHasItsOwn(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	bin := filepath.Join(home, ".local", "bin")
	os.MkdirAll(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\"\n"), 0o755)
	script := filepath.Join(dir, "claude-saas")
	run := func(autonomy string, env []string, args ...string) string {
		os.WriteFile(script, []byte(claudeWrapper("dev", vm.SaaS, nil, "", autonomy)), 0o755)
		cmd := exec.Command("bash", append([]string{script}, args...)...)
		cmd.Env = append([]string{"HOME=" + home, "PATH=/usr/bin:/bin"}, env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := run("edits", nil, "hello"); got != "hello --permission-mode acceptEdits" {
		t.Errorf("edits: %q", got)
	}
	if got := run("ask", nil, "hello"); got != "hello" {
		t.Errorf("ask adds nothing: %q", got)
	}
	if got := run("", nil, "hello"); got != "hello" {
		t.Errorf("unset means ask: %q", got)
	}
	if got := run("full", nil, "--permission-mode", "plan"); got != "--permission-mode plan" {
		t.Errorf("the caller's own flag wins: %q", got)
	}
	if got := run("full", []string{"ASB_AUTONOMY_APPLIED=1"}, "x"); got != "x" {
		t.Errorf("asb run has applied its own: %q", got)
	}
	if got := run("allowlist", nil, "hello"); !strings.HasPrefix(got, "hello --permission-mode dontAsk --allowedTools ") || !strings.Contains(got, "Bash(git checkout:*)") {
		t.Errorf("allowlist: %q", got)
	}
}
