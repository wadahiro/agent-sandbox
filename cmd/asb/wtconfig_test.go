package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeWtYAML(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, ".asb"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".asb", "worktree.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWorktreeConfigComesFromTheWorktreeBeforeTheMainCheckout(t *testing.T) {
	root, wt := t.TempDir(), t.TempDir()
	writeWtYAML(t, root, "entry: from-root\ninit: root.sh\n")
	c, err := loadWtConfig(wt, root) // the worktree has none yet: the main checkout's file applies
	if err != nil || c.Entry != "from-root" {
		t.Fatalf("fallback: %+v %v", c, err)
	}
	writeWtYAML(t, wt, "entry: from-branch\n")
	c, err = loadWtConfig(wt, root)
	if err != nil || c.Entry != "from-branch" || c.Init != "" {
		t.Fatalf("a file committed on the branch must win as a whole, not be merged: %+v %v", c, err)
	}
	if c, err = loadWtConfig(t.TempDir(), t.TempDir()); err != nil || c.Entry != "" {
		t.Fatalf("no file anywhere is an empty config: %+v %v", c, err)
	}
	writeWtYAML(t, wt, "entry: [broken\n")
	if _, err := loadWtConfig(wt, root); err == nil || !strings.Contains(err.Error(), "worktree.yaml") {
		t.Errorf("a broken file must be reported with its path: %v", err)
	}
}

// runWtEnv evaluates what the asb-wt-env script prints in dir, as a shell does, and returns the value of each variable.
func runWtEnv(t *testing.T, dir string, vars ...string) map[string]string {
	t.Helper()
	script := filepath.Join(t.TempDir(), "asb-wt-env")
	if err := os.WriteFile(script, wtEnvScript, 0o755); err != nil {
		t.Fatal(err)
	}
	probe := `eval "$(bash "$1")"; for v in "${@:2}"; do printf '%s=%s\n' "$v" "${!v}"; done`
	cmd := exec.Command("bash", append([]string{"-c", probe, "_", script}, vars...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			got[k] = v
		}
	}
	return got
}

func makeWorktree(t *testing.T, envFilesList string) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir()) // the script reports the real path, which differs on macOS
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(d, ".data")
	os.MkdirAll(data, 0o755)
	os.WriteFile(filepath.Join(data, "worktree.env"), []byte("COMPOSE_PROJECT_NAME=repo-wt\nWT_NAME=wt\nWT_DOMAIN=wt.repo.localhost\nSSO_FQDN='sso.wt.repo.localhost'\n"), 0o644)
	os.WriteFile(filepath.Join(data, "compose.files"), []byte(d+"/deployer/local/docker-compose.yml\n"), 0o644)
	if envFilesList != "" {
		os.WriteFile(filepath.Join(data, "compose.env-files"), []byte(strings.ReplaceAll(envFilesList, "DIR", d)), 0o644)
	}
	return d
}

func TestAsbWtEnvOutsideAWorktreeSetsNothing(t *testing.T) {
	if got := runWtEnv(t, t.TempDir(), "COMPOSE_ENV_FILES", "WT_DOMAIN"); got["COMPOSE_ENV_FILES"] != "" || got["WT_DOMAIN"] != "" {
		t.Errorf("%v", got)
	}
}

func TestAsbWtEnvReadsTheSavedEnvFiles(t *testing.T) {
	d := makeWorktree(t, "DIR/deployer/local/.env\nDIR/.data/worktree.env\n")
	got := runWtEnv(t, d, "COMPOSE_ENV_FILES", "WT_DOMAIN", "SSO_FQDN")
	if got["COMPOSE_ENV_FILES"] != d+"/deployer/local/.env,"+d+"/.data/worktree.env" || got["WT_DOMAIN"] != "wt.repo.localhost" {
		t.Errorf("%v", got)
	}
	if got["SSO_FQDN"] != "" {
		t.Error("variables of the env file reach compose through the env files, not through the shell")
	}
}

func TestAsbWtEnvStillUnderstandsWorktreesMadeBeforeTheListWasSaved(t *testing.T) {
	d := makeWorktree(t, "")
	os.WriteFile(filepath.Join(d, ".env"), []byte("A=1\n"), 0o644)
	if got := runWtEnv(t, d, "COMPOSE_ENV_FILES"); got["COMPOSE_ENV_FILES"] != d+"/.env,"+d+"/.data/worktree.env" {
		t.Errorf("%v", got)
	}
	os.Remove(filepath.Join(d, ".env"))
	if got := runWtEnv(t, d, "COMPOSE_ENV_FILES"); got["COMPOSE_ENV_FILES"] != d+"/.data/worktree.env" {
		t.Errorf("%v", got)
	}
}

func TestComposeConfigJSONIsNotMixedWithComposeWarnings(t *testing.T) {
	fake := `docker() { echo 'level=warning msg="variable is not set"' >&2; echo '{"services":{}}'; }
` + composeConfigScript
	out, err := exec.Command("bash", "-c", fake).Output() // stdout only, as a caller that parses JSON needs
	if err != nil || strings.TrimSpace(string(out)) != `{"services":{}}` {
		t.Fatalf("%q %v", out, err)
	}
	failing := `docker() { echo 'no such file: .env-secret' >&2; return 1; }
` + composeConfigScript
	both, err := exec.Command("bash", "-c", failing).CombinedOutput()
	if err == nil || !strings.Contains(string(both), ".env-secret") {
		t.Errorf("a failure must show compose's message: %q %v", both, err)
	}
}
