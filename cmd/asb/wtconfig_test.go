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

func TestAsbWtEnvAppliesMainEnvInTheMainCheckoutOnly(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(root, ".git"), 0o755)
	os.MkdirAll(filepath.Join(root, "deployer", "local"), 0o755)
	os.MkdirAll(filepath.Join(root, ".asb"), 0o755)
	os.WriteFile(filepath.Join(root, ".asb", "main.env"),
		[]byte("# ports kept off 443\nLB_HTTP_PORT=18880\nLB_HTTPS_PORT=\"18843\"\nASB_WT_ACTIVE=1\nbad name=x\n"), 0o644)
	other := t.TempDir()
	// a worktree is a directory whose .git is a file, and it must not inherit the main checkout's values
	wt := makeWorktree(t, "")
	os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: x\n"), 0o644)
	os.MkdirAll(filepath.Join(wt, ".asb"), 0o755)
	os.WriteFile(filepath.Join(wt, ".asb", "main.env"), []byte("LB_HTTP_PORT=1\n"), 0o644)

	script := filepath.Join(t.TempDir(), "asb-wt-env")
	os.WriteFile(script, wtEnvScript, 0o755)
	probe := `step() { cd "$1"; eval "$(bash "$S")"; echo "$1 ${LB_HTTP_PORT-unset} ${LB_HTTPS_PORT-unset} ${ASB_WT_ACTIVE-unset} ${ASB_MAIN_ENV-unset}"; }
step "$2/deployer/local"; step "$3"; step "$2"; step "$4"; step "$2"`
	cmd := exec.Command("bash", "-c", probe, "_", root, root, other, wt)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "S=" + script}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := []string{
		root + "/deployer/local 18880 18843 unset LB_HTTP_PORT LB_HTTPS_PORT", // below the root counts, and reserved or invalid names are skipped
		other + " unset unset unset unset",                                    // leaving removes exactly what was set
		root + " 18880 18843 unset LB_HTTP_PORT LB_HTTPS_PORT",
		wt + " unset unset 1 unset", // a worktree gets its own environment, not main's
		root + " 18880 18843 unset LB_HTTP_PORT LB_HTTPS_PORT",
	}
	got := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(got) != len(want) {
		t.Fatalf("%q", out)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("step %d:\n got %q\nwant %q", i, got[i], want[i])
		}
	}
}
