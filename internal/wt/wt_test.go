package wt

import (
	"strings"
	"testing"
)

func TestSanitize(t *testing.T) {
	for in, want := range map[string]string{"feature/Login_2": "feature-login-2", "  X ": "x", "a--b": "a-b"} {
		if got, err := Sanitize(in); err != nil || got != want {
			t.Errorf("Sanitize(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := Sanitize("///"); err == nil {
		t.Error("a name without letters or digits must be rejected")
	}
	long, _ := Sanitize(strings.Repeat("ab-", 30))
	if len(long) > 30 || strings.HasSuffix(long, "-") {
		t.Errorf("long name: %q", long)
	}
}

func TestNewEnv(t *testing.T) {
	e, err := NewEnv("My_App", "feature/x", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if e.Project != "my-app-feature-x" || e.Domain != "feature-x.my-app.localhost" || e.Name != "feature-x" {
		t.Fatalf("%+v", e)
	}
	if !strings.Contains(e.File(), "COMPOSE_PROJECT_NAME=my-app-feature-x\n") {
		t.Error(e.File())
	}
}

const cfg = `{"services":{"traefik":{"ports":[{"mode":"ingress","target":443,"published":"443","protocol":"tcp"},{"target":80,"published":"80"}]},
"db":{"ports":[{"target":5432,"published":"5432"}]},"app":{"ports":[{"target":8080}]},"plain":{}}}`

func TestComposeConfigAndOverride(t *testing.T) {
	ports, err := ComposeConfig([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if len(ports["traefik"]) != 2 || len(ports["db"]) != 1 || len(ports["app"]) != 0 {
		t.Fatalf("%v", ports)
	}
	o := Override(ports)
	if !strings.Contains(o, "  traefik:\n    ports: !reset []") || !strings.Contains(o, "  db:\n") || strings.Contains(o, "app") {
		t.Fatalf("override:\n%s", o)
	}
	if !strings.Contains(Override(nil), "services: {}") {
		t.Error("empty override must stay valid YAML")
	}
}

func TestFindEntry(t *testing.T) {
	ports, _ := ComposeConfig([]byte(cfg))
	e, err := FindEntry(ports, "")
	if err != nil || e.Service != "traefik" || e.HTTPS != 443 || e.HTTP != 80 {
		t.Fatalf("%+v %v", e, err)
	}
	if _, err := FindEntry(ports, "db"); err == nil {
		t.Error("a configured entry that publishes neither 80 nor 443 must be rejected")
	}
	if _, err := FindEntry(map[string][]Port{"db": {{Target: 5432, Published: 5432}}}, ""); err == nil {
		t.Error("no entry must be an error")
	}
}

func TestEdgeDynamic(t *testing.T) {
	d := EdgeDynamic(Registration{Project: "app-a", Domain: "a.app.localhost", Container: "app-a-traefik-1", HTTPS: 443, HTTP: 80})
	for _, want := range []string{"HostSNIRegexp(`^(.+\\\\.)?a\\\\.app\\\\.localhost$`)", "passthrough: true", `address: "app-a-traefik-1:443"`, `url: "http://app-a-traefik-1:80"`, "entryPoints: [web]"} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %q in\n%s", want, d)
		}
	}
	if strings.Contains(EdgeDynamic(Registration{Project: "p", Domain: "d.localhost", Container: "c", HTTP: 80}), "tcp:") {
		t.Error("no TLS router without a TLS entry")
	}
}

func TestComposeFiles(t *testing.T) {
	has := func(m ...string) func(string) bool {
		return func(f string) bool {
			for _, x := range m {
				if x == f {
					return true
				}
			}
			return false
		}
	}
	got := ComposeFiles(nil, has("compose.yml", "compose.override.yml"))
	if len(got) != 2 || got[0] != "compose.yml" || got[1] != "compose.override.yml" {
		t.Fatalf("%v", got)
	}
	if ComposeFiles(nil, has()) != nil {
		t.Error("nothing found must give nil")
	}
	if got := ComposeFiles([]string{"x.yaml"}, has("compose.yaml")); got[0] != "x.yaml" {
		t.Error("configured files win")
	}
}

func TestHostPatternAndRuleID(t *testing.T) {
	got := EdgeDynamic(Registration{Host: "*.dev1.example.com", ID: "r-x-443", Project: "p", Container: "c", HTTPS: 8443})
	if !strings.Contains(got, `HostSNIRegexp(`+"`"+`^.+\\.dev1\\.example\\.com$`+"`"+`)`) {
		t.Fatalf("wildcard pattern wrong:\n%s", got)
	}
	if !strings.Contains(got, "r-x-443-tls") {
		t.Fatalf("router names must use the ID:\n%s", got)
	}
	if !ValidHost("*.dev1.example.com") || ValidHost("a`b.com") || ValidHost("") || ValidHost("A.com") {
		t.Fatal("ValidHost")
	}
	if RuleID("*.a.com", 443) != "r-wild-a-com-443" {
		t.Fatal(RuleID("*.a.com", 443))
	}
}

func TestAliases(t *testing.T) {
	cases := []struct {
		r    Registration
		want int
	}{
		{Registration{Host: "app.example.com"}, 1},
		{Registration{Host: "*.example.com"}, 0},
		{Registration{Host: "localhost"}, 0},
		{Registration{Domain: "feature-x.repo.localhost"}, 1},
	}
	for _, c := range cases {
		if got := len(c.r.Aliases()); got != c.want {
			t.Errorf("%+v: %d aliases, want %d", c.r, got, c.want)
		}
	}
}

func TestEnvFilesFollowComposesOwnDefault(t *testing.T) {
	has := func(names ...string) func(string) bool {
		return func(f string) bool {
			for _, n := range names {
				if n == f {
					return true
				}
			}
			return false
		}
	}
	cases := []struct {
		name       string
		configured []string
		files      []string
		exists     func(string) bool
		want       string
	}{
		{"compose file at the root", nil, []string{"compose.yaml"}, has(".env"), ".env"},
		{"compose file in a subdirectory", nil, []string{"deployer/local/docker-compose.yml"}, has("deployer/local/.env", ".env"), "deployer/local/.env"},
		{"nothing beside it, one at the root", nil, []string{"deployer/local/docker-compose.yml"}, has(".env"), ".env"},
		{"none at all", nil, []string{"compose.yaml"}, has(), ""},
		{"configured wins", []string{"a.env", "b.env"}, []string{"compose.yaml"}, has(".env"), "a.env b.env"},
	}
	for _, c := range cases {
		if got := strings.Join(EnvFiles(c.configured, c.files, c.exists), " "); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestFileWithExpandsAndQuotesTheProjectsVariables(t *testing.T) {
	e, _ := NewEnv("myapp", "TICKET-1234_local-env", "", "")
	got, err := e.FileWith(map[string]string{
		"SSO_FQDN": "sso.${WT_DOMAIN}", "REALM": "${WT_NAME}-realm", "KEEP": "${OTHER}", "http_proxy": "",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"COMPOSE_PROJECT_NAME=myapp-ticket-1234-local-env\n", "WT_DOMAIN=ticket-1234-local-env.myapp.localhost\n",
		"SSO_FQDN='sso.ticket-1234-local-env.myapp.localhost'\n", "REALM='ticket-1234-local-env-realm'\n",
		"KEEP='${OTHER}'\n", // not ours: left for compose
		"http_proxy=''\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Index(got, "COMPOSE_PROJECT_NAME") > strings.Index(got, "SSO_FQDN") {
		t.Error("asb's own names come first")
	}
	plain, err := e.FileWith(nil)
	if err != nil || plain != e.File() {
		t.Errorf("without variables the file is what it always was: %q %v", plain, err)
	}
}

func TestEnvVariablesThatWouldBreakOutOrHijackAreRefused(t *testing.T) {
	for name, c := range map[string][2]string{
		"asb's own":     {"WT_DOMAIN", "x"},
		"compose's":     {"COMPOSE_FILE", "x"},
		"loader":        {"LD_PRELOAD", "/tmp/x.so"},
		"path":          {"PATH", "/tmp"},
		"docker":        {"DOCKER_HOST", "tcp://x"},
		"bad name":      {"1ABC", "x"},
		"quote":         {"A", "it's"},
		"newline":       {"A", "a\nB=c"},
		"command subst": {"A", "$(id)"}, // fine on its own: it is quoted, see below
	} {
		err := CheckEnvVar(c[0], c[1])
		if name == "command subst" {
			if err != nil {
				t.Errorf("a quoted value is literal and may contain $: %v", err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: %s=%q must be refused", name, c[0], c[1])
		}
	}
	if err := CheckEnvVar("SSO_FQDN", "sso.example.com"); err != nil {
		t.Error(err)
	}
}

func TestNewEnvDomainBaseReplacesTheRepositoryName(t *testing.T) {
	e, err := NewEnv("myapp", "TICKET-1234_local-env", "example.localhost", "TICKET-1234")
	if err != nil || e.Domain != "ticket-1234.example.localhost" || e.Project != "myapp-ticket-1234-local-env" || e.Name != "ticket-1234-local-env" {
		t.Fatalf("the alias is only the host name; the project and name keep the worktree's own: %+v %v", e, err)
	}
	if e, err := NewEnv("r", "w", "", "Bad/Alias"); err != nil || e.Domain != "bad-alias.r.localhost" {
		t.Errorf("an alias is normalized like a worktree name: %+v %v", e, err)
	}
	for _, bad := range []string{"example.cloud", "*.localhost", "a b.localhost", "localhost", "evil.localhost.example.com"} {
		if _, err := NewEnv("r", "w", bad, ""); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}
