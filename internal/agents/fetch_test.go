package agents

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func targz(t *testing.T, entries []tar.Header, bodies map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		h := h
		body := bodies[h.Name]
		h.Size = int64(len(body))
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(body))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func goodPackage(t *testing.T) []byte {
	reg := func(n string) tar.Header { return tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o755} }
	return targz(t, []tar.Header{reg("bin/codex"), reg("bin/codex-code-mode-host"), reg("codex-package.json"),
		{Name: "codex", Typeflag: tar.TypeSymlink, Linkname: "bin/codex"}}, map[string]string{"bin/codex": "x", "bin/codex-code-mode-host": "y", "codex-package.json": "{}"})
}

func TestClaudeVerifiesTheChecksum(t *testing.T) {
	bin := []byte("claude-binary")
	good := sum(bin)
	for _, tc := range []struct {
		name, checksum string
		wantErr        bool
	}{{"matching", good, false}, {"mismatching", strings.Repeat("0", 64), true}, {"malformed", "zz", true}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/latest":
					fmt.Fprint(w, "2.1.5\n")
				case "/2.1.5/manifest.json":
					fmt.Fprintf(w, `{"platforms":{"linux-arm64":{"checksum":%q,"size":%d}}}`, tc.checksum, len(bin))
				case "/2.1.5/linux-arm64/claude":
					w.Write(bin)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			f := NewFetcher(t.TempDir())
			f.ClaudeBase = srv.URL
			a, err := f.Claude(context.Background(), "arm64")
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				if entries, _ := os.ReadDir(f.Dir); len(entries) != 0 {
					t.Error("a file that failed verification must not be left behind")
				}
				return
			}
			if err != nil || a.Version != "2.1.5" || a.Target != "linux-arm64" {
				t.Fatalf("%+v %v", a, err)
			}
			if st, _ := os.Stat(a.Path); st.Mode().Perm() != 0o755 {
				t.Errorf("mode %v", st.Mode())
			}
		})
	}
}

func TestClaudeRejectsAnUnexpectedVersionAndArch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<html>error page</html>") }))
	defer srv.Close()
	f := NewFetcher(t.TempDir())
	f.ClaudeBase = srv.URL
	if _, err := f.Claude(context.Background(), "arm64"); err == nil {
		t.Error("an HTML page must not be accepted as a version")
	}
	if _, err := f.Claude(context.Background(), "riscv"); err == nil {
		t.Error("an unsupported architecture must be rejected")
	}
}

func TestCodexVerifiesTheChecksumAndTheArchive(t *testing.T) {
	pkg := goodPackage(t)
	serve := func(pkg []byte, checksum string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/repos/openai/codex/releases/latest":
				fmt.Fprint(w, `{"tag_name":"rust-v0.9.1"}`)
			case strings.HasSuffix(r.URL.Path, "codex-package_SHA256SUMS"):
				fmt.Fprintf(w, "%s  codex-package-x86_64-unknown-linux-musl.tar.gz\n", checksum)
			case strings.HasSuffix(r.URL.Path, "codex-package-x86_64-unknown-linux-musl.tar.gz"):
				w.Write(pkg)
			default:
				http.NotFound(w, r)
			}
		}))
	}
	srv := serve(pkg, sum(pkg))
	defer srv.Close()
	f := NewFetcher(t.TempDir())
	f.GitHubAPI, f.GitHubDownload = srv.URL, srv.URL
	a, err := f.Codex(context.Background(), "amd64")
	if err != nil || a.Version != "0.9.1" || a.Target != "x86_64-unknown-linux-musl" {
		t.Fatalf("%+v %v", a, err)
	}
	bad := serve(pkg, strings.Repeat("a", 64))
	defer bad.Close()
	f2 := NewFetcher(t.TempDir())
	f2.GitHubAPI, f2.GitHubDownload = bad.URL, bad.URL
	if _, err := f2.Codex(context.Background(), "amd64"); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Errorf("a wrong checksum must be refused: %v", err)
	}
	if entries, _ := os.ReadDir(f2.Dir); len(entries) != 0 {
		t.Error("a file that failed verification must not be left behind")
	}
}

func TestValidatePackageRefusesDangerousArchives(t *testing.T) {
	reg := func(n string) tar.Header { return tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644} }
	base := []tar.Header{reg("bin/codex"), reg("bin/codex-code-mode-host"), reg("codex-package.json")}
	cases := map[string][]tar.Header{
		"absolute path":        append([]tar.Header{reg("/etc/cron.d/x")}, base...),
		"parent traversal":     append([]tar.Header{reg("../escape")}, base...),
		"nested traversal":     append([]tar.Header{reg("a/../../escape")}, base...),
		"absolute symlink":     append([]tar.Header{{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}, base...),
		"escaping symlink":     append([]tar.Header{{Name: "a/l", Typeflag: tar.TypeSymlink, Linkname: "../../x"}}, base...),
		"device file":          append([]tar.Header{{Name: "dev", Typeflag: tar.TypeChar}}, base...),
		"missing codex":        {reg("bin/codex-code-mode-host"), reg("codex-package.json")},
		"missing the manifest": {reg("bin/codex"), reg("bin/codex-code-mode-host")},
	}
	for name, entries := range cases {
		p := filepath.Join(t.TempDir(), "p.tar.gz")
		os.WriteFile(p, targz(t, entries, nil), 0o600)
		if err := ValidatePackage(p); err == nil {
			t.Errorf("%s: the archive must be refused", name)
		}
	}
	p := filepath.Join(t.TempDir(), "ok.tar.gz")
	os.WriteFile(p, goodPackage(t), 0o600)
	if err := ValidatePackage(p); err != nil {
		t.Errorf("a good package was refused: %v", err)
	}
}
