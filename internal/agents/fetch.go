// Package agents fetches coding-agent releases on the host and verifies them before anything is copied into a sandbox VM.
// Distribution hosts are therefore never part of a VM's runtime allow list.
package agents

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Artifact is a verified file on the host.
type Artifact struct {
	Name    string // "claude" or "codex"
	Version string
	Target  string // platform / target triple the artifact was built for
	Path    string
}

// Fetcher downloads releases into Dir. The URLs are fields so that tests can point them at a local server.
type Fetcher struct {
	Client         *http.Client
	Dir            string
	ClaudeBase     string // https://downloads.claude.ai/claude-code-releases
	GitHubAPI      string // https://api.github.com
	GitHubDownload string // https://github.com
	Log            func(format string, args ...any)
}

func NewFetcher(dir string) *Fetcher {
	return &Fetcher{
		// This runs on the host, on the user's own network, so the host's proxy environment is honoured.
		Client:         &http.Client{Timeout: 15 * time.Minute, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 30 * time.Second}},
		Dir:            dir,
		ClaudeBase:     "https://downloads.claude.ai/claude-code-releases",
		GitHubAPI:      "https://api.github.com",
		GitHubDownload: "https://github.com",
		Log:            func(string, ...any) {},
	}
}

func (f *Fetcher) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "asb")
	res, err := f.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: http %d", url, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("GET %s: response too large", url)
	}
	return b, nil
}

// download streams url to dest and returns the SHA-256 of what was written.
func (f *Fetcher) download(ctx context.Context, url, dest string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "asb")
	res, err := f.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: http %d", url, res.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return "", err
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), res.Body); err != nil {
		out.Close()
		os.Remove(dest)
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+.][0-9A-Za-z.-]+)?$`)

// Claude downloads the native Claude Code binary for a Linux VM (arch is "arm64" or "amd64") and verifies it
// against the checksum in the release manifest.
func (f *Fetcher) Claude(ctx context.Context, arch string) (*Artifact, error) {
	platform := map[string]string{"arm64": "linux-arm64", "amd64": "linux-x64"}[arch]
	if platform == "" {
		return nil, fmt.Errorf("unsupported architecture %q", arch)
	}
	vb, err := f.get(ctx, f.ClaudeBase+"/latest", 256)
	if err != nil {
		return nil, err
	}
	version := strings.TrimSpace(string(vb))
	if !versionRE.MatchString(version) {
		return nil, fmt.Errorf("unexpected version %q from the release server", version)
	}
	mb, err := f.get(ctx, fmt.Sprintf("%s/%s/manifest.json", f.ClaudeBase, version), 4<<20)
	if err != nil {
		return nil, err
	}
	var manifest struct {
		Platforms map[string]struct {
			Checksum string `json:"checksum"`
			Size     int64  `json:"size"`
		} `json:"platforms"`
	}
	if err := json.Unmarshal(mb, &manifest); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	p := manifest.Platforms[platform]
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(p.Checksum) {
		return nil, fmt.Errorf("platform %s is not in the manifest of %s", platform, version)
	}
	dest := filepath.Join(f.Dir, fmt.Sprintf("claude-%s-%s", version, platform))
	sum := fileSum(dest)
	if sum != p.Checksum {
		f.Log("downloading Claude Code %s (%s)...", version, platform)
		if sum, err = f.download(ctx, fmt.Sprintf("%s/%s/%s/claude", f.ClaudeBase, version, platform), dest); err != nil {
			return nil, err
		}
	} else {
		f.Log("Claude Code %s is already downloaded and verified", version)
	}
	if sum != p.Checksum {
		os.Remove(dest)
		return nil, fmt.Errorf("checksum mismatch for Claude Code %s: expected %s, got %s", version, p.Checksum, sum)
	}
	if st, err := os.Stat(dest); err != nil || (p.Size > 0 && st.Size() != p.Size) {
		os.Remove(dest)
		return nil, fmt.Errorf("size mismatch for Claude Code %s", version)
	}
	if err := os.Chmod(dest, 0o755); err != nil {
		return nil, err
	}
	return &Artifact{Name: "claude", Version: version, Target: platform, Path: dest}, nil
}

// CodexTarget maps a VM architecture to the Rust target the Codex package is published for.
func CodexTarget(arch string) (string, error) {
	t := map[string]string{"arm64": "aarch64-unknown-linux-musl", "amd64": "x86_64-unknown-linux-musl"}[arch]
	if t == "" {
		return "", fmt.Errorf("unsupported architecture %q", arch)
	}
	return t, nil
}

// Codex downloads the complete Codex package (the standalone binary alone cannot run the interactive mode),
// verifies it against the published SHA256SUMS and inspects the archive.
func (f *Fetcher) Codex(ctx context.Context, arch string) (*Artifact, error) {
	target, err := CodexTarget(arch)
	if err != nil {
		return nil, err
	}
	rb, err := f.get(ctx, f.GitHubAPI+"/repos/openai/codex/releases/latest", 8<<20)
	if err != nil {
		return nil, err
	}
	var rel struct {
		Tag string `json:"tag_name"`
	}
	if err := json.Unmarshal(rb, &rel); err != nil {
		return nil, err
	}
	version := strings.TrimPrefix(rel.Tag, "rust-v")
	if !versionRE.MatchString(version) {
		return nil, fmt.Errorf("unexpected release tag %q", rel.Tag)
	}
	base := fmt.Sprintf("%s/openai/codex/releases/download/%s", f.GitHubDownload, rel.Tag)
	asset := fmt.Sprintf("codex-package-%s.tar.gz", target)
	sums, err := f.get(ctx, base+"/codex-package_SHA256SUMS", 1<<20)
	if err != nil {
		return nil, err
	}
	want := ""
	for _, l := range strings.Split(string(sums), "\n") {
		if fs := strings.Fields(l); len(fs) == 2 && strings.TrimPrefix(fs[1], "*") == asset {
			want = fs[0]
		}
	}
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(want) {
		return nil, fmt.Errorf("%s is not listed in codex-package_SHA256SUMS", asset)
	}
	dest := filepath.Join(f.Dir, fmt.Sprintf("codex-%s-%s.tar.gz", version, target))
	got := fileSum(dest)
	if got != want {
		f.Log("downloading Codex %s (%s, ~200 MB)...", version, target)
		if got, err = f.download(ctx, base+"/"+asset, dest); err != nil {
			return nil, err
		}
	} else {
		f.Log("Codex %s is already downloaded and verified", version)
	}
	if got != want {
		os.Remove(dest)
		return nil, fmt.Errorf("checksum mismatch for Codex %s: expected %s, got %s", version, want, got)
	}
	if err := ValidatePackage(dest); err != nil {
		os.Remove(dest)
		return nil, err
	}
	return &Artifact{Name: "codex", Version: version, Target: target, Path: dest}, nil
}

// ValidatePackage refuses an archive that could write outside its destination or that lacks what a Codex package needs.
func ValidatePackage(archive string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	need := map[string]bool{"bin/codex": false, "bin/codex-code-mode-host": false, "codex-package.json": false}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if path.IsAbs(h.Name) || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("archive entry escapes its directory: %q", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeSymlink, tar.TypeLink:
			// a link may only point inside the archive
			target := h.Linkname
			if h.Typeflag == tar.TypeSymlink {
				target = path.Join(path.Dir(name), h.Linkname)
			}
			if path.IsAbs(h.Linkname) || strings.HasPrefix(path.Clean(target), "../") || path.Clean(target) == ".." {
				return fmt.Errorf("archive link escapes its directory: %q -> %q", h.Name, h.Linkname)
			}
		case tar.TypeReg, tar.TypeDir, tar.TypeXGlobalHeader:
		default:
			return fmt.Errorf("archive entry %q has an unexpected type %c", h.Name, h.Typeflag)
		}
		if _, ok := need[name]; ok {
			need[name] = true
		}
	}
	for n, ok := range need {
		if !ok {
			return fmt.Errorf("the Codex package is missing %s", n)
		}
	}
	return nil
}

// fileSum returns the SHA-256 of a file, or "" if it cannot be read.
func fileSum(p string) string {
	fh, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// AstGrep downloads the glibc ast-grep build (the musl one needs a musl loader the VM lacks) for a Linux VM and verifies it against the SHA-256 digest that
// GitHub records for the release asset. The archive holds the "ast-grep" and "sg" executables.
func (f *Fetcher) AstGrep(ctx context.Context, arch string) (*Artifact, error) {
	target := map[string]string{"arm64": "aarch64-unknown-linux-gnu", "amd64": "x86_64-unknown-linux-gnu"}[arch]
	if target == "" {
		return nil, fmt.Errorf("unsupported architecture %q", arch)
	}
	rb, err := f.get(ctx, f.GitHubAPI+"/repos/ast-grep/ast-grep/releases/latest", 8<<20)
	if err != nil {
		return nil, err
	}
	var rel struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(rb, &rel); err != nil {
		return nil, err
	}
	version := strings.TrimPrefix(rel.Tag, "v")
	if !versionRE.MatchString(version) {
		return nil, fmt.Errorf("unexpected release tag %q", rel.Tag)
	}
	asset := "app-" + target + ".zip"
	want := ""
	for _, a := range rel.Assets {
		if a.Name == asset {
			want = strings.TrimPrefix(a.Digest, "sha256:")
		}
	}
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(want) {
		return nil, fmt.Errorf("%s has no SHA-256 digest in the release", asset)
	}
	dest := filepath.Join(f.Dir, fmt.Sprintf("ast-grep-%s-%s.zip", version, target))
	got := fileSum(dest)
	if got != want {
		f.Log("downloading ast-grep %s (%s)...", version, target)
		if got, err = f.download(ctx, fmt.Sprintf("%s/ast-grep/ast-grep/releases/download/%s/%s", f.GitHubDownload, rel.Tag, asset), dest); err != nil {
			return nil, err
		}
	}
	if got != want {
		os.Remove(dest)
		return nil, fmt.Errorf("checksum mismatch for ast-grep %s: expected %s, got %s", version, want, got)
	}
	return &Artifact{Name: "ast-grep", Version: version, Target: target, Path: dest}, nil
}

// Mise downloads the mise binary for a Linux VM and verifies it against the SHA-256 digest GitHub records for the asset.
func (f *Fetcher) Mise(ctx context.Context, arch string) (*Artifact, error) {
	plat := map[string]string{"arm64": "linux-arm64", "amd64": "linux-x64"}[arch]
	if plat == "" {
		return nil, fmt.Errorf("unsupported architecture %q", arch)
	}
	rb, err := f.get(ctx, f.GitHubAPI+"/repos/jdx/mise/releases/latest", 8<<20)
	if err != nil {
		return nil, err
	}
	var rel struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(rb, &rel); err != nil {
		return nil, err
	}
	version := strings.TrimPrefix(rel.Tag, "v")
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(version) {
		return nil, fmt.Errorf("unexpected release tag %q", rel.Tag)
	}
	asset := fmt.Sprintf("mise-%s-%s", rel.Tag, plat)
	want := ""
	for _, a := range rel.Assets {
		if a.Name == asset {
			want = strings.TrimPrefix(a.Digest, "sha256:")
		}
	}
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(want) {
		return nil, fmt.Errorf("%s has no SHA-256 digest in the release", asset)
	}
	dest := filepath.Join(f.Dir, asset)
	got := fileSum(dest)
	if got != want {
		f.Log("downloading mise %s (%s)...", version, plat)
		if got, err = f.download(ctx, fmt.Sprintf("%s/jdx/mise/releases/download/%s/%s", f.GitHubDownload, rel.Tag, asset), dest); err != nil {
			return nil, err
		}
	}
	if got != want {
		os.Remove(dest)
		return nil, fmt.Errorf("checksum mismatch for mise %s: expected %s, got %s", version, want, got)
	}
	return &Artifact{Name: "mise", Version: version, Target: plat, Path: dest}, nil
}
