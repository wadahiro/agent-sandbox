package proxy

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// TokenSource returns the real access token to send upstream.
type TokenSource interface{ Token() (string, error) }

func h8(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:4]) }

// bearerFile returns the file's contents (a single line) as-is as the token.
type bearerFile struct{ path string }

func (b bearerFile) Token() (string, error) {
	data, err := os.ReadFile(b.path)
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(data))
	if t == "" {
		return "", errors.New("token file is empty")
	}
	return t, nil
}

// OAuthEndpoint is the OAuth refresh target for Claude Code. Normally the constant (ClaudeOAuth) is used,
// and it cannot be changed from the config file or environment variables. Tests replace it by injecting into Server.OAuth.
type OAuthEndpoint struct{ URL, ClientID, Scope string }

var ClaudeOAuth = OAuthEndpoint{
	URL:      "https://platform.claude.com/v1/oauth/token",
	ClientID: "9d1c250a-e61b-44d9-88ed-5944d1962f5e",
	Scope:    "user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload user:plugins user:privacy_consents:write",
}

var errRefreshBackoff = errors.New("refresh in backoff")

// claudeOAuth reads a file in the ~/.claude/.credentials.json format, refreshes the token before it expires, and writes it back.
// A rotated refresh token is used only after it has been fully written to disk. If the write fails, it is kept and retried next time.
type claudeOAuth struct {
	mu      sync.Mutex
	path    string
	ep      OAuthEndpoint
	client  *http.Client
	margin  time.Duration
	backoff time.Duration
	now     func() time.Time
	log     *slog.Logger

	failUntil time.Time
	unsaved   map[string]any
}

func newClaudeOAuth(path string, ep OAuthEndpoint, log *slog.Logger, proxy func(host string) (*url.URL, error), roots *x509.CertPool) *claudeOAuth {
	return &claudeOAuth{
		path: path, ep: ep, margin: 10 * time.Minute, backoff: 5 * time.Minute, now: time.Now, log: log,
		// Do not look at the launcher's HTTP_PROXY (and do not use DefaultClient). Use only the upstream proxy from the config.
		client: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			Proxy: func(req *http.Request) (*url.URL, error) {
				if proxy == nil {
					return nil, nil
				}
				return proxy(req.URL.Hostname())
			},
			TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 15 * time.Second,
		}},
	}
}

func (c *claudeOAuth) Token() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unsaved != nil {
		if err := writeJSONAtomic(c.path, c.unsaved); err != nil {
			return "", fmt.Errorf("persist rotated tokens: %w", err)
		}
		c.unsaved = nil
	}
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return "", err
	}
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		return "", err
	}
	o, _ := d["claudeAiOauth"].(map[string]any)
	if o == nil {
		return "", errors.New("claudeAiOauth not found")
	}
	access, _ := o["accessToken"].(string)
	exp, _ := o["expiresAt"].(float64)
	if access != "" && time.UnixMilli(int64(exp)).Sub(c.now()) > c.margin {
		return access, nil
	}
	if c.now().Before(c.failUntil) {
		return "", errRefreshBackoff
	}
	rt, _ := o["refreshToken"].(string)
	if rt == "" {
		return "", errors.New("no refresh token")
	}
	resp, err := c.refresh(rt)
	if err != nil {
		c.failUntil = c.now().Add(c.backoff)
		c.log.Warn("refresh failed", "err", err.Error(), "retry_after", c.backoff.String())
		return "", err
	}
	now := c.now()
	o["accessToken"] = resp.AccessToken
	o["refreshToken"] = resp.RefreshToken
	o["expiresAt"] = float64(now.Add(time.Duration(resp.ExpiresIn) * time.Second).UnixMilli())
	if resp.RefreshExpiresIn > 0 {
		o["refreshTokenExpiresAt"] = float64(now.Add(time.Duration(resp.RefreshExpiresIn) * time.Second).UnixMilli())
	}
	c.log.Info("refreshed", "expires_in", resp.ExpiresIn, "access", h8(resp.AccessToken), "refresh", h8(resp.RefreshToken))
	if err := writeJSONAtomic(c.path, d); err != nil {
		c.unsaved = d // do not lose the rotated value. Retry the write on the next call
		return "", fmt.Errorf("persist rotated tokens: %w", err)
	}
	return resp.AccessToken, nil
}

type refreshResp struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshExpiresIn int64  `json:"refresh_token_expires_in"`
}

func (c *claudeOAuth) refresh(refreshToken string) (*refreshResp, error) {
	body, _ := json.Marshal(map[string]string{
		"grant_type": "refresh_token", "refresh_token": refreshToken,
		"client_id": c.ep.ClientID, "scope": c.ep.Scope,
	})
	req, err := http.NewRequest(http.MethodPost, c.ep.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "asb-proxy/0.1")
	res, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("refresh request: %w", err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("refresh http=%d", res.StatusCode) // the body is never logged
	}
	var r refreshResp
	if err := json.Unmarshal(b, &r); err != nil || r.AccessToken == "" || r.RefreshToken == "" || r.ExpiresIn <= 0 {
		return nil, errors.New("refresh: unexpected response")
	}
	return &r, nil
}

func writeJSONAtomic(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// tokenRegistry shares a single TokenSource per file (even if multiple VMs use the same credentials,
// refresh happens in one place and token rotation does not race).
type tokenRegistry struct {
	mu    sync.Mutex
	m     map[string]TokenSource
	ep    OAuthEndpoint
	log   *slog.Logger
	proxy func(host string) (*url.URL, error)
	roots *x509.CertPool
}

func (r *tokenRegistry) get(kind, path string) (TokenSource, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := kind + "\x00" + path
	if t, ok := r.m[key]; ok {
		return t, nil
	}
	var t TokenSource
	switch kind {
	case "bearer-file":
		t = bearerFile{path}
	case "claude-oauth":
		t = newClaudeOAuth(path, r.ep, r.log, r.proxy, r.roots)
	default:
		return nil, fmt.Errorf("unknown token kind %q", kind)
	}
	r.m[key] = t
	return t, nil
}
