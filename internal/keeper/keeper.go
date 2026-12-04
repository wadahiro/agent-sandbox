// Package keeper stores the real credentials of the agents on the host and builds the dummy credentials the sandbox VM gets.
//
// The VM only ever holds dummy tokens; the proxy swaps them for the real ones. The keeper lives under ASB_HOME
// (0700 directories, 0600 files). Other VMs that mount the host home directory could read it, so never mount it.
package keeper

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wadahiro/agent-sandbox/internal/home"
)

func Dir(vm string) string { return filepath.Join(home.Root(), "keeper", vm) }

func ClaudeCreds(vm string) string { return filepath.Join(Dir(vm), "claude-creds.json") }
func DummyClaude(vm string) string { return filepath.Join(Dir(vm), "claude-dummy") }
func CodexAuth(vm string) string   { return filepath.Join(Dir(vm), "codex-auth.json") }
func CodexAccess(vm string) string { return filepath.Join(Dir(vm), "codex-access") }
func DummyCodex(vm string) string  { return filepath.Join(Dir(vm), "codex-dummy") }

// ProviderDummy is the file that holds the key the VM uses for a gateway provider. The proxy accepts exactly this
// value from the VM and swaps in the real key from the provider's key_file.
func ProviderDummy(vm, provider string) string {
	return filepath.Join(Dir(vm), "provider-"+provider+"-dummy")
}

// EnsureProviderDummy returns the dummy key of a provider, creating it the first time. It looks like an API key so
// that clients accept it, and it is not derived from the real key.
func EnsureProviderDummy(vm, provider string) (string, error) {
	path := ProviderDummy(vm, provider)
	if b, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			return t, nil
		}
	}
	tok := "sk-asb-dummy-" + randToken(24)
	if err := Write(path, []byte(tok)); err != nil {
		return "", err
	}
	return tok, nil
}

func Has(path string) bool { _, err := os.Stat(path); return err == nil }

// Write stores data atomically with mode 0600 in a 0700 directory.
func Write(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Remove deletes every stored credential of a VM.
func Remove(vm string) error { return os.RemoveAll(Dir(vm)) }

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// farFuture is far enough that the client never tries to refresh by itself (it only refreshes near expiry).
func farFuture() int64 { return time.Now().Add(365 * 24 * time.Hour).UnixMilli() }

// ClaudeDummy returns Claude Code credentials (.credentials.json) with the same structure as the real ones but with
// random tokens and a distant expiry, plus the dummy access token the proxy has to match. It also returns the
// real access and refresh tokens so that the caller can check that they do not remain in the VM.
func ClaudeDummy(realCreds []byte) (dummyCreds []byte, dummyToken string, err error) {
	var d map[string]any
	if err := json.Unmarshal(realCreds, &d); err != nil {
		return nil, "", fmt.Errorf("credentials are not valid JSON: %w", err)
	}
	o, _ := d["claudeAiOauth"].(map[string]any)
	if o == nil {
		return nil, "", errors.New("no claudeAiOauth entry in the credentials")
	}
	if a, _ := o["accessToken"].(string); a == "" {
		return nil, "", errors.New("the credentials have no access token")
	}
	if r, _ := o["refreshToken"].(string); r == "" {
		return nil, "", errors.New("the credentials have no refresh token")
	}
	dummyToken = "sk-ant-oat01-DUMMY-" + randToken(60)
	o["accessToken"] = dummyToken
	o["refreshToken"] = "sk-ant-ort01-DUMMY-" + randToken(60)
	o["expiresAt"] = float64(farFuture())
	o["refreshTokenExpiresAt"] = float64(farFuture())
	out, err := json.Marshal(d)
	return out, dummyToken, err
}

// ClaudeSecrets lists the strings of the real Claude credentials that must never be found inside a VM.
func ClaudeSecrets(realCreds []byte) []string {
	var d map[string]map[string]any
	if json.Unmarshal(realCreds, &d) != nil {
		return nil
	}
	var out []string
	for _, k := range []string{"accessToken", "refreshToken"} {
		if s, _ := d["claudeAiOauth"][k].(string); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func b64d(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// dummyJWT keeps the header and the claims of a JWT (the client parses them locally) but gets a random signature
// and a distant expiry.
func dummyJWT(tok string) (string, error) {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return "", errors.New("not a JWT")
	}
	raw, err := b64d(p[1])
	if err != nil {
		return "", err
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", err
	}
	claims["exp"] = time.Now().Add(365 * 24 * time.Hour).Unix()
	nb, _ := json.Marshal(claims)
	return p[0] + "." + base64.RawURLEncoding.EncodeToString(nb) + "." + randToken(32), nil
}

// CodexDummy returns a Codex auth.json with dummy tokens, the dummy access token the proxy has to match and the
// real access token the proxy injects.
func CodexDummy(realAuth []byte) (dummyAuth []byte, dummyAccess, realAccess string, err error) {
	var d map[string]any
	if err := json.Unmarshal(realAuth, &d); err != nil {
		return nil, "", "", fmt.Errorf("auth.json is not valid JSON: %w", err)
	}
	t, _ := d["tokens"].(map[string]any)
	if t == nil {
		return nil, "", "", errors.New("no tokens entry in auth.json (is Codex logged in with ChatGPT?)")
	}
	realAccess, _ = t["access_token"].(string)
	if realAccess == "" {
		return nil, "", "", errors.New("auth.json has no access token")
	}
	if dummyAccess, err = dummyJWT(realAccess); err != nil {
		return nil, "", "", fmt.Errorf("access token: %w", err)
	}
	t["access_token"] = dummyAccess
	if id, _ := t["id_token"].(string); id != "" {
		if t["id_token"], err = dummyJWT(id); err != nil {
			return nil, "", "", fmt.Errorf("id token: %w", err)
		}
	}
	t["refresh_token"] = "dummy-" + randToken(40)
	d["last_refresh"] = time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	out, err := json.Marshal(d)
	return out, dummyAccess, realAccess, err
}

// CodexSecrets lists the strings of the real Codex auth.json that must never be found inside a VM.
func CodexSecrets(realAuth []byte) []string {
	// The top level mixes objects and strings (for example "last_refresh"), so decode loosely.
	var d map[string]any
	if json.Unmarshal(realAuth, &d) != nil {
		return nil
	}
	tokens, _ := d["tokens"].(map[string]any)
	var out []string
	if k, _ := d["OPENAI_API_KEY"].(string); k != "" {
		out = append(out, k)
	}
	for _, k := range []string{"access_token", "refresh_token", "id_token"} {
		if s, _ := tokens[k].(string); s != "" {
			out = append(out, s)
			if p := strings.Split(s, "."); len(p) == 3 { // the signature alone is also unique to the real token
				out = append(out, p[2])
			}
		}
	}
	return out
}
