package keeper

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func fakeJWT(extra map[string]any) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	claims := map[string]any{"sub": "user-1", "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range extra {
		claims[k] = v
	}
	return enc(map[string]string{"alg": "RS256", "typ": "JWT"}) + "." + enc(claims) + ".REAL-SIGNATURE-xyz"
}

const realClaude = `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-REALACCESS","refreshToken":"sk-ant-ort01-REALREFRESH","expiresAt":1700000000000,"refreshTokenExpiresAt":1700000000001,"scopes":["user:inference"],"subscriptionType":"max"}}`

func TestClaudeDummyKeepsTheStructureAndHidesTheRealTokens(t *testing.T) {
	out, tok, err := ClaudeDummy([]byte(realClaude))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range ClaudeSecrets([]byte(realClaude)) {
		if bytes.Contains(out, []byte(secret)) {
			t.Fatalf("the dummy credentials contain the real secret %q", secret)
		}
	}
	var d map[string]map[string]any
	json.Unmarshal(out, &d)
	o := d["claudeAiOauth"]
	if o["accessToken"] != tok || !strings.HasPrefix(tok, "sk-ant-oat01-DUMMY-") {
		t.Errorf("access token = %v", o["accessToken"])
	}
	if o["subscriptionType"] != "max" || o["scopes"] == nil {
		t.Error("the non-secret structure must be kept (the client reads it)")
	}
	if exp := time.UnixMilli(int64(o["expiresAt"].(float64))); time.Until(exp) < 300*24*time.Hour {
		t.Errorf("expiry %v is too close: the client would try to refresh", exp)
	}
	_, tok2, _ := ClaudeDummy([]byte(realClaude))
	if tok2 == tok {
		t.Error("dummy tokens must be random")
	}
}

func TestClaudeDummyRejectsBadInput(t *testing.T) {
	for _, in := range []string{`not json`, `{}`, `{"claudeAiOauth":{}}`, `{"claudeAiOauth":{"accessToken":"a"}}`} {
		if _, _, err := ClaudeDummy([]byte(in)); err == nil {
			t.Errorf("%q should be rejected", in)
		}
	}
}

func TestCodexDummy(t *testing.T) {
	access, id := fakeJWT(map[string]any{"scp": []string{"x"}}), fakeJWT(map[string]any{"email": "a@example.test"})
	real, _ := json.Marshal(map[string]any{"auth_mode": "chatgpt", "OPENAI_API_KEY": nil, "last_refresh": "2026-11-29T00:00:00Z",
		"tokens": map[string]any{"access_token": access, "id_token": id, "refresh_token": "REAL-REFRESH", "account_id": "acct-1"}})
	out, dummyAccess, realAccess, err := CodexDummy(real)
	if err != nil {
		t.Fatal(err)
	}
	if realAccess != access {
		t.Error("the real access token must be returned for the proxy")
	}
	secrets := CodexSecrets(real)
	if len(secrets) < 3 {
		t.Fatalf("the real auth.json (with a string field at the top level) must yield its secrets, got %d", len(secrets))
	}
	for _, secret := range secrets {
		if bytes.Contains(out, []byte(secret)) {
			t.Fatalf("the dummy auth.json contains the real secret %q", secret)
		}
	}
	parts := strings.Split(dummyAccess, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	json.Unmarshal(raw, &claims)
	if claims["sub"] != "user-1" || claims["scp"] == nil {
		t.Error("the claims must be kept because the client parses them")
	}
	if time.Until(time.Unix(int64(claims["exp"].(float64)), 0)) < 300*24*time.Hour {
		t.Error("the dummy JWT must expire far in the future")
	}
	var d map[string]any
	json.Unmarshal(out, &d)
	if tk, _ := d["tokens"].(map[string]any); tk["account_id"] != "acct-1" {
		t.Error("non-secret fields must be kept")
	}
	if _, _, _, err := CodexDummy([]byte(`{"tokens":{}}`)); err == nil {
		t.Error("an auth.json without an access token must be rejected")
	}
	if _, _, _, err := CodexDummy([]byte(`{"OPENAI_API_KEY":"sk-x"}`)); err == nil {
		t.Error("an API-key-only auth.json must be rejected")
	}
}

func TestWriteIsPrivateAndAtomic(t *testing.T) {
	t.Setenv("ASB_HOME", t.TempDir())
	p := ClaudeCreds("dev")
	if err := Write(p, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := Write(p, []byte("two")); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	ds, _ := os.Stat(Dir("dev"))
	if st.Mode().Perm() != 0o600 || ds.Mode().Perm() != 0o700 {
		t.Errorf("modes: file %v dir %v", st.Mode().Perm(), ds.Mode().Perm())
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Error("content")
	}
	if !Has(p) {
		t.Error("Has")
	}
	if err := Remove("dev"); err != nil || Has(p) {
		t.Errorf("Remove: %v", err)
	}
}

func TestProviderDummyIsStableAndNotTheRealKey(t *testing.T) {
	t.Setenv("ASB_HOME", t.TempDir())
	a, err := EnsureProviderDummy("vm1", "litellm")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := EnsureProviderDummy("vm1", "litellm")
	other, _ := EnsureProviderDummy("vm1", "other")
	if a != b || a == other || !strings.HasPrefix(a, "sk-asb-dummy-") || len(a) < 30 {
		t.Errorf("%q %q %q", a, b, other)
	}
	if info, err := os.Stat(ProviderDummy("vm1", "litellm")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the dummy file must be private: %v %v", info, err)
	}
}
