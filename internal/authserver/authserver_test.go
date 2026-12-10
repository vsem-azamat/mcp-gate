package authserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vsem-azamat/mcp-gate/internal/config"
)

const testConfig = `
version: 1
auth:
  tokens: {laptop: t1}
servers:
  lights: {stdio: {command: /bin/true}}
remote:
  url: https://mcp.example.com
  listen: {addr: "127.0.0.1:9091"}
  login: {issuer: https://accounts.example.com, clientID: x}
  clients:
    redirectURIs: [https://chat.example.com/callback]
    metadataDocumentHosts: [chat.example.com]
  bundles:
    home: {servers: [lights]}
  users:
    owner: {email: owner@example.com, access: [home]}
`

func testServer(t *testing.T, rt http.RoundTripper) *Server {
	t.Helper()
	cfg, err := config.Parse([]byte(testConfig), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, Options{StateDir: t.TempDir(), HTTPClient: &http.Client{Transport: rt}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// hostTransport sends every request to h, as if the host resolved to it.
type hostTransport struct{ h http.Handler }

func (ht hostTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	ht.h.ServeHTTP(w, r)
	return w.Result(), nil
}

func TestClientIDMetadataDocument(t *testing.T) {
	const id = "https://chat.example.com/oauth/client.json"
	docs := map[string]any{
		"/oauth/client.json": map[string]any{"client_id": id, "redirect_uris": []string{"https://chat.example.com/callback"}},
		"/other.json":        map[string]any{"client_id": id, "redirect_uris": []string{"https://chat.example.com/callback"}},
		"/secret.json": map[string]any{ //nolint:gosec // G101: a made-up client document
			"client_id":                  "https://chat.example.com/secret.json",
			"token_endpoint_auth_method": "private_key_jwt",
		},
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect.json":
			http.Redirect(w, r, "https://chat.example.com/oauth/client.json", http.StatusFound)
		case "/big.json":
			_, _ = w.Write([]byte(`{"client_id":"` + strings.Repeat("a", maxCIMDBytes) + `"}`))
		default:
			if d, ok := docs[r.URL.Path]; ok {
				body, err := json.Marshal(d)
				if err != nil {
					t.Error(err)
				}
				_, _ = w.Write(body)
				return
			}
			http.NotFound(w, r)
		}
	})
	s := testServer(t, hostTransport{h})
	ctx := context.Background()
	if uris, err := s.clientRedirectURIs(ctx, id); err != nil || len(uris) != 1 {
		t.Fatalf("good document: %v %v", uris, err)
	}
	for _, bad := range []string{
		"https://chat.example.com/other.json",    // names another client_id
		"https://chat.example.com/redirect.json", // redirects
		"https://chat.example.com/big.json",      // too large
		"https://chat.example.com/secret.json",   // asks for client authentication
		"https://chat.example.com/missing.json",
		"https://evil.example.com/oauth/client.json",      // host not allowed
		"https://chat.example.com:8443/oauth/client.json", // port
		"http://chat.example.com/oauth/client.json",       // not https
		"https://chat.example.com/",                       // no path
	} {
		if _, err := s.clientRedirectURIs(ctx, bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestRegistrationLimitsKeepClientsWithGrants(t *testing.T) {
	s := testServer(t, nil)
	now := time.Now()
	s.now = func() time.Time { return now }
	register := func() (int, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, PathRegister, strings.NewReader(`{"redirect_uris":["https://chat.example.com/callback"],"token_endpoint_auth_method":"none"}`))
		r.Header.Set("Content-Type", "application/json")
		s.register(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		id, _ := out["client_id"].(string)
		return w.Code, id
	}
	_, keep := register()
	s.st.Grants["g"] = &grant{User: "owner", Client: keep, Bundle: "home", RefreshHash: "h", ExpiresAt: now.Add(30 * 24 * time.Hour)}
	for range maxClients + 5 {
		now = now.Add(time.Second)
		if code, _ := register(); code != http.StatusCreated {
			t.Fatalf("registration refused: %d", code)
		}
	}
	if len(s.st.Clients) > maxClients || s.st.Clients[keep] == nil {
		t.Fatalf("%d clients, kept the one with a grant: %v", len(s.st.Clients), s.st.Clients[keep] != nil)
	}
	// Unused clients are forgotten after a day; the one with a grant stays.
	now = now.Add(unusedClientTTL + time.Minute)
	s.mu.Lock()
	s.sweepLocked()
	s.mu.Unlock()
	if len(s.st.Clients) != 1 || s.st.Clients[keep] == nil {
		t.Fatalf("after a day: %d clients", len(s.st.Clients))
	}
}

func TestRegistrationRefusals(t *testing.T) {
	s := testServer(t, nil)
	for _, c := range []struct{ body, ctype, want string }{
		{`{"redirect_uris":["https://evil.example.com/cb"]}`, "application/json", "invalid_redirect_uri"},
		{`{"redirect_uris":[]}`, "application/json", "invalid_redirect_uri"},
		{`{"redirect_uris":["https://chat.example.com/callback"],"token_endpoint_auth_method":"private_key_jwt"}`, "application/json", "invalid_client_metadata"},
		{`{"redirect_uris":["https://chat.example.com/callback"],"grant_types":["client_credentials"]}`, "application/json", "invalid_client_metadata"},
		{`{"redirect_uris":["https://chat.example.com/callback"]}`, "text/plain", "invalid_client_metadata"},
		{`not json`, "application/json", "invalid_client_metadata"},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, PathRegister, strings.NewReader(c.body))
		r.Header.Set("Content-Type", c.ctype)
		s.register(w, r)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s", c.body, w.Code, w.Body.String())
		}
	}
}

func TestConfidentialClient(t *testing.T) {
	s := testServer(t, nil)
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, PathRegister, strings.NewReader(`{"redirect_uris":["https://chat.example.com/callback"],"token_endpoint_auth_method":"client_secret_basic"}`))
	r.Header.Set("Content-Type", "application/json")
	s.register(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	id, _ := out["client_id"].(string)
	secret, _ := out["client_secret"].(string)
	try := func(user, pass string, form url.Values) bool {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, PathToken, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if user != "" {
			r.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(pass))
		}
		_ = r.ParseForm()
		s.mu.Lock()
		defer s.mu.Unlock()
		_, ok := s.authenticateClientLocked(r)
		return ok
	}
	if !try(id, secret, url.Values{}) {
		t.Fatal("the right secret was refused")
	}
	if try(id, "wrong", url.Values{}) || try("", "", url.Values{"client_id": {id}}) || try(id, secret, url.Values{"client_id": {"other"}}) {
		t.Fatal("a wrong secret, a missing one, or a second client ID was accepted")
	}
	if try("", "", url.Values{"client_id": {"https://chat.example.com/x"}, "client_secret": {"s"}}) {
		t.Fatal("a metadata document client with a secret was accepted")
	}
}

func TestStateFileMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "remote", "state.json")
	st := newState()
	st.Subjects["owner"] = "111"
	if err := st.save(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: the test makes the file readable by others on purpose
		t.Fatal(err)
	}
	if _, err := loadState(path); err == nil {
		t.Fatal("a state file readable by others was loaded")
	}
}

func TestStringBool(t *testing.T) {
	for in, want := range map[string]bool{`true`: true, `"true"`: true, `false`: false, `"false"`: false, `1`: false, `null`: false} {
		var b stringBool
		if err := json.Unmarshal([]byte(in), &b); err != nil || bool(b) != want {
			t.Errorf("%s: %v %v", in, b, err)
		}
	}
}
