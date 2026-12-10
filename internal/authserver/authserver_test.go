package authserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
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
	if uris, err := s.clientInfo(ctx, id); err != nil || len(uris.RedirectURIs) != 1 {
		t.Fatalf("good document: %v %v", uris, err)
	}
	if uris, err := s.clientInfo(ctx, id); err != nil || len(uris.RedirectURIs) != 1 { // from the cache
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
		"https://chat.example.com/oauth/client.json?x=1",  // a query
	} {
		if _, err := s.clientInfo(ctx, bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestRegistrationLimits(t *testing.T) {
	s := testServer(t, nil)
	now := time.Now()
	s.now = func() time.Time { return now }
	s.limits.now = s.now
	register := func(addr string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, PathRegister, strings.NewReader(`{"redirect_uris":["https://chat.example.com/callback"],"token_endpoint_auth_method":"none"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = addr
		s.register(w, r)
		return w.Code
	}
	for range limitRegister.burst {
		if code := register("192.0.2.1:1000"); code != http.StatusCreated {
			t.Fatalf("registration refused: %d", code)
		}
	}
	if register("192.0.2.1:1001") == http.StatusCreated {
		t.Fatal("an address registered past its limit")
	}
	if register("[2001:db8::1]:1") != http.StatusCreated || register("[2001:db8::2]:1") != http.StatusCreated {
		t.Fatal("another address was refused")
	}
	if _, err := os.Stat(s.path); err == nil {
		t.Fatal("a registration wrote the state file")
	}

	// A registration is its sealed client ID: known for a day, unknown when changed.
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, PathRegister, strings.NewReader(`{"redirect_uris":["https://chat.example.com/callback"],"token_endpoint_auth_method":"none","client_name":"Chat\u202eevil"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.1:1"
	s.register(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	id, _ := out["client_id"].(string)
	info, err := s.clientInfo(t.Context(), id)
	if err != nil || info.Name != "Chatevil" {
		t.Fatalf("a registered client: %+v %v", info, err)
	}
	if _, err := s.clientInfo(t.Context(), id[:len(id)-2]+"AA"); err == nil {
		t.Fatal("a changed client ID was accepted")
	}
	now = now.Add(unusedClientTTL + time.Minute)
	if _, err := s.clientInfo(t.Context(), id); err == nil {
		t.Fatal("a registration unused for a day was accepted")
	}
}

func TestLimiterEvictsLeastRecent(t *testing.T) {
	now := time.Now()
	lm := newLimiter(func() time.Time { return now })
	for range limitRegister.burst {
		lm.allow("192.0.2.1:1", limitRegister)
	}
	if lm.allow("192.0.2.1:1", limitRegister) {
		t.Fatal("past the burst")
	}
	// Many other addresses push the owner's bucket out: it starts again, and the others never
	// share a bucket with it.
	for i := range maxLimited {
		lm.allow(fmt.Sprintf("[2001:db8:%x::1]:1", i), limitRegister)
	}
	if !lm.allow("192.0.2.1:1", limitRegister) || !lm.allow("198.51.100.7:1", limitRegister) {
		t.Fatal("a full table refused a new address")
	}
	if n := lm.tables[limitRegister.name].order.Len(); n > maxLimited {
		t.Fatalf("%d buckets", n)
	}
}

func TestAddrKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1:80": "192.0.2.1", "[2001:db8:1:2:3::4]:1": "2001:db8:1:2::/64", "[::ffff:192.0.2.1]:5": "192.0.2.1", "nonsense": "nonsense",
	} {
		if got := addrKey(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestSealer(t *testing.T) {
	a, b := newSealer(), newSealer()
	v := request{Client: "c", Binding: "k"}
	sealed := a.seal(sealConsent, v)
	var got request
	if err := a.open(sealConsent, sealed, &got); err != nil || got != v {
		t.Fatalf("%v %+v", err, got)
	}
	if a.open(sealSignin, sealed, &got) == nil || b.open(sealConsent, sealed, &got) == nil {
		t.Fatal("a sealed value opened for another purpose or with another key")
	}
	tampered := []byte(sealed)
	tampered[len(tampered)/2] ^= 1
	if a.open(sealConsent, string(tampered), &got) == nil {
		t.Fatal("a changed value opened")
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
	st.Subjects["owner"] = &subjectRecord{Issuer: "i", Email: "owner@example.com", Subject: "111"}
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

func TestMetadataFlags(t *testing.T) {
	s := testServer(t, nil)
	get := func() map[string]any {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, PathServerMetadata, nil))
		var md map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &md)
		return md
	}
	if md := get(); md["registration_endpoint"] == nil || md["client_id_metadata_document_supported"] != true {
		t.Fatalf("metadata %v", md)
	}
	off := false
	cfg := *s.cfg
	rm := *cfg.Remote
	rm.Clients.DynamicRegistration = &off
	rm.Clients.MetadataDocumentHosts = nil
	cfg.Remote = &rm
	s.Reconfigure(&cfg)
	if md := get(); md["registration_endpoint"] != nil || md["client_id_metadata_document_supported"] != nil {
		t.Fatalf("metadata without registration and documents %v", md)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, PathRegister, strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("registration when off: %d", w.Code)
	}
}

func TestGrantsPerUserCap(t *testing.T) {
	s := testServer(t, nil)
	start := time.Now()
	for i := range maxGrantsPerUser + 3 {
		s.st.Grants[strconv.Itoa(i)] = &grant{User: "owner", CreatedAt: start.Add(time.Duration(i) * time.Second)}
	}
	s.mu.Lock()
	s.capGrantsLocked("owner")
	s.mu.Unlock()
	if len(s.st.Grants) != maxGrantsPerUser || s.st.Grants["0"] != nil || s.st.Grants[strconv.Itoa(maxGrantsPerUser+2)] == nil {
		t.Fatalf("%d grants; the oldest should have gone", len(s.st.Grants))
	}
}
