package gate_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/vsem-azamat/mcp-gate/internal/config"
	"github.com/vsem-azamat/mcp-gate/internal/testkit"
)

// remoteCallback is the redirect URI the test clients use; nothing listens there, the tests
// read the redirect instead.
const remoteCallback = "http://127.0.0.1:1/callback"

var (
	ownerAccount = testkit.OIDCAccount{Subject: "111", Email: "Owner@Example.com", EmailVerified: true}
	guestAccount = testkit.OIDCAccount{Subject: "222", Email: "guest@example.com", EmailVerified: true}
)

// remoteGate is a gate with a remote listener and a fake login provider.
type remoteGate struct {
	*running
	url  string // the remote listener's base URL, which is also remote.url
	oidc *testkit.OIDC
	doc  string
}

// freeAddr returns a loopback address with a port that was free a moment ago.
func freeAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// remoteDoc is the config of a remote gate: lights and bills in the bundle home, shop alone in
// the bundle store; owner reaches home, guest lights and store.
func remoteDoc(t *testing.T, addr, issuer, users, extra string) string {
	t.Helper()
	if users == "" {
		users = "    owner: {email: owner@example.com, access: [home]}\n    guest: {email: guest@example.com, access: [lights, store]}\n"
	}
	head := fmt.Sprintf(`remote:
  url: http://%s
  listen: {addr: "%s"}
  login: {issuer: "%s", clientID: gate-client, clientSecret: gate-secret, authoritativeDomains: [example.com]}
  clients:
    redirectURIs: ["%s"]
  bundles:
    home: {servers: [lights, bills]}
    store: {servers: [shop]}
  users:
%s%s`, addr, addr, issuer, remoteCallback, users, extra)
	return configDoc(head, map[string]string{
		"lights": stdioServer(t, testkit.Fake{Catalog: true}, ""),
		"bills":  stdioServer(t, testkit.Fake{}, ""),
		"shop":   stdioServer(t, testkit.Fake{}, ""),
	})
}

func startRemote(t *testing.T, users, extra string, o gateOpts) *remoteGate {
	t.Helper()
	if o.stateDir == "" {
		o.stateDir = t.TempDir()
	}
	p := testkit.NewOIDC(t, "gate-client")
	addr := freeAddr(t)
	doc := remoteDoc(t, addr, p.URL, users, extra)
	r := startGate(t, doc, o)
	for _, s := range []string{"lights", "bills", "shop"} {
		r.waitReady(t, s)
	}
	return &remoteGate{running: r, url: "http://" + addr, oidc: p, doc: doc}
}

// newBrowser is a client with cookies that follows redirects until the test redirect URI.
func newBrowser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if strings.HasPrefix(req.URL.String(), remoteCallback) {
				return http.ErrUseLastResponse
			}
			return nil
		},
		Timeout: 10 * time.Second,
	}
}

// noFollow is a browser shared by tests that need no cookies of their own.
var noFollow = newBrowser()

var consentRequest = regexp.MustCompile(`name="request" value="([^"]+)"`)

// browse opens an authorization URL in a browser and confirms the consent page; it returns the
// last response: the redirect to the client, or an error page.
func browse(ctx context.Context, b *http.Client, authorizeURL string) (*http.Response, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authorizeURL, nil)
	res, err := b.Do(req)
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	m := consentRequest.FindSubmatch(body)
	if res.StatusCode != http.StatusOK || m == nil {
		res.Body = io.NopCloser(strings.NewReader(string(body)))
		return res, nil
	}
	u, _ := url.Parse(authorizeURL)
	u.RawQuery = ""
	return postConsent(ctx, b, u.String(), html.UnescapeString(string(m[1])))
}

// postConsent confirms a consent page's request.
func postConsent(ctx context.Context, b *http.Client, action, request string) (*http.Response, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, action, strings.NewReader(url.Values{"request": {request}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := b.Do(req)
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	res.Body = io.NopCloser(strings.NewReader(string(body)))
	return res, nil
}

// register registers a public client and returns its ID.
func (rg *remoteGate) register(t *testing.T, redirect string) (int, map[string]any) {
	t.Helper()
	body := fmt.Sprintf(`{"redirect_uris":[%q],"token_endpoint_auth_method":"none","client_name":"test"}`, redirect)
	return rg.postJSON(t, "/oauth/register", body)
}

func (rg *remoteGate) postJSON(t *testing.T, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, rg.url+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return doJSON(t, req)
}

func doJSON(t *testing.T, req *http.Request) (int, map[string]any) {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// str returns the string member key of a JSON object, failing the test without it.
func str(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	v, ok := m[key].(string)
	if !ok {
		t.Fatalf("no string %s in %v", key, m)
	}
	return v
}

// pkce returns a verifier and its S256 challenge.
func pkce() (string, string) {
	v := oauth2.GenerateVerifier()
	sum := sha256.Sum256([]byte(v))
	return v, base64.RawURLEncoding.EncodeToString(sum[:])
}

// authorize runs the browser part of a sign-in as account and returns the query the client's
// redirect URI gets.
func (rg *remoteGate) authorize(t *testing.T, clientID, bundle, challenge string, account testkit.OIDCAccount) url.Values {
	t.Helper()
	rg.oidc.SignIn(account)
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {remoteCallback}, "response_type": {"code"}, "state": {"client-state"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "resource": {rg.url + "/" + bundle + "/mcp"},
	}
	res, err := browse(t.Context(), noFollow, rg.url+"/oauth/authorize?"+q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	loc, err := res.Location()
	if err != nil || !strings.HasPrefix(loc.String(), remoteCallback) {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("authorization ended with %d %q, not at the client: %v", res.StatusCode, body, err)
	}
	return loc.Query()
}

// token posts a token request.
func (rg *remoteGate) token(t *testing.T, form url.Values) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, rg.url+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return doJSON(t, req)
}

// signIn registers a client and signs account in for bundle; it returns the token answer.
func (rg *remoteGate) signIn(t *testing.T, bundle string, account testkit.OIDCAccount) (clientID string, tokens map[string]any) {
	t.Helper()
	status, reg := rg.register(t, remoteCallback)
	if status != http.StatusCreated {
		t.Fatalf("registration: %d %v", status, reg)
	}
	clientID = str(t, reg, "client_id")
	verifier, challenge := pkce()
	q := rg.authorize(t, clientID, bundle, challenge, account)
	if q.Get("error") != "" || q.Get("state") != "client-state" || q.Get("iss") != rg.url {
		t.Fatalf("authorization answer %v", q)
	}
	status, tokens = rg.token(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "client_id": {clientID},
		"redirect_uri": {remoteCallback}, "code_verifier": {verifier}, "resource": {rg.url + "/" + bundle + "/mcp"},
	})
	if status != http.StatusOK {
		t.Fatalf("token: %d %v", status, tokens)
	}
	return clientID, tokens
}

// connectRemote opens a session to a bundle with an access token.
func (rg *remoteGate) connectRemote(t *testing.T, bundle, token string) (*mcp.ClientSession, error) {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "remote-test", Version: "1"}, nil)
	base := &http.Transport{}
	t.Cleanup(base.CloseIdleConnections)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: rg.url + "/" + bundle + "/mcp", HTTPClient: &http.Client{Transport: tokenTransport{header: "Bearer " + token, next: base}},
		MaxRetries: -1, DisableStandaloneSSE: true,
	}, nil)
	if err == nil {
		t.Cleanup(func() { _ = cs.Close() })
	}
	return cs, err
}

// remoteGet performs a request on the remote listener.
func (rg *remoteGate) remoteGet(t *testing.T, method, path, header, host string) (int, http.Header) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), method, rg.url+path, strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if header != "" {
		req.Header.Set("Authorization", header)
	}
	if host != "" {
		req.Host = host
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode, res.Header
}

func TestRemoteUsersOnABundle(t *testing.T) {
	rg := startRemote(t, "", "policies:\n  guest:\n    servers:\n      lights: {tools: {allow: [echo]}}\n", gateOpts{})
	_, owner := rg.signIn(t, "home", ownerAccount)
	_, guest := rg.signIn(t, "home", guestAccount)

	cs, err := rg.connectRemote(t, "home", str(t, owner, "access_token"))
	if err != nil {
		t.Fatal(err)
	}
	if got := serversOf(t, cs); !slices.Equal(got, []string{"bills", "lights"}) {
		t.Fatalf("owner reaches %v", got)
	}
	if _, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "bills__echo", Arguments: map[string]any{"text": "hi"}}); err != nil {
		t.Fatal(err)
	}
	if l := rg.lastCall("server", "bills"); l == nil || l["principal"] != "owner" {
		t.Fatalf("audit line %v", l)
	}

	gs, err := rg.connectRemote(t, "home", str(t, guest, "access_token"))
	if err != nil {
		t.Fatal(err)
	}
	if got := toolNames(t, gs); !slices.Equal(got, []string{"lights__echo"}) {
		t.Fatalf("guest lists %v", got)
	}
	res, err := gs.CallTool(t.Context(), &mcp.CallToolParams{Name: "bills__echo", Arguments: map[string]any{"text": "hi"}})
	if err == nil && !res.IsError {
		t.Fatal("guest called a tool of a server it does not reach")
	}
}

func TestRemoteRefusedSignIns(t *testing.T) {
	rg := startRemote(t, "", "", gateOpts{})
	_, reg := rg.register(t, remoteCallback)
	clientID := str(t, reg, "client_id")
	for _, c := range []struct {
		name    string
		bundle  string
		account testkit.OIDCAccount
	}{
		{"stranger", "home", testkit.OIDCAccount{Subject: "9", Email: "stranger@example.com", EmailVerified: true}},
		{"unverified", "home", testkit.OIDCAccount{Subject: "111", Email: "owner@example.com"}},
		{"no reach", "store", ownerAccount},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, challenge := pkce()
			q := rg.authorize(t, clientID, c.bundle, challenge, c.account)
			if q.Get("error") != "access_denied" || q.Get("code") != "" || q.Get("state") != "client-state" {
				t.Fatalf("answer %v", q)
			}
		})
	}
	if strings.Contains(rg.logs.String(), "stranger@example.com") {
		t.Fatal("the log holds the address of a stranger")
	}

	// The first sign-in records the subject; another account with the address is refused.
	rg.signIn(t, "home", ownerAccount)
	_, challenge := pkce()
	q := rg.authorize(t, clientID, "home", challenge, testkit.OIDCAccount{Subject: "999", Email: "owner@example.com", EmailVerified: true})
	if q.Get("error") != "access_denied" {
		t.Fatalf("another subject: %v", q)
	}

	rg.oidc.WrongNonce = true
	q = rg.authorize(t, clientID, "home", challenge, ownerAccount)
	if q.Get("error") != "access_denied" {
		t.Fatalf("wrong nonce: %v", q)
	}
	rg.oidc.WrongNonce, rg.oidc.WrongAudience = false, true
	q = rg.authorize(t, clientID, "home", challenge, ownerAccount)
	if q.Get("error") != "access_denied" {
		t.Fatalf("wrong audience: %v", q)
	}
}

func TestRemoteAuthorizeChecks(t *testing.T) {
	rg := startRemote(t, "", "", gateOpts{})
	status, reg := rg.register(t, "https://evil.example.com/cb")
	if status != http.StatusBadRequest || reg["error"] != "invalid_redirect_uri" {
		t.Fatalf("registration with another redirect URI: %d %v", status, reg)
	}
	_, reg = rg.register(t, remoteCallback)
	clientID := str(t, reg, "client_id")
	_, challenge := pkce()
	base := url.Values{
		"client_id": {clientID}, "redirect_uri": {remoteCallback}, "response_type": {"code"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "resource": {rg.url + "/home/mcp"},
	}
	for _, c := range []struct {
		name, key, value string
		page             bool // an error page, not a redirect
		want             string
	}{
		{"unknown client", "client_id", "nope", true, ""},
		{"other redirect", "redirect_uri", "https://evil.example.com/cb", true, ""},
		{"plain challenge", "code_challenge_method", "plain", false, "invalid_request"},
		{"no challenge", "code_challenge", "", false, "invalid_request"},
		{"token response", "response_type", "token", false, "unsupported_response_type"},
		{"other resource", "resource", "https://other.example.com/home/mcp", false, "invalid_target"},
		{"unknown bundle", "resource", rg.url + "/nope/mcp", false, "invalid_target"},
	} {
		t.Run(c.name, func(t *testing.T) {
			q := url.Values{}
			for k, v := range base {
				q[k] = v
			}
			q.Set(c.key, c.value)
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, rg.url+"/oauth/authorize?"+q.Encode(), nil)
			res, err := noFollow.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if c.page {
				if res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
					t.Fatalf("got %d to %q, want an error page", res.StatusCode, res.Header.Get("Location"))
				}
				return
			}
			loc, err := res.Location()
			if err != nil || loc.Query().Get("error") != c.want {
				t.Fatalf("got %d %v, want %s", res.StatusCode, loc, c.want)
			}
		})
	}
}

func TestRemoteTokens(t *testing.T) {
	rg := startRemote(t, "", "", gateOpts{})
	clientID, tokens := rg.signIn(t, "home", ownerAccount)
	at, rt := str(t, tokens, "access_token"), str(t, tokens, "refresh_token")

	if status, h := rg.remoteGet(t, http.MethodPost, "/store/mcp", "Bearer "+at, ""); status != http.StatusUnauthorized ||
		!strings.Contains(h.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("token of home on store: %d %v", status, h)
	}
	status, h := rg.remoteGet(t, http.MethodPost, "/home/mcp", "", "")
	want := `Bearer resource_metadata="` + rg.url + `/.well-known/oauth-protected-resource/home/mcp"`
	if status != http.StatusUnauthorized || h.Get("WWW-Authenticate") != want {
		t.Fatalf("no token: %d %q", status, h.Get("WWW-Authenticate"))
	}

	status, fresh := rg.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {clientID}})
	if status != http.StatusOK || fresh["refresh_token"] == rt {
		t.Fatalf("refresh: %d %v", status, fresh)
	}
	if _, err := rg.connectRemote(t, "home", str(t, fresh, "access_token")); err != nil {
		t.Fatal(err)
	}
	status, again := rg.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {clientID}})
	if status != http.StatusBadRequest || again["error"] != "invalid_grant" {
		t.Fatalf("reuse: %d %v", status, again)
	}
	if status, _ := rg.remoteGet(t, http.MethodPost, "/home/mcp", "Bearer "+str(t, fresh, "access_token"), ""); status != http.StatusUnauthorized {
		t.Fatalf("the access token outlived the revoked grant: %d", status)
	}
	status, _ = rg.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(t, fresh, "refresh_token")}, "client_id": {clientID}})
	if status != http.StatusBadRequest {
		t.Fatalf("the new refresh token outlived the revoked grant: %d", status)
	}

	// A code exchanged twice revokes what the first exchange issued.
	verifier, challenge := pkce()
	q := rg.authorize(t, clientID, "home", challenge, ownerAccount)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "client_id": {clientID}, "redirect_uri": {remoteCallback}, "code_verifier": {verifier}}
	if status, first := rg.token(t, form); status != http.StatusOK {
		t.Fatalf("first exchange: %d", status)
	} else {
		if status, _ := rg.token(t, form); status != http.StatusBadRequest {
			t.Fatalf("second exchange: %d", status)
		}
		if status, _ := rg.remoteGet(t, http.MethodPost, "/home/mcp", "Bearer "+str(t, first, "access_token"), ""); status != http.StatusUnauthorized {
			t.Fatalf("the first exchange's token outlived the reuse: %d", status)
		}
	}

	// A wrong verifier, or another client, gets nothing.
	_, other := rg.register(t, remoteCallback)
	_, challenge = pkce()
	q = rg.authorize(t, clientID, "home", challenge, ownerAccount)
	for _, f := range []url.Values{
		{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "client_id": {clientID}, "code_verifier": {oauth2.GenerateVerifier()}},
		{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "client_id": {str(t, other, "client_id")}, "code_verifier": {verifier}},
	} {
		if status, out := rg.token(t, f); status != http.StatusBadRequest || out["error"] != "invalid_grant" {
			t.Fatalf("exchange %v: %d %v", f, status, out)
		}
	}

	// A redirect URI named at authorization must be repeated at the exchange.
	verifier, challenge = pkce()
	q = rg.authorize(t, clientID, "home", challenge, ownerAccount)
	if status, out := rg.token(t, url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "client_id": {clientID}, "code_verifier": {verifier}}); status != http.StatusBadRequest {
		t.Fatalf("an exchange without the redirect URI: %d %v", status, out)
	}

	// Another client replaying a used code cannot revoke what it issued.
	verifier, challenge = pkce()
	q = rg.authorize(t, clientID, "home", challenge, ownerAccount)
	form = url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "client_id": {clientID}, "redirect_uri": {remoteCallback}, "code_verifier": {verifier}}
	status, kept := rg.token(t, form)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d", status)
	}
	form.Set("client_id", str(t, other, "client_id"))
	if status, _ := rg.token(t, form); status != http.StatusBadRequest {
		t.Fatalf("replay by another client: %d", status)
	}
	if _, err := rg.connectRemote(t, "home", str(t, kept, "access_token")); err != nil {
		t.Fatalf("another client's replay ended the grant: %v", err)
	}
}

// TestRemoteBrowserBinding checks that a sign-in finishes only in the browser that started it.
func TestRemoteBrowserBinding(t *testing.T) {
	rg := startRemote(t, "", "", gateOpts{})
	rg.oidc.SignIn(ownerAccount)
	_, reg := rg.register(t, remoteCallback)
	_, challenge := pkce()
	authURL := rg.url + "/oauth/authorize?" + url.Values{
		"client_id": {str(t, reg, "client_id")}, "redirect_uri": {remoteCallback}, "response_type": {"code"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "resource": {rg.url + "/home/mcp"},
	}.Encode()

	// The consent page's request confirmed from another browser, as a form another site posts.
	victim := newBrowser()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, authURL, nil)
	res, err := victim.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(string(body), "127.0.0.1:1") {
		t.Fatalf("consent page: %d %v", res.StatusCode, res.Header)
	}
	m := consentRequest.FindSubmatch(body)
	res, err = postConsent(t.Context(), newBrowser(), rg.url+"/oauth/authorize", html.UnescapeString(string(m[1]))) //nolint:bodyclose // read and closed by postConsent
	if err != nil || res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
		t.Fatalf("a confirmation without the cookie: %v %v", err, res)
	}

	// The provider's answer to one browser's sign-in, opened in another.
	stop := newBrowser()
	stop.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	stop.Jar = victim.Jar
	res, err = postConsent(t.Context(), stop, rg.url+"/oauth/authorize", html.UnescapeString(string(m[1]))) //nolint:bodyclose // read and closed by postConsent
	if err != nil || res.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirmation: %v %v", err, res)
	}
	providerURL := res.Header.Get("Location")
	res, err = browse(t.Context(), newBrowser(), providerURL) //nolint:bodyclose // read and closed by browse
	if err != nil || res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
		t.Fatalf("the provider's answer in another browser: %v %v", err, res)
	}

	// The provider's answer is used once.
	toCallback := newBrowser()
	toCallback.Jar = victim.Jar
	toCallback.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.URL.Path == "/oauth/callback" || strings.HasPrefix(req.URL.String(), remoteCallback) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	res, err = browse(t.Context(), toCallback, providerURL) //nolint:bodyclose // read and closed by browse
	if err != nil || res.StatusCode != http.StatusFound {
		t.Fatalf("provider: %v %v", err, res)
	}
	callbackURL := res.Header.Get("Location")
	for i, want := range []int{http.StatusFound, http.StatusBadRequest} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL, nil)
		res, err := toCallback.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("answer %d: %d, want %d", i+1, res.StatusCode, want)
		}
	}
}

// TestRemoteIdentity checks who may sign in as a user: outside the provider's own domains only
// the account in the config, and never a look-alike address; and that changing a user's
// address ends the sign-ins of the old one.
func TestRemoteIdentity(t *testing.T) {
	users := "    owner: {email: owner@example.com, access: [home]}\n    far: {email: far@example.org, access: [home]}\n" +
		"    pinned: {email: pinned@example.org, subject: \"333\", access: [home]}\n"
	rg := startRemote(t, users, "", gateOpts{})
	_, reg := rg.register(t, remoteCallback)
	clientID := str(t, reg, "client_id")
	_, challenge := pkce()
	if q := rg.authorize(t, clientID, "home", challenge, testkit.OIDCAccount{Subject: "444", Email: "far@example.org", EmailVerified: true}); q.Get("error") != "access_denied" {
		t.Fatalf("an address outside the provider's domains without subject: %v", q)
	}
	if !strings.Contains(rg.logs.String(), "remote.users.far.subject") {
		t.Fatal("the refusal does not say how to admit the account")
	}
	rg.signIn(t, "home", testkit.OIDCAccount{Subject: "333", Email: "pinned@example.org", EmailVerified: true})
	if q := rg.authorize(t, clientID, "home", challenge, testkit.OIDCAccount{Subject: "555", Email: "owner@example.co\u212a", EmailVerified: true}); q.Get("error") != "access_denied" {
		t.Fatalf("a look-alike address: %v", q)
	}

	_, tokens := rg.signIn(t, "home", ownerAccount)
	doc := strings.Replace(rg.doc, "owner: {email: owner@example.com", "owner: {email: new-owner@example.com", 1)
	if err := rg.g.Reload(t.Context(), func() (*config.Config, error) { return parseConfig(t, doc), nil }); err != nil {
		t.Fatal(err)
	}
	if status, _ := rg.remoteGet(t, http.MethodPost, "/home/mcp", "Bearer "+str(t, tokens, "access_token"), ""); status != http.StatusUnauthorized {
		t.Fatalf("the old address's token after the change: %d", status)
	}
	_, tokens = rg.signIn(t, "home", testkit.OIDCAccount{Subject: "666", Email: "new-owner@example.com", EmailVerified: true})

	// A reload that leaves the user no server of the bundle ends its tokens for it.
	doc = strings.Replace(doc, "owner: {email: new-owner@example.com, access: [home]}", "owner: {email: new-owner@example.com, access: [shop]}", 1)
	if err := rg.g.Reload(t.Context(), func() (*config.Config, error) { return parseConfig(t, doc), nil }); err != nil {
		t.Fatal(err)
	}
	if status, _ := rg.remoteGet(t, http.MethodPost, "/home/mcp", "Bearer "+str(t, tokens, "access_token"), ""); status != http.StatusUnauthorized {
		t.Fatalf("a token for a bundle the user no longer reaches: %d", status)
	}
}

func TestRemoteIsolation(t *testing.T) {
	rg := startRemote(t, "", "", gateOpts{})
	_, tokens := rg.signIn(t, "home", ownerAccount)
	at := str(t, tokens, "access_token")
	for _, path := range []string{"/lights/mcp", "/mcp", "/_status", "/_healthz", "/_escrow/secrets", "/nope/mcp"} {
		if status, _ := rg.remoteGet(t, http.MethodPost, path, "Bearer "+at, ""); status != http.StatusNotFound && status != http.StatusMethodNotAllowed {
			t.Errorf("%s on the remote listener: %d", path, status)
		}
	}
	if status, _ := rg.remoteGet(t, http.MethodPost, "/home/mcp", "Bearer "+laptopToken, ""); status != http.StatusUnauthorized {
		t.Errorf("the laptop token on the remote listener: %d", status)
	}
	if status, _ := rg.remoteGet(t, http.MethodPost, "/home/mcp", "Bearer "+at, "other.example.com"); status != http.StatusForbidden {
		t.Errorf("another Host: %d", status)
	}
	if status, _, _ := rg.get(t, http.MethodPost, "/lights/mcp", "Bearer "+at); status != http.StatusUnauthorized {
		t.Errorf("a remote token on the main listener: %d", status)
	}
	if status, _ := rg.remoteGet(t, http.MethodGet, "/.well-known/oauth-authorization-server", "", "127.0.0.1"); status != http.StatusOK {
		t.Errorf("the Host of remote.url without its port: %d", status)
	}
	if status, _ := rg.remoteGet(t, http.MethodGet, "/.well-known/oauth-protected-resource/nope/mcp", "", ""); status != http.StatusNotFound {
		t.Errorf("metadata of an unknown bundle: %d", status)
	}
}

func TestRemoteRestartAndReload(t *testing.T) {
	state := t.TempDir()
	rg := startRemote(t, "", "", gateOpts{stateDir: state})
	clientID, tokens := rg.signIn(t, "home", ownerAccount)
	guestClient, guest := rg.signIn(t, "home", guestAccount)
	rg.stop()

	r2 := startGate(t, rg.doc, gateOpts{stateDir: state})
	r2.waitReady(t, "lights")
	rg2 := &remoteGate{running: r2, url: rg.url, oidc: rg.oidc, doc: rg.doc}
	if status, _ := rg2.remoteGet(t, http.MethodPost, "/home/mcp", "Bearer "+str(t, tokens, "access_token"), ""); status != http.StatusUnauthorized {
		t.Fatalf("an access token survived the restart: %d", status)
	}
	status, fresh := rg2.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(t, tokens, "refresh_token")}, "client_id": {clientID}})
	if status != http.StatusOK {
		t.Fatalf("refresh after restart: %d %v", status, fresh)
	}
	status, g2 := rg2.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(t, guest, "refresh_token")}, "client_id": {guestClient}})
	if status != http.StatusOK {
		t.Fatalf("guest refresh after restart: %d %v", status, g2)
	}

	// A reload that drops guest ends its tokens at once.
	doc := strings.Replace(rg.doc, "    guest: {email: guest@example.com, access: [lights, store]}\n", "", 1)
	if err := r2.g.Reload(t.Context(), func() (*config.Config, error) { return parseConfig(t, doc), nil }); err != nil {
		t.Fatal(err)
	}
	if status, _ := rg2.remoteGet(t, http.MethodPost, "/home/mcp", "Bearer "+str(t, g2, "access_token"), ""); status != http.StatusUnauthorized {
		t.Fatalf("guest's token after the reload: %d", status)
	}
	if _, err := rg2.connectRemote(t, "home", str(t, fresh, "access_token")); err != nil {
		t.Fatalf("owner after the reload: %v", err)
	}
	if status, out := rg2.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(t, g2, "refresh_token")}, "client_id": {guestClient}}); status != http.StatusBadRequest {
		t.Fatalf("guest's refresh after the reload: %d %v", status, out)
	}
}

func TestRemoteMetadata(t *testing.T) {
	rg := startRemote(t, "", "", gateOpts{})
	ctx := t.Context()
	prm, err := oauthex.GetProtectedResourceMetadata(ctx, rg.url+"/.well-known/oauth-protected-resource/home/mcp", rg.url+"/home/mcp", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(prm.AuthorizationServers, []string{rg.url}) {
		t.Fatalf("resource metadata %+v", prm)
	}
	asm, err := auth.GetAuthServerMetadata(ctx, rg.url, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if asm.Issuer != rg.url || asm.RegistrationEndpoint != rg.url+"/oauth/register" || !slices.Equal(asm.CodeChallengeMethodsSupported, []string{"S256"}) {
		t.Fatalf("server metadata %+v", asm)
	}
}

// TestRemoteSDKClient signs in with the MCP SDK's own OAuth client, which discovers everything
// from the 401 and registers dynamically.
func TestRemoteSDKClient(t *testing.T) {
	rg := startRemote(t, "", "", gateOpts{})
	rg.oidc.SignIn(ownerAccount)
	fetch := func(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
		res, err := browse(ctx, newBrowser(), args.URL)
		if err != nil {
			return nil, err
		}
		res.Body.Close()
		loc, err := res.Location()
		if err != nil {
			return nil, errors.New("no redirect to the client")
		}
		return &auth.AuthorizationResult{Code: loc.Query().Get("code"), State: loc.Query().Get("state"), Iss: loc.Query().Get("iss")}, nil
	}
	h, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		RedirectURL:                     remoteCallback,
		DynamicClientRegistrationConfig: &auth.DynamicClientRegistrationConfig{Metadata: &oauthex.ClientRegistrationMetadata{RedirectURIs: []string{remoteCallback}, TokenEndpointAuthMethod: "none"}},
		AuthorizationCodeFetcher:        fetch,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "sdk", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: rg.url + "/home/mcp", OAuthHandler: h, MaxRetries: -1, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	if got := serversOf(t, cs); !slices.Equal(got, []string{"bills", "lights"}) {
		t.Fatalf("the SDK client reaches %v", got)
	}
}
