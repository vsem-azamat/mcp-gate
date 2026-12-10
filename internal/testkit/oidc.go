package testkit

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// OIDCAccount is who the fake provider signs in.
type OIDCAccount struct {
	Subject       string
	Email         string
	EmailVerified bool
}

// OIDC is a fake OpenID Connect provider. Its authorize endpoint signs in Account at once and
// sends the browser back; its token endpoint returns an ID token signed with its own key.
type OIDC struct {
	URL      string
	ClientID string
	mu       sync.Mutex
	account  OIDCAccount
	codes    map[string]idCode
	key      *rsa.PrivateKey
	// WrongNonce makes the ID tokens carry another nonce.
	WrongNonce bool
	// WrongAudience makes the ID tokens name another audience.
	WrongAudience bool
}

type idCode struct {
	nonce   string
	account OIDCAccount
}

// NewOIDC starts a fake provider for the client clientID until the test ends.
func NewOIDC(t *testing.T, clientID string) *OIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &OIDC{ClientID: clientID, codes: map[string]idCode{}, key: key}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p.URL = srv.URL
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONBody(w, map[string]any{
			"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/jwks", "response_types_supported": []string{"code"},
			"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONBody(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != p.ClientID || q.Get("code_challenge_method") != "S256" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		code := rand.Text()
		p.mu.Lock()
		p.codes[code] = idCode{nonce: q.Get("nonce"), account: p.account}
		p.mu.Unlock()
		u, _ := url.Parse(q.Get("redirect_uri"))
		v := url.Values{"code": {code}, "state": {q.Get("state")}}
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // G710: a test provider redirecting to the test's own callback
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		p.mu.Lock()
		c, ok := p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		wrongNonce, wrongAud := p.WrongNonce, p.WrongAudience
		p.mu.Unlock()
		if !ok || r.PostForm.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			writeJSONBody(w, map[string]string{"error": "invalid_grant"})
			return
		}
		nonce, aud := c.nonce, p.ClientID
		if wrongNonce {
			nonce = "other"
		}
		if wrongAud {
			aud = "someone-else"
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		now := time.Now()
		raw, err := jwt.Signed(signer).Claims(jwt.Claims{
			Issuer: p.URL, Subject: c.account.Subject, Audience: jwt.Audience{aud},
			IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Hour)),
		}).Claims(map[string]any{"nonce": nonce, "email": c.account.Email, "email_verified": c.account.EmailVerified}).Serialize()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSONBody(w, map[string]any{"access_token": "provider-at", "token_type": "Bearer", "expires_in": 3600, "id_token": raw})
	})
	return p
}

// SignIn sets the account the next sign-ins return.
func (p *OIDC) SignIn(a OIDCAccount) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.account = a
}

func writeJSONBody(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	body, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(body)
}
