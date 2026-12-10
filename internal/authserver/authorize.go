package authserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// pending is a sign-in between /oauth/authorize and /oauth/callback.
type pending struct {
	client      string
	redirectURI string
	clientState string
	challenge   string
	bundle      string
	nonce       string
	verifier    string // our PKCE verifier toward the provider
	expires     time.Time
}

// code is an authorization code waiting to be exchanged.
type code struct {
	client      string
	redirectURI string
	challenge   string
	bundle      string
	user        string
	expires     time.Time
	// grant is set once the code was exchanged; a second exchange revokes it.
	grant string
	used  bool
}

// login is the discovered provider and what is derived from it.
type login struct {
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// provider returns the login provider, discovering it on first use.
func (s *Server) provider(ctx context.Context) (*login, error) {
	s.mu.Lock()
	if l := s.login; l != nil {
		s.mu.Unlock()
		return l, nil
	}
	r := *s.cfg.Remote
	s.mu.Unlock()
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, s.http), r.Login.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discovery of the login provider failed: %w", err)
	}
	l := &login{
		oauth: &oauth2.Config{
			ClientID: r.Login.ClientID, ClientSecret: r.Login.ClientSecret, Endpoint: p.Endpoint(),
			RedirectURL: r.URL + PathCallback, Scopes: r.Login.Scopes,
		},
		verifier: p.Verifier(&oidc.Config{ClientID: r.Login.ClientID, Now: s.now}),
	}
	s.mu.Lock()
	if s.cfg.Remote.Login.Issuer == r.Login.Issuer && s.cfg.Remote.URL == r.URL && !loginChanged(s.cfg.Remote.Login, r.Login) {
		s.login = l
	}
	s.mu.Unlock()
	return l, nil
}

// errorPage answers a request that cannot be sent back to a client: an unknown client, or a
// redirect URI that is not allowed. Nothing in it comes from the request.
func errorPage(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = fmt.Fprintln(w, msg)
}

// redirectError sends an OAuth error back to the client's redirect URI.
func (s *Server) redirectError(w http.ResponseWriter, r *http.Request, redirectURI, clientState, errCode string) {
	q := url.Values{"error": {errCode}, "iss": {s.issuer()}}
	if clientState != "" {
		q.Set("state", clientState)
	}
	redirect(w, r, redirectURI, q)
}

// redirect sends the browser to target with q added to its query.
func redirect(w http.ResponseWriter, r *http.Request, target string, q url.Values) {
	u, _ := url.Parse(target) // target is an allowed redirect URI, already parsed
	v := u.Query()
	for k, vals := range q {
		v[k] = vals
	}
	u.RawQuery = v.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // G710: target is a redirect URI of remote.clients.redirectURIs, checked by the caller
}

// authorize handles GET /oauth/authorize.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for _, k := range []string{"client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "resource", "state"} {
		if len(q[k]) > 1 {
			errorPage(w, "Bad request: a parameter is repeated.")
			return
		}
	}
	clientID, redirectURI := q.Get("client_id"), q.Get("redirect_uri")
	uris, err := s.clientRedirectURIs(r.Context(), clientID)
	if err != nil {
		s.logger.Warn("authorization refused: unknown client", "reason", err.Error())
		errorPage(w, "Unknown client.")
		return
	}
	if redirectURI == "" && len(uris) == 1 {
		redirectURI = uris[0]
	}
	if !slices.Contains(uris, redirectURI) || !s.allowedRedirect(redirectURI) {
		s.logger.Warn("authorization refused: redirect URI not allowed")
		errorPage(w, "The redirect URI is not allowed.")
		return
	}
	clientState := q.Get("state")
	if len(clientState) > 1024 {
		s.redirectError(w, r, redirectURI, "", "invalid_request")
		return
	}
	switch {
	case q.Get("response_type") != "code":
		s.redirectError(w, r, redirectURI, clientState, "unsupported_response_type")
		return
	case q.Get("code_challenge_method") != "S256" || !validChallenge(q.Get("code_challenge")):
		s.redirectError(w, r, redirectURI, clientState, "invalid_request")
		return
	}
	s.mu.Lock()
	bundle, ok := s.bundleOfLocked(q.Get("resource"))
	s.mu.Unlock()
	if !ok {
		s.redirectError(w, r, redirectURI, clientState, "invalid_target")
		return
	}
	l, err := s.provider(r.Context())
	if err != nil {
		s.logger.Error("sign-in impossible", "error", err.Error())
		s.redirectError(w, r, redirectURI, clientState, "temporarily_unavailable")
		return
	}
	p := &pending{
		client: clientID, redirectURI: redirectURI, clientState: clientState, challenge: q.Get("code_challenge"),
		bundle: bundle, nonce: randomToken(), verifier: oauth2.GenerateVerifier(), expires: s.now().Add(pendingTTL),
	}
	ours := randomToken()
	s.mu.Lock()
	s.sweepLocked()
	if len(s.pending) >= maxPending {
		s.mu.Unlock()
		s.logger.Warn("authorization refused: too many sign-ins in progress")
		s.redirectError(w, r, redirectURI, clientState, "temporarily_unavailable")
		return
	}
	s.pending[ours] = p
	s.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, l.oauth.AuthCodeURL(ours, oidc.Nonce(p.nonce), oauth2.S256ChallengeOption(p.verifier)), http.StatusFound)
}

// validChallenge accepts a base64url S256 code challenge.
func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	return !strings.ContainsFunc(c, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
	})
}

// idClaims are the claims of the ID token the gate reads.
type idClaims struct {
	Email         string     `json:"email"`
	EmailVerified stringBool `json:"email_verified"`
}

// stringBool reads a boolean claim that some providers send as a string.
type stringBool bool

func (b *stringBool) UnmarshalJSON(data []byte) error {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	switch t := v.(type) {
	case bool:
		*b = stringBool(t)
	case string:
		*b = stringBool(t == "true")
	default:
		*b = false
	}
	return nil
}

// callback handles GET /oauth/callback, where the provider sends the browser back.
func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ours := q.Get("state")
	s.mu.Lock()
	p := s.pending[ours]
	delete(s.pending, ours)
	s.mu.Unlock()
	if ours == "" || p == nil || !s.now().Before(p.expires) {
		errorPage(w, "This sign-in has expired or is unknown. Start again from your client.")
		return
	}
	if q.Get("error") != "" {
		s.logger.Info("sign-in refused by the provider")
		s.redirectError(w, r, p.redirectURI, p.clientState, "access_denied")
		return
	}
	user, reason, err := s.identify(r.Context(), p, q.Get("code"))
	if err != nil {
		s.logger.Error("sign-in failed", "error", err.Error())
		s.redirectError(w, r, p.redirectURI, p.clientState, "server_error")
		return
	}
	if reason != "" {
		s.logger.Warn("sign-in refused", "reason", reason, "bundle", p.bundle)
		s.redirectError(w, r, p.redirectURI, p.clientState, "access_denied")
		return
	}
	c := randomToken()
	s.mu.Lock()
	s.codes[digest(c)] = &code{client: p.client, redirectURI: p.redirectURI, challenge: p.challenge, bundle: p.bundle, user: user, expires: s.now().Add(codeTTL)}
	s.mu.Unlock()
	s.logger.Info("signed in", "user", user, "bundle", p.bundle)
	q2 := url.Values{"code": {c}, "iss": {s.issuer()}}
	if p.clientState != "" {
		q2.Set("state", p.clientState)
	}
	redirect(w, r, p.redirectURI, q2)
}

// identify exchanges the provider's code and finds the user of the config it signs in. A
// refusal has a reason and no error; an error means the provider could not be used. The
// reasons never hold the address of a person who is not in the config.
func (s *Server) identify(ctx context.Context, p *pending, providerCode string) (user, reason string, err error) {
	if providerCode == "" {
		return "", "the provider sent no code", nil
	}
	l, err := s.provider(ctx)
	if err != nil {
		return "", "", err
	}
	ctx = oidc.ClientContext(ctx, s.http)
	tok, err := l.oauth.Exchange(ctx, providerCode, oauth2.VerifierOption(p.verifier))
	if err != nil {
		return "", "", errors.New("the provider refused the code exchange")
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return "", "", errors.New("the provider returned no ID token")
	}
	idt, err := l.verifier.Verify(ctx, raw)
	if err != nil {
		return "", "the ID token did not verify", nil
	}
	if idt.Nonce != p.nonce {
		return "", "the ID token has another nonce", nil
	}
	var cl idClaims
	if err := idt.Claims(&cl); err != nil {
		return "", "the ID token claims cannot be read", nil
	}
	if idt.Subject == "" {
		return "", "the ID token has no subject", nil
	}
	if !cl.EmailVerified {
		return "", "the email address is not verified", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name := ""
	for n, u := range s.cfg.Remote.Users {
		if u != nil && strings.EqualFold(u.Email, cl.Email) {
			name = n
		}
	}
	if name == "" {
		return "", "the address is not a user's", nil
	}
	u := s.cfg.Remote.Users[name]
	switch want := u.Subject; {
	case want != "" && want != idt.Subject:
		return "", "the account is not the one in the config for user " + name, nil
	case want == "":
		if got, ok := s.st.Subjects[name]; ok && got != idt.Subject {
			return "", "the account differs from the one recorded at the first sign-in of user " + name, nil
		} else if !ok {
			s.st.Subjects[name] = idt.Subject
			s.saveLocked()
		}
	}
	if len(s.cfg.RemoteReach(name, p.bundle)) == 0 {
		return "", "user " + name + " reaches no server of the bundle", nil
	}
	return name, "", nil
}
