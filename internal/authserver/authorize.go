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

	"github.com/vsem-azamat/mcp-gate/internal/config"
)

// request is an authorization request the person has yet to confirm, sealed into the consent
// form; signin is one on its way through the provider, sealed into the state sent there. Neither
// is kept by the server, so sign-ins in progress cost it nothing; the cookie named by binding
// ties both to the browser that asked.
type request struct {
	Client      string `json:"c"`
	RedirectURI string `json:"r"`
	// RedirectSent is whether the authorization request named the redirect URI, which the code
	// exchange must then repeat (RFC 6749 4.1.3).
	RedirectSent bool      `json:"rs,omitempty"`
	ClientState  string    `json:"s,omitempty"`
	Challenge    string    `json:"p"`
	Bundle       string    `json:"b"`
	Binding      string    `json:"k"`
	Expires      time.Time `json:"e"`
}

type signin struct {
	request
	Nonce    string `json:"n"`
	Verifier string `json:"v"` // our PKCE verifier toward the provider
}

// code is an authorization code waiting to be exchanged.
type code struct {
	client      string
	redirectURI string
	// redirectSent: the exchange must repeat the redirect URI.
	redirectSent bool
	challenge    string
	bundle       string
	id           identity
	expires      time.Time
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
	if s.loginErr != nil && s.now().Before(s.retryAt) {
		err := s.loginErr
		s.mu.Unlock()
		return nil, err
	}
	r := *s.cfg.Remote
	s.mu.Unlock()
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, s.http), r.Login.Issuer)
	if err != nil {
		err = fmt.Errorf("discovery of the login provider failed: %w", err)
		s.mu.Lock()
		s.loginErr, s.retryAt = err, s.now().Add(discoveryRetry)
		s.mu.Unlock()
		return nil, err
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

// authorize handles GET /oauth/authorize: it checks the request and asks the person to confirm
// it. Nothing is stored; the request is sealed into the consent form.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	if !s.allow(r, limitAuthorize) {
		http.Error(w, "Too many requests.", http.StatusTooManyRequests)
		return
	}
	q := r.URL.Query()
	for _, k := range []string{"client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "resource", "state"} {
		if len(q[k]) > 1 {
			errorPage(w, "Bad request: a parameter is repeated.")
			return
		}
	}
	clientID, redirectURI := q.Get("client_id"), q.Get("redirect_uri")
	info, err := s.clientInfo(r.Context(), clientID)
	if err != nil {
		s.warn("authorization refused: unknown client", "reason", err.Error())
		errorPage(w, "Unknown client.")
		return
	}
	if redirectURI == "" && len(info.RedirectURIs) == 1 {
		redirectURI = info.RedirectURIs[0]
	}
	if !slices.Contains(info.RedirectURIs, redirectURI) || !s.allowedRedirect(redirectURI) {
		s.warn("authorization refused: redirect URI not allowed")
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
	req := request{
		Client: clientID, RedirectURI: redirectURI, RedirectSent: q.Get("redirect_uri") != "", ClientState: clientState, Challenge: q.Get("code_challenge"),
		Bundle: bundle, Binding: s.browserBinding(w, r), Expires: s.now().Add(pendingTTL),
	}
	iu, _ := url.Parse(s.issuer())
	writeConsent(w, consentData{
		Host: iu.Host, Bundle: bundle, Name: info.Name, RedirectURI: redirectURI,
		Action: PathAuthorize, Request: s.seal.seal(sealConsent, req),
	})
}

// consent handles POST /oauth/authorize, the confirmation of the consent page: it sends the
// browser to the provider. The binding cookie must come with it, which a form posted from
// another site does not carry (SameSite=Lax).
func (s *Server) consent(w http.ResponseWriter, r *http.Request) {
	if !s.allow(r, limitAuthorize) {
		http.Error(w, "Too many requests.", http.StatusTooManyRequests)
		return
	}
	if !readForm(w, r) {
		errorPage(w, "Bad request.")
		return
	}
	var req request
	sealed := r.PostForm.Get("request")
	if len(sealed) > maxSealedBytes || s.seal.open(sealConsent, sealed, &req) != nil || !s.now().Before(req.Expires) {
		errorPage(w, "This sign-in has expired or is unknown. Start again from your application.")
		return
	}
	if !s.boundTo(r, req.Binding) {
		s.warn("authorization refused: the confirmation came without the browser's cookie")
		errorPage(w, "This sign-in was started in another browser. Start again from your application.")
		return
	}
	if ok, err := s.stillAllowed(r.Context(), &req); !ok {
		errorPage(w, allowedMessage(err))
		return
	}
	l, err := s.provider(r.Context())
	if err != nil {
		s.warn("sign-in impossible", "error", err.Error())
		s.redirectError(w, r, req.RedirectURI, req.ClientState, "temporarily_unavailable")
		return
	}
	si := signin{request: req, Nonce: randomToken(), Verifier: oauth2.GenerateVerifier()}
	w.Header().Set("Cache-Control", "no-store")
	target := l.oauth.AuthCodeURL(s.seal.seal(sealSignin, si), oidc.Nonce(si.Nonce), oauth2.S256ChallengeOption(si.Verifier))
	http.Redirect(w, r, target, http.StatusSeeOther)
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
	Email           string     `json:"email"`
	AuthorizedParty string     `json:"azp"`
	EmailVerified   stringBool `json:"email_verified"`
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
	var p signin
	ours := q.Get("state")
	if len(ours) > maxSealedBytes || s.seal.open(sealSignin, ours, &p) != nil || !s.now().Before(p.Expires) {
		errorPage(w, "This sign-in has expired or is unknown. Start again from your application.")
		return
	}
	if !s.boundTo(r, p.Binding) {
		// Another browser's sign-in: a provider code planted in this one, or this one's state
		// carried to another.
		s.warn("sign-in refused: the provider's answer came without the browser's cookie")
		errorPage(w, "This sign-in was started in another browser. Start again from your application.")
		return
	}
	if !s.allow(r, limitAuthorize) {
		http.Error(w, "Too many requests.", http.StatusTooManyRequests)
		return
	}
	if ok, err := s.stillAllowed(r.Context(), &p.request); !ok {
		errorPage(w, allowedMessage(err))
		return
	}
	if !s.useSignin(p.Nonce, p.Expires) {
		errorPage(w, "This sign-in was already used. Start again from your application.")
		return
	}
	if q.Get("error") != "" {
		s.warn("sign-in refused by the provider")
		s.redirectError(w, r, p.RedirectURI, p.ClientState, "access_denied")
		return
	}
	id, reason, err := s.identify(r.Context(), &p, q.Get("code"))
	if err != nil {
		s.warn("sign-in failed", "error", err.Error())
		s.redirectError(w, r, p.RedirectURI, p.ClientState, "server_error")
		return
	}
	if reason != "" {
		s.warn("sign-in refused", "reason", reason, "bundle", p.Bundle)
		s.redirectError(w, r, p.RedirectURI, p.ClientState, "access_denied")
		return
	}
	c := randomToken()
	s.mu.Lock()
	s.codes[digest(c)] = &code{client: p.Client, redirectURI: p.RedirectURI, redirectSent: p.RedirectSent, challenge: p.Challenge, bundle: p.Bundle, id: id, expires: s.now().Add(codeTTL)}
	s.mu.Unlock()
	s.logger.Info("signed in", "user", id.User, "bundle", p.Bundle)
	q2 := url.Values{"code": {c}, "iss": {s.issuer()}}
	if p.ClientState != "" {
		q2.Set("state", p.ClientState)
	}
	redirect(w, r, p.RedirectURI, q2)
}

// stillAllowed checks a sealed request against the current config: a reload may have removed
// its client's redirect URI, its client or its bundle since it was sealed.
// An error means the client could not be looked up just now, as opposed to no longer allowed.
func (s *Server) stillAllowed(ctx context.Context, req *request) (bool, error) {
	info, err := s.clientInfo(ctx, req.Client)
	if errors.Is(err, errCIMDBusy) || ctx.Err() != nil {
		return false, err
	}
	if err != nil || !slices.Contains(info.RedirectURIs, req.RedirectURI) || !s.allowedRedirect(req.RedirectURI) {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.Remote.Bundles[req.Bundle] != nil, nil
}

// allowedMessage is the error page text when stillAllowed refuses.
func allowedMessage(err error) string {
	if err != nil {
		return "The application cannot be checked just now. Try again in a minute."
	}
	return "The application or its redirect URI is no longer allowed."
}

// useSignin marks a sign-in's provider answer as used; false when it was. The marks are kept
// until the sign-in expires, at most maxUsedSignins of them, the soonest to expire going first.
func (s *Server) useSignin(nonce string, expires time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.used[nonce]; ok {
		return false
	}
	if len(s.used) >= maxUsedSignins {
		now := s.now()
		for n, exp := range s.used {
			if !now.Before(exp) {
				delete(s.used, n)
			}
		}
		for len(s.used) >= maxUsedSignins {
			first := ""
			for n, exp := range s.used {
				if first == "" || exp.Before(s.used[first]) {
					first = n
				}
			}
			delete(s.used, first)
		}
	}
	s.used[nonce] = expires
	return true
}

// identity is who a sign-in proved to be: a user of the config, and the provider's account,
// which a grant keeps so that a change of the user's address or account ends it.
type identity struct {
	User    string
	Issuer  string
	Email   string // lower case
	Subject string
}

// identify exchanges the provider's code and finds the user of the config it signs in. A
// refusal has a reason and no error; an error means the provider could not be used. The
// reasons never hold the address of a person who is not in the config.
func (s *Server) identify(ctx context.Context, p *signin, providerCode string) (identity, string, error) {
	var none identity
	if providerCode == "" {
		return none, "the provider sent no code", nil
	}
	l, err := s.provider(ctx)
	if err != nil {
		return none, "", err
	}
	ctx = oidc.ClientContext(ctx, s.http)
	tok, err := l.oauth.Exchange(ctx, providerCode, oauth2.VerifierOption(p.Verifier))
	if err != nil {
		return none, "", errors.New("the provider refused the code exchange")
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return none, "", errors.New("the provider returned no ID token")
	}
	idt, err := l.verifier.Verify(ctx, raw)
	if err != nil {
		return none, "the ID token did not verify", nil
	}
	if idt.Nonce != p.Nonce {
		return none, "the ID token has another nonce", nil
	}
	var cl idClaims
	if err := idt.Claims(&cl); err != nil {
		return none, "the ID token claims cannot be read", nil
	}
	if cl.AuthorizedParty != "" && cl.AuthorizedParty != l.oauth.ClientID {
		return none, "the ID token was issued to another client", nil
	}
	if idt.Subject == "" {
		return none, "the ID token has no subject", nil
	}
	if !cl.EmailVerified {
		return none, "the email address is not verified", nil
	}
	email, ok := config.NormalEmail(cl.Email)
	if !ok {
		return none, "the address is not a plain ASCII address", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rm := s.cfg.Remote
	name := rm.RemoteUserByEmail(email)
	if name == "" {
		return none, "the address is not a user's", nil
	}
	u := rm.Users[name]
	id := identity{User: name, Issuer: rm.Login.Issuer, Email: email, Subject: idt.Subject}
	switch rec := s.st.Subjects[name]; {
	case u.Subject != "":
		if u.Subject != idt.Subject {
			return none, "the account is not the one in the config for user " + name, nil
		}
	case rec != nil && rec.matches(id):
		if rec.Subject != idt.Subject {
			return none, "the account differs from the one recorded at the first sign-in of user " + name, nil
		}
	case rm.AuthoritativeEmail(email):
		s.st.Subjects[name] = &subjectRecord{Issuer: id.Issuer, Email: email, Subject: idt.Subject}
		s.saveLocked()
		s.logger.Info("recorded the account of the first sign-in", "user", name)
	default:
		// The provider may vouch for an address it does not own (a former owner's account),
		// so the first account to sign in is not trusted: the operator pins the subject.
		s.logger.Warn("sign-in refused: the user has no subject and the provider does not own the address; "+
			"if this sign-in was the user's, set remote.users."+name+".subject to the subject logged here", "user", name, "subject", idt.Subject)
		return none, "user " + name + " needs a subject in the config", nil
	}
	if len(s.cfg.RemoteReach(name, p.Bundle)) == 0 {
		return none, "user " + name + " reaches no server of the bundle", nil
	}
	return id, "", nil
}
