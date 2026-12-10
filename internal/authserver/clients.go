package authserver

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Bounds of a client ID metadata document fetch.
const (
	cimdTimeout  = 5 * time.Second
	maxCIMDBytes = 64 << 10
)

// Token endpoint auth methods.
const (
	authNone        = "none"
	authSecretPost  = "client_secret_post"
	authSecretBasic = "client_secret_basic"
)

// allowedRedirect reports whether a redirect URI is one of the config's.
func (s *Server) allowedRedirect(uri string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.cfg.Remote.Clients.RedirectURIs, uri)
}

// cimdURL reports whether a client ID is the URL of a metadata document on an allowed host.
func (s *Server) cimdURL(clientID string) bool {
	u, err := url.Parse(clientID)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Port() != "" || u.Path == "" || u.Path == "/" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.cfg.Remote.Clients.MetadataDocumentHosts, u.Hostname()) && u.Host == u.Hostname()
}

// clientRedirectURIs returns the redirect URIs a client registered or its metadata document
// names.
func (s *Server) clientRedirectURIs(ctx context.Context, clientID string) ([]string, error) {
	if clientID == "" {
		return nil, errors.New("no client_id")
	}
	if s.cimdURL(clientID) {
		return s.fetchCIMD(ctx, clientID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.st.Clients[clientID]
	if c == nil {
		return nil, errors.New("the client is not registered")
	}
	return slices.Clone(c.RedirectURIs), nil
}

// fetchCIMD reads a client ID metadata document: https only, no redirects, bounded in time and
// size, and naming its own URL as client_id.
func (s *Server) fetchCIMD(ctx context.Context, clientID string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, cimdTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil) //nolint:gosec // G704: an https URL on a host of remote.clients.metadataDocumentHosts (cimdURL)
	if err != nil {
		return nil, errors.New("the metadata document URL is invalid")
	}
	req.Header.Set("Accept", "application/json")
	hc := *s.http
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req) //nolint:gosec // G704: see the request above
	if err != nil {
		return nil, errors.New("the metadata document cannot be fetched")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the metadata document answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCIMDBytes+1))
	if err != nil || len(body) > maxCIMDBytes {
		return nil, errors.New("the metadata document is too large or unreadable")
	}
	var doc struct {
		ClientID     string   `json:"client_id"`
		RedirectURIs []string `json:"redirect_uris"`
		AuthMethod   string   `json:"token_endpoint_auth_method"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, errors.New("the metadata document is not JSON")
	}
	if doc.ClientID != clientID {
		return nil, errors.New("the metadata document names another client_id")
	}
	if doc.AuthMethod != "" && doc.AuthMethod != authNone {
		return nil, errors.New("the metadata document asks for a client authentication the gate does not support")
	}
	return doc.RedirectURIs, nil
}

// registration is the body of a dynamic client registration request (RFC 7591).
type registration struct {
	RedirectURIs  []string `json:"redirect_uris"`
	AuthMethod    string   `json:"token_endpoint_auth_method"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
	ClientName    string   `json:"client_name"`
}

// register handles POST /oauth/register.
func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		registrationError(w, "invalid_client_metadata", "the body must be JSON")
		return
	}
	var reg registration
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxFormBytes))
	if err := dec.Decode(&reg); err != nil {
		registrationError(w, "invalid_client_metadata", "the body is not valid JSON")
		return
	}
	if len(reg.RedirectURIs) == 0 || len(reg.RedirectURIs) > 10 {
		registrationError(w, "invalid_redirect_uri", "name between one and ten redirect URIs")
		return
	}
	for _, u := range reg.RedirectURIs {
		if !s.allowedRedirect(u) {
			s.logger.Warn("registration refused: redirect URI not allowed")
			registrationError(w, "invalid_redirect_uri", "a redirect URI is not allowed by this server")
			return
		}
	}
	method := reg.AuthMethod
	if method == "" {
		method = authSecretBasic // the RFC 7591 default
	}
	if method != authNone && method != authSecretPost && method != authSecretBasic {
		registrationError(w, "invalid_client_metadata", "token_endpoint_auth_method must be none, client_secret_post or client_secret_basic")
		return
	}
	if reg.GrantTypes != nil && !slices.Contains(reg.GrantTypes, "authorization_code") {
		registrationError(w, "invalid_client_metadata", "grant_types must include authorization_code")
		return
	}
	for _, g := range reg.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			registrationError(w, "invalid_client_metadata", "only the authorization_code and refresh_token grant types are supported")
			return
		}
	}
	if reg.ResponseTypes != nil && !slices.Equal(reg.ResponseTypes, []string{"code"}) {
		registrationError(w, "invalid_client_metadata", "response_types must be [code]")
		return
	}
	name := strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, reg.ClientName)
	if len(name) > 100 {
		name = name[:100]
	}
	id := randomToken()
	c := &client{Name: name, RedirectURIs: reg.RedirectURIs, AuthMethod: method, CreatedAt: s.now()}
	secret := ""
	if method != authNone {
		secret = randomToken()
		c.SecretHash = digest(secret)
	}
	s.mu.Lock()
	s.sweepLocked()
	if len(s.st.Clients) >= maxClients && !s.evictClientLocked() {
		s.mu.Unlock()
		s.logger.Warn("registration refused: the client limit is reached")
		registrationError(w, "invalid_client_metadata", "this server has too many registered clients")
		return
	}
	s.st.Clients[id] = c
	s.saveLocked()
	s.mu.Unlock()
	s.logger.Info("client registered", "client", logClient(id), "name", name)
	out := map[string]any{
		"client_id": id, "client_id_issued_at": c.CreatedAt.Unix(), "redirect_uris": c.RedirectURIs,
		"token_endpoint_auth_method": method, "grant_types": []string{"authorization_code", "refresh_token"},
		"response_types": []string{"code"},
	}
	if name != "" {
		out["client_name"] = name
	}
	if secret != "" {
		out["client_secret"] = secret
		out["client_secret_expires_at"] = 0
	}
	writeJSON(w, http.StatusCreated, out)
}

// evictClientLocked forgets the oldest registered client that holds no grant; false when every
// client holds one.
func (s *Server) evictClientLocked() bool {
	inUse := map[string]bool{}
	for _, g := range s.st.Grants {
		inUse[g.Client] = true
	}
	oldest, at := "", time.Time{}
	for id, c := range s.st.Clients {
		last := c.UsedAt
		if last.IsZero() {
			last = c.CreatedAt
		}
		if !inUse[id] && (oldest == "" || last.Before(at)) {
			oldest, at = id, last
		}
	}
	if oldest == "" {
		return false
	}
	delete(s.st.Clients, oldest)
	return true
}

// authenticateClient checks the client of a token request: a registered client with its
// secret when it has one, or a metadata document client, which is public.
func (s *Server) authenticateClientLocked(r *http.Request) (string, bool) {
	id, secret, basic := r.BasicAuth()
	if basic {
		var err1, err2 error
		id, err1 = url.QueryUnescape(id)
		secret, err2 = url.QueryUnescape(secret)
		if err1 != nil || err2 != nil {
			return "", false
		}
		if r.PostForm.Get("client_id") != "" && r.PostForm.Get("client_id") != id {
			return "", false
		}
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id == "" {
		return "", false
	}
	c := s.st.Clients[id]
	if c == nil {
		// A metadata document client is public; its binding to the code or grant is checked
		// by the caller.
		return id, strings.HasPrefix(id, "https://") && secret == "" && !basic
	}
	switch c.AuthMethod {
	case authNone:
		return id, secret == "" && !basic
	case authSecretBasic, authSecretPost:
		return id, secret != "" && subtle.ConstantTimeCompare([]byte(digest(secret)), []byte(c.SecretHash)) == 1
	}
	return "", false
}

// logClient shortens a client ID for the log; a metadata document URL is shown whole.
func logClient(id string) string {
	if strings.HasPrefix(id, "https://") || len(id) <= 8 {
		return id
	}
	return id[:8] + "…"
}

func registrationError(w http.ResponseWriter, code, desc string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": code, "error_description": desc})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	body, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}
