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
	"sync"
	"time"
	"unicode"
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
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cimdURLLocked(clientID)
}

func (s *Server) cimdURLLocked(clientID string) bool {
	u, err := url.Parse(clientID)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Port() != "" || u.Path == "" || u.Path == "/" {
		return false
	}
	return slices.Contains(s.cfg.Remote.Clients.MetadataDocumentHosts, u.Hostname()) && u.Host == u.Hostname()
}

// clientInfo is what the server knows of a client before a sign-in.
type clientInfo struct {
	Name         string
	RedirectURIs []string
}

// clientInfo returns the redirect URIs and name a client registered or its metadata document
// names.
func (s *Server) clientInfo(ctx context.Context, clientID string) (*clientInfo, error) {
	if clientID == "" {
		return nil, errors.New("no client_id")
	}
	if s.cimdURL(clientID) {
		return s.cimd.get(ctx, clientID, s.fetchCIMD)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.clientLocked(clientID)
	if c == nil {
		return nil, errors.New("the client is not registered")
	}
	return &clientInfo{Name: c.Name, RedirectURIs: slices.Clone(c.RedirectURIs)}, nil
}

// clientRedirectURIs returns the redirect URIs of a client.
func (s *Server) clientRedirectURIs(ctx context.Context, clientID string) ([]string, error) {
	info, err := s.clientInfo(ctx, clientID)
	if err != nil {
		return nil, err
	}
	return info.RedirectURIs, nil
}

// fetchCIMD reads a client ID metadata document: https only, no redirects, bounded in time and
// size, and naming its own URL as client_id.
func (s *Server) fetchCIMD(ctx context.Context, clientID string) (*clientInfo, error) {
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
		ClientName   string   `json:"client_name"`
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
	return &clientInfo{Name: cleanName(doc.ClientName), RedirectURIs: doc.RedirectURIs}, nil
}

// cleanName drops control characters from a client's name and keeps at most 100 characters.
func cleanName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, name)
	if r := []rune(name); len(r) > 100 {
		name = string(r[:100])
	}
	return strings.TrimSpace(name)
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
	if !s.allow(r, limitRegister) {
		w.Header().Set("Retry-After", "600")
		registrationError(w, "invalid_client_metadata", "too many registrations from this address; try later")
		return
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		registrationError(w, "invalid_client_metadata", "the body must be JSON")
		return
	}
	var reg registration
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(formReadTimeout))
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxFormBytes))
	err := dec.Decode(&reg)
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil {
		registrationError(w, "invalid_client_metadata", "the body is not valid JSON")
		return
	}
	if len(reg.RedirectURIs) == 0 || len(reg.RedirectURIs) > 10 {
		registrationError(w, "invalid_redirect_uri", "name between one and ten redirect URIs")
		return
	}
	for _, u := range reg.RedirectURIs {
		if !s.allowedRedirect(u) {
			s.warn("registration refused: redirect URI not allowed")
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
	name := cleanName(reg.ClientName)
	c := &client{Name: name, RedirectURIs: reg.RedirectURIs, AuthMethod: method, CreatedAt: s.now()}
	secret := ""
	if method != authNone {
		secret = randomToken()
		c.SecretHash = digest(secret)
	}
	// A new client is kept by no one but itself: its ID is the sealed registration, so that
	// registrations cost the server no memory or disk. It is stored at its first sign-in.
	id := sealedClientPrefix + s.seal.seal(sealClient, c)
	s.logger.Debug("client registered", "name", name)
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

// sealedClientPrefix starts the ID of a client registered but not yet stored.
const sealedClientPrefix = "r."

// clientLocked returns a client by ID: a stored one, or one whose sealed registration is valid
// and less than unusedClientTTL old; nil for none.
func (s *Server) clientLocked(id string) *client {
	if c := s.st.Clients[id]; c != nil {
		return c
	}
	sealed, ok := strings.CutPrefix(id, sealedClientPrefix)
	if !ok || len(sealed) > maxSealedBytes {
		return nil
	}
	var c client
	if s.seal.open(sealClient, sealed, &c) != nil || s.now().Sub(c.CreatedAt) > unusedClientTTL {
		return nil
	}
	return &c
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
	c := s.clientLocked(id)
	if c == nil {
		// A metadata document client is public; its binding to the code or grant is checked
		// by the caller.
		return id, s.cimdURLLocked(id) && secret == "" && !basic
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

// Bounds of client ID metadata document fetches.
const (
	cimdCacheTTL   = 5 * time.Minute
	cimdConcurrent = 4
	cimdCacheSize  = 256
)

var errCIMDBusy = errors.New("too many metadata documents are being fetched")

// cimdCache keeps fetched metadata documents, and failures, for cimdCacheTTL, and lets at most
// cimdConcurrent fetches run at once, so that authorization requests cannot make the gate fetch
// on each of them. A request waits for a free fetch while its context lets it.
type cimdCache struct {
	now     func() time.Time
	sem     chan struct{}
	mu      sync.Mutex
	entries map[string]*cimdEntry
}

type cimdEntry struct {
	done    chan struct{}
	info    *clientInfo
	err     error
	expires time.Time
}

func newCIMDCache(now func() time.Time) *cimdCache {
	return &cimdCache{now: now, sem: make(chan struct{}, cimdConcurrent), entries: map[string]*cimdEntry{}}
}

func (e *cimdEntry) finished() bool {
	select {
	case <-e.done:
		return true
	default:
		return false
	}
}

// makeRoomLocked drops expired entries and, if still full, the finished one that expires first.
func (c *cimdCache) makeRoomLocked() {
	now := c.now()
	for k, e := range c.entries {
		if e.finished() && now.After(e.expires) {
			delete(c.entries, k)
		}
	}
	for len(c.entries) >= cimdCacheSize {
		first := ""
		for k, e := range c.entries {
			if e.finished() && (first == "" || e.expires.Before(c.entries[first].expires)) {
				first = k
			}
		}
		if first == "" {
			return // all in flight; bounded by cimdConcurrent waiting fetches
		}
		delete(c.entries, first)
	}
}

func (c *cimdCache) get(ctx context.Context, id string, fetch func(context.Context, string) (*clientInfo, error)) (*clientInfo, error) {
	c.mu.Lock()
	e := c.entries[id]
	if e != nil && e.finished() && c.now().After(e.expires) {
		e = nil
	}
	if e == nil {
		if len(c.entries) >= cimdCacheSize {
			c.makeRoomLocked()
		}
		if len(c.entries) >= cimdCacheSize {
			c.mu.Unlock()
			return nil, errCIMDBusy
		}
		e = &cimdEntry{done: make(chan struct{})}
		c.entries[id] = e
		c.mu.Unlock()
		wait, cancel := context.WithTimeout(ctx, cimdTimeout)
		select {
		case c.sem <- struct{}{}:
			cancel()
			// A fetch outlives the request that started it, bounded by cimdTimeout.
			e.info, e.err = fetch(context.WithoutCancel(ctx), id)
			<-c.sem
			e.expires = c.now().Add(cimdCacheTTL)
		case <-wait.Done():
			cancel()
			e.err = errCIMDBusy
			e.expires = c.now() // not cached
		}
		close(e.done)
	} else {
		c.mu.Unlock()
	}
	select {
	case <-e.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if e.err != nil {
		return nil, e.err
	}
	return &clientInfo{Name: e.info.Name, RedirectURIs: slices.Clone(e.info.RedirectURIs)}, nil
}
