// Package authserver is the OAuth authorization server of the remote listener. Clients register
// dynamically (RFC 7591) or name a client ID metadata document, the person signs in with an
// external OpenID Connect provider, and only users of the config get tokens. Tokens are opaque:
// access tokens live in memory, refresh grants in a state file, both only as SHA-256 digests.
package authserver

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/vsem-azamat/mcp-gate/internal/config"
)

// Lifetimes and bounds of what the server keeps in memory.
const (
	codeTTL          = 60 * time.Second
	pendingTTL       = 10 * time.Minute // from the authorization request to the provider's answer
	bindingTTL       = 24 * time.Hour   // the browser's binding cookie
	maxClients       = 1000             // clients that signed someone in, kept in the state file
	maxFreshClients  = 1000             // clients registered but not yet used, kept in memory
	freshClientGrace = 15 * time.Minute // a fresh client is not evicted before this age
	unusedClientTTL  = 24 * time.Hour   // a client registered but never used to sign in
	idleClientTTL    = 30 * 24 * time.Hour
	maxGrantsPerUser = 50
	maxFormBytes     = 64 << 10
	formReadTimeout  = 10 * time.Second
	discoveryRetry   = 30 * time.Second // a failed discovery of the provider is not retried sooner
)

// Paths of the endpoints.
const (
	PathAuthorize        = "/oauth/authorize"
	PathCallback         = "/oauth/callback"
	PathToken            = "/oauth/token" //nolint:gosec // G101: a path, not a credential
	PathRegister         = "/oauth/register"
	PathServerMetadata   = "/.well-known/oauth-authorization-server"
	PathOpenIDMetadata   = "/.well-known/openid-configuration"
	PathResourceMetadata = "/.well-known/oauth-protected-resource"
)

// Options configures a Server.
type Options struct {
	// StateDir is the gate's state directory; the server keeps remote/state.json there.
	StateDir string
	Logger   *slog.Logger
	// HTTPClient reaches the login provider and client ID metadata documents; nil for a
	// default with timeouts.
	HTTPClient *http.Client
	// Now is the clock; nil for time.Now.
	Now func() time.Time
	// ClientIP returns the address of a request's client, for rate limits and the log; nil
	// for the connection's address.
	ClientIP func(*http.Request) string
}

// Server is the authorization server. Its methods are safe for concurrent use.
type Server struct {
	logger   *slog.Logger
	http     *http.Client
	now      func() time.Time
	path     string
	seal     *sealer
	clientIP func(*http.Request) string
	limits   *limiter
	logLimit *rate.Limiter // warnings caused by unauthenticated requests
	cimd     *cimdCache

	mu       sync.Mutex
	cfg      *config.Config
	st       *state
	fresh    map[string]*client      // registered, not yet used to sign in; memory only
	access   map[string]*accessToken // by digest
	codes    map[string]*code        // by digest
	refresh  map[string]string       // refresh digest (current or retired) → grant ID
	login    *login                  // the provider, discovered on first use
	loginErr error                   // the last failed discovery, until loginRetry
	retryAt  time.Time
}

type accessToken struct {
	grant   string
	bundle  string
	expires time.Time
}

// New makes a server for cfg, which must have remote set, reading the state file.
func New(cfg *config.Config, opts Options) (*Server, error) {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	path := filepath.Join(opts.StateDir, "remote", "state.json")
	st, err := loadState(path)
	if err != nil {
		return nil, err
	}
	if opts.ClientIP == nil {
		opts.ClientIP = func(r *http.Request) string { return r.RemoteAddr }
	}
	s := &Server{
		logger: opts.Logger.With("component", "remote"), http: opts.HTTPClient, now: opts.Now, path: path,
		seal: newSealer(), clientIP: opts.ClientIP, limits: newLimiter(opts.Now), logLimit: rate.NewLimiter(rate.Every(time.Second), 20),
		cimd: newCIMDCache(),
		cfg:  cfg, st: st, fresh: map[string]*client{}, access: map[string]*accessToken{}, codes: map[string]*code{}, refresh: map[string]string{},
	}
	for id, g := range st.Grants {
		s.refresh[g.RefreshHash] = id
		for _, h := range g.Retired {
			s.refresh[h] = id
		}
	}
	s.mu.Lock()
	changed := s.sweepLocked()
	s.mu.Unlock()
	if changed {
		s.saveLocked()
	}
	return s, nil
}

// Reconfigure applies a reloaded config: grants of users that left it, or that no longer reach a
// server of their bundle, end at once, as do their access tokens.
func (s *Server) Reconfigure(cfg *config.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cfg.Remote
	s.cfg = cfg
	if loginChanged(old.Login, cfg.Remote.Login) || old.URL != cfg.Remote.URL {
		s.login, s.loginErr = nil, nil
	}
	if s.sweepLocked() {
		s.saveLocked()
	}
}

// Authenticate checks the Authorization header of a request to the route of bundle. It returns
// the user, and whether the request carried a bearer token at all.
func (s *Server) Authenticate(header, bundle string) (user string, present, ok bool) {
	tok, present := bearer(header)
	if !present {
		return "", false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.access[digest(tok)]
	if a == nil || !s.now().Before(a.expires) || a.bundle != bundle {
		return "", true, false
	}
	g := s.st.Grants[a.grant]
	if g == nil || !s.grantValidLocked(g) {
		return "", true, false
	}
	return g.User, true, true
}

// bearer returns the token of a "Bearer <token>" header, the scheme in any case.
func bearer(header string) (string, bool) {
	scheme, tok, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", strings.TrimSpace(header) != ""
	}
	tok = strings.TrimSpace(tok)
	return tok, tok != ""
}

// BundleURL is the resource URL of a bundle.
func (s *Server) BundleURL(bundle string) string {
	return s.issuer() + "/" + bundle + "/mcp"
}

// ResourceMetadataURL is where the protected resource metadata of a bundle is served.
func (s *Server) ResourceMetadataURL(bundle string) string {
	return s.issuer() + PathResourceMetadata + "/" + bundle + "/mcp"
}

func (s *Server) issuer() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.Remote.URL
}

// bundleOf returns the bundle whose URL is resource.
func (s *Server) bundleOfLocked(resource string) (string, bool) {
	base := s.cfg.Remote.URL + "/"
	rest, ok := strings.CutPrefix(resource, base)
	if !ok {
		return "", false
	}
	name, ok := strings.CutSuffix(rest, "/mcp")
	if !ok || s.cfg.Remote.Bundles[name] == nil {
		return "", false
	}
	return name, true
}

// sweepLocked forgets what expired or lost its user, and clients past their time or past the
// limit; it reports whether the persistent state changed.
func (s *Server) sweepLocked() bool {
	now := s.now()
	changed := false
	for id, g := range s.st.Grants {
		if !s.grantValidLocked(g) {
			s.dropGrantLocked(id)
			changed = true
		}
	}
	for user, rec := range s.st.Subjects {
		u := s.cfg.Remote.Users[user]
		if u == nil || u.Subject != "" || !rec.matches(identity{Issuer: s.cfg.Remote.Login.Issuer, Email: strings.ToLower(u.Email)}) {
			delete(s.st.Subjects, user)
			changed = true
		}
	}
	for h, a := range s.access {
		if !now.Before(a.expires) {
			delete(s.access, h)
		}
	}
	for h, c := range s.codes {
		if !now.Before(c.expires) {
			delete(s.codes, h)
		}
	}
	for id, c := range s.fresh {
		if now.Sub(c.CreatedAt) > unusedClientTTL {
			delete(s.fresh, id)
		}
	}
	inUse := map[string]bool{}
	for _, g := range s.st.Grants {
		inUse[g.Client] = true
	}
	for id, c := range s.st.Clients {
		last := c.UsedAt
		ttl := idleClientTTL
		if last.IsZero() {
			last, ttl = c.CreatedAt, unusedClientTTL
		}
		if !inUse[id] && now.Sub(last) > ttl {
			delete(s.st.Clients, id)
			changed = true
		}
	}
	return changed
}

// grantValidLocked reports whether a grant still holds: not expired, for the current URL, its
// user still in the config with the address, account and provider it signed in with, and still
// reaching a server of the bundle.
func (s *Server) grantValidLocked(g *grant) bool {
	rm := s.cfg.Remote
	u := rm.Users[g.User]
	switch {
	case u == nil, !s.now().Before(g.ExpiresAt), g.Resource != rm.URL+"/"+g.Bundle+"/mcp",
		g.Issuer != rm.Login.Issuer, g.Email != strings.ToLower(u.Email), u.Subject != "" && u.Subject != g.Subject:
		return false
	}
	if rec := s.st.Subjects[g.User]; u.Subject == "" && rec != nil && rec.Subject != g.Subject {
		return false
	}
	return len(s.cfg.RemoteReach(g.User, g.Bundle)) > 0
}

// dropGrantLocked ends a grant and its access tokens.
func (s *Server) dropGrantLocked(id string) {
	g := s.st.Grants[id]
	if g == nil {
		return
	}
	delete(s.refresh, g.RefreshHash)
	for _, h := range g.Retired {
		delete(s.refresh, h)
	}
	delete(s.st.Grants, id)
	for h, a := range s.access {
		if a.grant == id {
			delete(s.access, h)
		}
	}
}

// saveLocked writes the state; a failure is logged, since the server keeps working from memory.
func (s *Server) saveLocked() {
	if err := s.st.save(s.path); err != nil {
		s.logger.Error("cannot save the remote state", "error", err.Error())
	}
}

// loginChanged reports whether the provider settings differ.
func loginChanged(a, b config.RemoteLogin) bool {
	return a.Issuer != b.Issuer || a.ClientID != b.ClientID || a.ClientSecret != b.ClientSecret || !slices.Equal(a.Scopes, b.Scopes)
}

// equalDigest compares two hex digests in constant time.
func equalDigest(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
