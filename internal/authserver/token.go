package authserver

import (
	"crypto/sha256"
	"encoding/base64"
	"mime"
	"net/http"
	"slices"
	"time"
)

// tokenError answers a token request with an OAuth error.
func tokenError(w http.ResponseWriter, code string) {
	status := http.StatusBadRequest
	if code == "invalid_client" {
		status = http.StatusUnauthorized
		w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
	}
	writeJSON(w, status, map[string]string{"error": code})
}

// token handles POST /oauth/token.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		tokenError(w, "invalid_request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		tokenError(w, "invalid_request")
		return
	}
	for k, v := range r.PostForm {
		if len(v) > 1 {
			_ = k
			tokenError(w, "invalid_request")
			return
		}
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.exchangeCode(w, r)
	case "refresh_token":
		s.refreshGrant(w, r)
	default:
		tokenError(w, "unsupported_grant_type")
	}
}

// exchangeCode issues the first tokens of a grant.
func (s *Server) exchangeCode(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	s.mu.Lock()
	defer s.mu.Unlock()
	clientID, ok := s.authenticateClientLocked(r)
	if !ok {
		tokenError(w, "invalid_client")
		return
	}
	h := digest(f.Get("code"))
	c := s.codes[h]
	if f.Get("code") == "" || c == nil || !s.now().Before(c.expires) {
		tokenError(w, "invalid_grant")
		return
	}
	if c.used {
		// A code used twice may have been stolen: what its first use issued ends.
		s.logger.Warn("authorization code used twice; its grant is revoked", "user", c.user)
		s.dropGrantLocked(c.grant)
		delete(s.codes, h)
		s.saveLocked()
		tokenError(w, "invalid_grant")
		return
	}
	if c.client != clientID || f.Get("redirect_uri") != c.redirectURI && f.Get("redirect_uri") != "" ||
		!pkceMatches(f.Get("code_verifier"), c.challenge) {
		tokenError(w, "invalid_grant")
		return
	}
	if res := f.Get("resource"); res != "" && res != s.cfg.Remote.URL+"/"+c.bundle+"/mcp" {
		tokenError(w, "invalid_target")
		return
	}
	if len(s.cfg.RemoteReach(c.user, c.bundle)) == 0 {
		tokenError(w, "invalid_grant")
		return
	}
	c.used = true
	now := s.now()
	id := randomToken()
	refresh := randomToken()
	g := &grant{User: c.user, Client: clientID, Bundle: c.bundle, RefreshHash: digest(refresh), ExpiresAt: now.Add(s.cfg.Remote.RemoteRefreshTTL()), CreatedAt: now}
	s.st.Grants[id] = g
	s.refresh[g.RefreshHash] = id
	c.grant = id
	if cl := s.st.Clients[clientID]; cl != nil {
		cl.UsedAt = now
	}
	s.saveLocked()
	s.issueLocked(w, id, g, refresh)
}

// refreshGrant issues a new pair for a refresh token and retires it.
func (s *Server) refreshGrant(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	s.mu.Lock()
	defer s.mu.Unlock()
	clientID, ok := s.authenticateClientLocked(r)
	if !ok {
		tokenError(w, "invalid_client")
		return
	}
	s.sweepLocked()
	h := digest(f.Get("refresh_token"))
	id := s.refresh[h]
	g := s.st.Grants[id]
	if f.Get("refresh_token") == "" || g == nil {
		tokenError(w, "invalid_grant")
		return
	}
	if g.Client != clientID {
		tokenError(w, "invalid_grant")
		return
	}
	if !equalDigest(h, g.RefreshHash) {
		// A retired refresh token: someone holds a copy, so the whole grant ends.
		s.logger.Warn("a retired refresh token was used again; the grant is revoked", "user", g.User, "client", logClient(g.Client))
		s.dropGrantLocked(id)
		s.saveLocked()
		tokenError(w, "invalid_grant")
		return
	}
	if res := f.Get("resource"); res != "" && res != s.cfg.Remote.URL+"/"+g.Bundle+"/mcp" {
		tokenError(w, "invalid_target")
		return
	}
	now := s.now()
	refresh := randomToken()
	g.Retired = append(g.Retired, g.RefreshHash)
	if len(g.Retired) > maxRetired {
		delete(s.refresh, g.Retired[0])
		g.Retired = slices.Delete(g.Retired, 0, 1)
	}
	g.RefreshHash = digest(refresh)
	g.RefreshedAt = now
	g.ExpiresAt = now.Add(s.cfg.Remote.RemoteRefreshTTL())
	s.refresh[g.RefreshHash] = id
	if cl := s.st.Clients[clientID]; cl != nil {
		cl.UsedAt = now
	}
	s.saveLocked()
	s.issueLocked(w, id, g, refresh)
}

// issueLocked makes an access token for a grant and answers with it and the refresh token.
func (s *Server) issueLocked(w http.ResponseWriter, id string, g *grant, refresh string) {
	ttl := s.cfg.Remote.RemoteAccessTTL()
	tok := randomToken()
	s.access[digest(tok)] = &accessToken{grant: id, user: g.User, bundle: g.Bundle, expires: s.now().Add(ttl)}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": tok, "token_type": "Bearer", "expires_in": int(ttl / time.Second), "refresh_token": refresh,
	})
}

// pkceMatches checks an S256 verifier against its challenge.
func pkceMatches(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return equalDigest(base64.RawURLEncoding.EncodeToString(sum[:]), challenge)
}
