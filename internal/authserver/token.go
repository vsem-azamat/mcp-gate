package authserver

import (
	"crypto/sha256"
	"encoding/base64"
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
	if !s.allow(r, limitToken) {
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "slow_down"})
		return
	}
	if !readForm(w, r) {
		tokenError(w, "invalid_request")
		return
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
		// A code its client uses twice may have been stolen: what its first use issued ends.
		// Another client's replay does not: it holds the code but not the client.
		if c.client != clientID {
			tokenError(w, "invalid_grant")
			return
		}
		s.logger.Warn("authorization code used twice; its grant is revoked", "user", c.id.User)
		s.dropGrantLocked(c.grant)
		delete(s.codes, h)
		s.saveLocked()
		tokenError(w, "invalid_grant")
		return
	}
	if got := f.Get("redirect_uri"); c.client != clientID || got != c.redirectURI && (got != "" || c.redirectSent) ||
		!pkceMatches(f.Get("code_verifier"), c.challenge) {
		tokenError(w, "invalid_grant")
		return
	}
	s.sweepLocked() // a real code pays for dropping what expired
	if res := f.Get("resource"); res != "" && res != s.cfg.Remote.URL+"/"+c.bundle+"/mcp" {
		tokenError(w, "invalid_target")
		return
	}
	now := s.now()
	id := randomToken()
	refresh := randomToken()
	g := &grant{
		User: c.id.User, Client: clientID, Bundle: c.bundle, Resource: s.cfg.Remote.URL + "/" + c.bundle + "/mcp",
		Issuer: c.id.Issuer, Email: c.id.Email, Subject: c.id.Subject,
		RefreshHash: digest(refresh), ExpiresAt: now.Add(s.cfg.Remote.RemoteRefreshTTL()), CreatedAt: now,
	}
	if !s.grantValidLocked(g) {
		tokenError(w, "invalid_grant")
		return
	}
	c.used = true
	if s.st.Clients[clientID] == nil {
		if cl := s.clientLocked(clientID); cl != nil {
			// The client signed someone in: it is stored from now on.
			if len(s.st.Clients) >= maxClients {
				s.evictClientLocked()
			}
			s.st.Clients[clientID] = cl
		}
	}
	if cl := s.st.Clients[clientID]; cl != nil {
		cl.UsedAt = now
	}
	s.st.Grants[id] = g
	s.refresh[g.RefreshHash] = id
	c.grant = id
	s.capGrantsLocked(g.User)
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
	h := digest(f.Get("refresh_token"))
	id := s.refresh[h]
	g := s.st.Grants[id]
	if f.Get("refresh_token") == "" || g == nil {
		tokenError(w, "invalid_grant")
		return
	}
	// Only a real refresh token pays for the sweep, which drops the grant if it lapsed.
	s.sweepLocked()
	if g = s.st.Grants[id]; g == nil {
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
	// The access tokens issued before end with the refresh token that came with them.
	for h, a := range s.access {
		if a.grant == id {
			delete(s.access, h)
		}
	}
	s.refresh[g.RefreshHash] = id
	if cl := s.st.Clients[clientID]; cl != nil {
		cl.UsedAt = now
	}
	s.saveLocked()
	s.issueLocked(w, id, g, refresh)
}

// capGrantsLocked ends the oldest grants of a user past maxGrantsPerUser.
func (s *Server) capGrantsLocked(user string) {
	var ids []string
	for id, g := range s.st.Grants {
		if g.User == user {
			ids = append(ids, id)
		}
	}
	if len(ids) <= maxGrantsPerUser {
		return
	}
	slices.SortFunc(ids, func(a, b string) int { return s.st.Grants[a].CreatedAt.Compare(s.st.Grants[b].CreatedAt) })
	for _, id := range ids[:len(ids)-maxGrantsPerUser] {
		s.dropGrantLocked(id)
	}
}

// issueLocked makes an access token for a grant and answers with it and the refresh token.
func (s *Server) issueLocked(w http.ResponseWriter, id string, g *grant, refresh string) {
	ttl := s.cfg.Remote.RemoteAccessTTL()
	tok := randomToken()
	exp := s.now().Add(ttl)
	if exp.After(g.ExpiresAt) {
		exp = g.ExpiresAt
	}
	s.access[digest(tok)] = &accessToken{grant: id, bundle: g.Bundle, expires: exp}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": tok, "token_type": "Bearer", "expires_in": int(exp.Sub(s.now()) / time.Second), "refresh_token": refresh,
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
