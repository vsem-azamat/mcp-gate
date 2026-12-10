package authserver

import (
	"net/url"
	"slices"
	"strings"
	"time"
)

// GrantInfo describes a refresh grant to the operator, without tokens or their digests.
type GrantInfo struct {
	// ID is derived from the grant's internal ID: the first 16 hex digits of its SHA-256.
	ID     string
	User   string
	Bundle string
	// ClientName is the name the client registered with, unverified; ClientID is the client ID
	// when it is the URL of a client ID metadata document.
	ClientName    string
	ClientID      string
	RedirectHosts []string
	CreatedAt     time.Time
	RefreshedAt   time.Time
	ExpiresAt     time.Time
}

// grantPublicID is the ID of a grant shown outside the server.
func grantPublicID(id string) string { return digest(id)[:16] }

// Grants returns the grants that still hold, oldest first.
func (s *Server) Grants() []GrantInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []GrantInfo
	for id, g := range s.st.Grants {
		if !s.grantValidLocked(g) {
			continue
		}
		gi := GrantInfo{
			ID: grantPublicID(id), User: g.User, Bundle: g.Bundle,
			CreatedAt: g.CreatedAt, RefreshedAt: g.RefreshedAt, ExpiresAt: g.ExpiresAt,
		}
		if strings.HasPrefix(g.Client, "https://") {
			gi.ClientID = g.Client
		}
		if c := s.st.Clients[g.Client]; c != nil {
			gi.ClientName = c.Name
			for _, u := range c.RedirectURIs {
				if p, err := url.Parse(u); err == nil && p.Host != "" && !slices.Contains(gi.RedirectHosts, p.Host) {
					gi.RedirectHosts = append(gi.RedirectHosts, p.Host)
				}
			}
		}
		out = append(out, gi)
	}
	slices.SortFunc(out, func(a, b GrantInfo) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// Revoke ends the grant whose public ID is id, with its access tokens, and writes the state; it
// reports whether there was one.
func (s *Server) Revoke(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for gid := range s.st.Grants {
		if grantPublicID(gid) == id {
			s.dropGrantLocked(gid)
			s.saveLocked()
			s.logger.Info("grant revoked", "grant", id)
			return true
		}
	}
	return false
}
