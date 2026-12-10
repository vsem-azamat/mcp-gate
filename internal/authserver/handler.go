package authserver

import (
	"net/http"
	"strings"
)

// Handler serves the metadata and OAuth endpoints. The bundle routes are the gate's.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PathServerMetadata, s.serverMetadata)
	mux.HandleFunc("GET "+PathOpenIDMetadata, s.serverMetadata)
	mux.HandleFunc("GET "+PathResourceMetadata+"/{bundle}/mcp", s.resourceMetadata)
	mux.HandleFunc("GET "+PathAuthorize, s.authorize)
	mux.HandleFunc("POST "+PathAuthorize, s.consent)
	mux.HandleFunc("GET "+PathCallback, s.callback)
	mux.HandleFunc("POST "+PathToken, s.token)
	mux.HandleFunc("POST "+PathRegister, func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		on := s.cfg.Remote.DynamicRegistrationOn()
		s.mu.Unlock()
		if !on {
			http.NotFound(w, r)
			return
		}
		s.register(w, r)
	})
	return mux
}

// serverMetadata serves the authorization server metadata (RFC 8414).
func (s *Server) serverMetadata(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	r := s.cfg.Remote
	s.mu.Unlock()
	md := map[string]any{
		"issuer":                                         r.URL,
		"authorization_endpoint":                         r.URL + PathAuthorize,
		"token_endpoint":                                 r.URL + PathToken,
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{authNone, authSecretPost, authSecretBasic},
		"authorization_response_iss_parameter_supported": true,
	}
	if r.DynamicRegistrationOn() {
		md["registration_endpoint"] = r.URL + PathRegister
	}
	if len(r.Clients.MetadataDocumentHosts) > 0 {
		md["client_id_metadata_document_supported"] = true
	}
	writeJSON(w, http.StatusOK, md)
}

// resourceMetadata serves the protected resource metadata of a bundle (RFC 9728).
func (s *Server) resourceMetadata(w http.ResponseWriter, r *http.Request) {
	bundle := r.PathValue("bundle")
	s.mu.Lock()
	rm := s.cfg.Remote
	_, known := rm.Bundles[bundle]
	s.mu.Unlock()
	if !known || strings.ContainsAny(bundle, "/") {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 rm.URL + "/" + bundle + "/mcp",
		"authorization_servers":    []string{rm.URL},
		"bearer_methods_supported": []string{"header"},
	})
}

// Challenge returns the WWW-Authenticate value of a refused request to a bundle route.
func (s *Server) Challenge(bundle string, hadToken bool) string {
	v := `Bearer resource_metadata="` + s.ResourceMetadataURL(bundle) + `"`
	if hadToken {
		v += `, error="invalid_token"`
	}
	return v
}
