// Package control is the gate's control socket: a unix socket in the state directory on which
// local tools, such as mcp-gate access, ask the running gate for the tools its servers list and
// the remote sign-ins it holds, revoke a sign-in, check a config file with the gate's environment
// and reload. The behaviour is specified in openspec/specs/control-socket/spec.md.
//
// The socket takes no token. A request is served only when the kernel reports a peer of the
// gate's user outside the gate's process tree (on Linux; macOS does not check the tree), or root
// when the gate does not run as root, so that the stdio servers, which run as the gate's user
// inside its tree, cannot use it directly. It is not a boundary against the gate's user, which
// can leave the tree, and serves nothing that user could not do through the config file, SIGHUP
// and the state directory.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/vsem-azamat/mcp-gate/internal/localsock"
)

// SocketName is the file name of the control socket in the state directory.
const SocketName = "control.sock"

// Paths of the requests.
const (
	PathTools  = "/v1/tools"
	PathGrants = "/v1/grants"
	PathRevoke = "/v1/grants/revoke"
	PathCheck  = "/v1/check"
	PathReload = "/v1/reload"
)

// Limits of a request.
const (
	maxBodyBytes    = 4 << 20
	bodyReadTimeout = 10 * time.Second
)

// Tool is a tool a server lists.
type Tool struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	// ReadOnly is the tool's readOnlyHint when the tool has annotations; nil without them.
	ReadOnly *bool `json:"readOnly,omitempty"`
}

// ServerTools are the state of an enabled server and the tools its catalog serves now.
type ServerTools struct {
	State string `json:"state"`
	Tools []Tool `json:"tools"`
}

// ToolsResponse answers PathTools.
type ToolsResponse struct {
	Servers map[string]ServerTools `json:"servers"`
}

// Grant is a sign-in of the remote listener.
type Grant struct {
	// ID is derived from the grant; it names it to PathRevoke.
	ID     string `json:"id"`
	User   string `json:"user"`
	Bundle string `json:"bundle"`
	// ClientName is the name the client registered with, unverified; ClientID is the client
	// ID when it is the URL of a client ID metadata document.
	ClientName    string    `json:"clientName,omitempty"`
	ClientID      string    `json:"clientID,omitempty"`
	RedirectHosts []string  `json:"redirectHosts,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
	RefreshedAt   time.Time `json:"refreshedAt,omitzero"`
	ExpiresAt     time.Time `json:"expiresAt"`
}

// GrantsResponse answers PathGrants.
type GrantsResponse struct {
	Grants []Grant `json:"grants"`
}

// RevokeRequest is the body of PathRevoke.
type RevokeRequest struct {
	ID string `json:"id"`
}

// Result answers PathCheck and PathReload.
type Result struct {
	OK       bool     `json:"ok"`
	Error    string   `json:"error,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	// Config is the absolute path of the config file the gate reloads; set by PathReload.
	Config string `json:"config,omitempty"`
}

// Backend is what the socket asks of the gate.
type Backend interface {
	Tools() map[string]ServerTools
	Grants() []Grant
	// Revoke ends a grant by its ID; false when there is none.
	Revoke(id string) bool
	// Check checks a config file as mcp-gate check does, with the gate's environment.
	Check(data []byte) (warnings []string, err error)
	// Reload reloads the config file as SIGHUP does.
	Reload(ctx context.Context) error
	// ConfigPath is the absolute path of the config file the gate serves.
	ConfigPath() string
}

// Peer is the process at the other end of a connection, as the kernel reports it.
type Peer struct {
	UID int
	PID int
	// Known is false when the system did not report credentials.
	Known bool
	// Authorized is decided when the peer connects, while its process ID is still its own.
	Authorized bool
}

type peerKey struct{}

// ConnContext returns an http.Server's ConnContext that records the peer of each connection in
// the context of its requests, and whether it may use the socket, decided at once: a process ID
// checked later could belong to another process by then.
func ConnContext(opts Options) func(ctx context.Context, c net.Conn) context.Context {
	self, outside := opts.identity()
	return func(ctx context.Context, c net.Conn) context.Context {
		p := Peer{}
		if uc, ok := c.(*net.UnixConn); ok {
			if uid, pid, err := localsock.PeerCred(uc); err == nil {
				p = Peer{UID: uid, PID: pid, Known: true}
				p.Authorized = Authorized(p, self, outside)
			}
		}
		return context.WithValue(ctx, peerKey{}, p)
	}
}

// identity returns the gate's user ID and the process-tree check.
func (o Options) identity() (int, func(int) bool) {
	self, outside := os.Geteuid(), o.Outside
	if o.Self != nil {
		self = *o.Self
	}
	if outside == nil {
		outside = localsock.OutsideGateTree
	}
	return self, outside
}

// Options configure the handler.
type Options struct {
	Logger *slog.Logger
	// Self is the gate's effective user ID; Outside reports whether a process is outside the
	// gate's process tree. Zero values mean os.Geteuid and localsock.OutsideGateTree; tests set
	// them.
	Self    *int
	Outside func(pid int) bool
}

// Authorized reports whether a peer may use the socket: the gate's user from outside the gate's
// process tree, or root when the gate does not run as root.
func Authorized(p Peer, self int, outside func(int) bool) bool {
	switch {
	case !p.Known:
		return false
	case p.UID == self:
		return outside(p.PID)
	default:
		return p.UID == 0
	}
}

// Handler serves the requests of the socket to the peers ConnContext authorized.
func Handler(b Backend, opts Options) http.Handler {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	// A check builds a gate; one at a time bounds what a peer can make the gate spend.
	checking := make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PathTools, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, ToolsResponse{Servers: b.Tools()})
	})
	mux.HandleFunc("GET "+PathGrants, func(w http.ResponseWriter, _ *http.Request) {
		g := b.Grants()
		if g == nil {
			g = []Grant{}
		}
		writeJSON(w, http.StatusOK, GrantsResponse{Grants: g})
	})
	mux.HandleFunc("POST "+PathRevoke, func(w http.ResponseWriter, r *http.Request) {
		data, ok := readBody(w, r)
		if !ok {
			return
		}
		var req RevokeRequest
		if err := json.Unmarshal(data, &req); err != nil || req.ID == "" {
			writeJSON(w, http.StatusBadRequest, Result{Error: "the body must be {\"id\": \"<grant id>\"}"})
			return
		}
		if !b.Revoke(req.ID) {
			writeJSON(w, http.StatusNotFound, Result{Error: "no such sign-in"})
			return
		}
		logger.Info("sign-in revoked through the control socket", "grant", req.ID)
		writeJSON(w, http.StatusOK, Result{OK: true})
	})
	mux.HandleFunc("POST "+PathCheck, func(w http.ResponseWriter, r *http.Request) {
		data, ok := readBody(w, r)
		if !ok {
			return
		}
		select {
		case checking <- struct{}{}:
			defer func() { <-checking }()
		case <-r.Context().Done():
			return
		}
		warnings, err := b.Check(data)
		if err != nil {
			writeJSON(w, http.StatusOK, Result{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, Result{OK: true, Warnings: warnings})
	})
	mux.HandleFunc("POST "+PathReload, func(w http.ResponseWriter, r *http.Request) {
		logger.Info("reload asked on the control socket")
		if err := b.Reload(r.Context()); err != nil {
			writeJSON(w, http.StatusOK, Result{Error: err.Error(), Config: b.ConfigPath()})
			return
		}
		writeJSON(w, http.StatusOK, Result{OK: true, Config: b.ConfigPath()})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := r.Context().Value(peerKey{}).(Peer)
		if !p.Authorized {
			logger.Warn("control socket request refused", "uid", p.UID, "known", p.Known)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// readBody reads a request body within the limits; it answers the request itself when it fails.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyReadTimeout))
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		writeJSON(w, http.StatusRequestEntityTooLarge, Result{Error: "the body is too large"})
		return nil, false
	case err != nil:
		writeJSON(w, http.StatusBadRequest, Result{Error: "the body could not be read"})
		return nil, false
	}
	return data, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "the answer does not encode", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}
