package gate

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"path/filepath"
	"sort"

	"github.com/vsem-azamat/mcp-gate/internal/control"
	"github.com/vsem-azamat/mcp-gate/internal/localsock"
	"github.com/vsem-azamat/mcp-gate/internal/upstream"
)

// controlBackend answers the control socket for a gate.
type controlBackend struct{ g *Gate }

// newControl makes the server of the control socket, nil without a state directory.
func (g *Gate) newControl() *upstream.Server {
	if g.opts.StateDir == "" {
		return nil
	}
	opts := control.Options{Logger: g.logger.With("component", "control")}
	h := control.Handler(controlBackend{g}, opts)
	s := upstream.NewServer("", upstream.Recover(g.logger, "control", h), g.logger)
	connContext, peer := s.ConnContext, control.ConnContext(opts)
	s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return peer(connContext(ctx, c), c)
	}
	return s
}

// listenControl opens the control socket; a failure is logged and the gate goes on without it.
func (g *Gate) listenControl(ctx context.Context) net.Listener {
	if g.control == nil {
		return nil
	}
	path := filepath.Join(g.opts.StateDir, control.SocketName)
	ln, err := localsock.Listen(ctx, path, fs.FileMode(0o600), "control socket")
	if err != nil {
		g.logger.Warn("serving without the control socket", "error", err.Error())
		return nil
	}
	g.logger.Info("control socket listening", "path", path)
	return ln
}

func (b controlBackend) Tools() map[string]control.ServerTools {
	sn := b.g.snap.Load()
	out := make(map[string]control.ServerTools, len(sn.names))
	for _, name := range sn.names {
		s := sn.servers[name]
		all, _ := s.mirror.Catalogs()
		st := control.ServerTools{State: s.sup.Status().State.String(), Tools: make([]control.Tool, 0, len(all.Tools))}
		for _, t := range all.Tools {
			ct := control.Tool{Name: t.Name, Title: t.Title, Description: t.Description}
			if t.Annotations != nil {
				ro := t.Annotations.ReadOnlyHint
				ct.ReadOnly = &ro
			}
			st.Tools = append(st.Tools, ct)
		}
		sort.Slice(st.Tools, func(i, j int) bool { return st.Tools[i].Name < st.Tools[j].Name })
		out[name] = st
	}
	return out
}

func (b controlBackend) Grants() []control.Grant {
	if b.g.authsrv == nil {
		return nil
	}
	var out []control.Grant
	for _, gi := range b.g.authsrv.Grants() {
		out = append(out, control.Grant{
			ID: gi.ID, User: gi.User, Bundle: gi.Bundle, ClientName: gi.ClientName, ClientID: gi.ClientID,
			RedirectHosts: gi.RedirectHosts, CreatedAt: gi.CreatedAt, RefreshedAt: gi.RefreshedAt, ExpiresAt: gi.ExpiresAt,
		})
	}
	return out
}

func (b controlBackend) Revoke(id string) bool {
	return b.g.authsrv != nil && b.g.authsrv.Revoke(id)
}

// errNoHook is returned by a control request the gate was given no function for.
var errNoHook = errors.New("this gate does not serve this request")

func (b controlBackend) Check(data []byte) ([]string, error) {
	if b.g.opts.CheckConfig == nil {
		return nil, errNoHook
	}
	return b.g.opts.CheckConfig(data)
}

func (b controlBackend) ConfigPath() string { return b.g.opts.ConfigPath }

func (b controlBackend) Reload(ctx context.Context) error {
	if b.g.opts.ReloadConfig == nil {
		return errNoHook
	}
	// A client that goes away does not cut a reload short; the shutdown does, as it does a
	// reload by SIGHUP.
	rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(b.g.retireCtx, cancel) //nolint:contextcheck // the shutdown, not the client, ends a reload
	defer stop()
	return b.g.opts.ReloadConfig(rctx)
}
