package gate

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/vsem-azamat/mcp-gate/internal/authserver"
	"github.com/vsem-azamat/mcp-gate/internal/config"
	"github.com/vsem-azamat/mcp-gate/internal/proxy"
	"github.com/vsem-azamat/mcp-gate/internal/upstream"
)

// remoteRouteKey is the key of a bundle route in snapshot.routes; it cannot clash with the
// pattern of a route of the main listener, which starts with a slash.
func remoteRouteKey(bundle string) string { return "remote:" + bundle }

// remoteHost returns the host of remote.url, as the Host check takes it.
func remoteHost(r *config.Remote) string {
	u, _ := url.Parse(r.URL) // validated
	return u.Hostname()      // AllowHosts accepts it with any port
}

// buildRemote makes the handler of the remote listener for sn: the authorization server's
// endpoints and a route per bundle, behind the Host check of remote.url. Every other path is 404.
func (g *Gate) buildRemote(sn, prev *snapshot) error {
	cfg := sn.cfg
	if cfg.Remote == nil || g.authsrv == nil {
		return nil
	}
	sn.remoteIP = remoteOf(config.Listen{BehindProxy: true, TrustedProxies: cfg.Remote.Listen.TrustedProxies})
	mux := http.NewServeMux()
	oauth := g.authsrv.Handler()
	mux.Handle("/.well-known/", oauth)
	mux.Handle("/oauth/", oauth)
	again := http.HandlerFunc(g.serveRemote)
	for _, b := range cfg.RemoteBundles() {
		key := remoteRouteKey(b)
		rt, err := g.bundleRoute(sn, b, prev.route(key), again)
		if err != nil {
			return err
		}
		sn.routes[key] = rt
		mux.Handle("/"+b+"/mcp", rt)
	}
	sn.remoteMux = upstream.Recover(g.logger, "remote", upstream.AllowHosts([]string{remoteHost(cfg.Remote)}, mux))
	return nil
}

// serveRemote serves a request of the remote listener with the current snapshot.
func (g *Gate) serveRemote(w http.ResponseWriter, r *http.Request) {
	h := g.snap.Load().remoteMux
	if h == nil {
		http.NotFound(w, r)
		return
	}
	h.ServeHTTP(w, r)
}

// bundleRoute returns the route of a bundle: prev when its inputs are unchanged, else a new one
// with a view for each user who reaches a server of the bundle.
func (g *Gate) bundleRoute(sn *snapshot, bundle string, prev *route, again http.Handler) (*route, error) {
	cfg := sn.cfg
	members := cfg.RemoteBundleServers(bundle)
	mirrors := make([]*proxy.Mirror, 0, len(members))
	configs := make([]*config.Server, 0, len(members))
	for _, name := range members {
		mirrors = append(mirrors, sn.servers[name].mirror)
		configs = append(configs, sn.servers[name].cfg)
	}
	key := routeKey(cfg, configs...)
	key["members"] = members
	key["remote"] = *cfg.Remote
	key["bundle"] = bundle
	if prev.keeps(key, mirrors) {
		return prev, nil
	}
	agg, err := proxy.NewAggregate(proxy.AggregateOptions{Name: cfg.Name, Version: g.opts.Version, Members: mirrors, Logger: g.logger, Audit: g.audit})
	if err != nil {
		return nil, err
	}
	a := &aggregate{members: members, mirrors: map[string]*proxy.Mirror{}, views: map[string]*proxy.View{}, rejected: g.rejected("remote:/" + bundle + "/mcp")}
	for _, name := range members {
		a.mirrors[name] = sn.servers[name].mirror
	}
	users := map[string]map[string]string{} // user → its access on the bundle
	for _, user := range slices.Sorted(maps.Keys(cfg.Remote.Users)) {
		reach := cfg.RemoteReach(user, bundle)
		if len(reach) == 0 {
			continue
		}
		access := map[string]string{}
		for _, s := range reach {
			access[s] = user
		}
		users[user] = access
		vk := a.viewKey(access)
		if a.views[vk] == nil {
			a.views[vk] = agg.View(reach, a.policyTokens(access))
		}
	}
	srv := g.authsrv
	authorize := func(next http.Handler) http.Handler {
		checked := upstream.Authorize(func(r *http.Request) (context.Context, *auth.TokenInfo, bool) {
			gr, _ := r.Context().Value(grantKey{}).(*grant)
			if gr == nil {
				return nil, nil, false
			}
			return r.Context(), proxy.AccessInfo(gr.principal, gr.access), true
		}, nil, next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, present, ok := srv.Authenticate(r.Header.Get("Authorization"), bundle)
			access := users[user]
			if !ok || access == nil {
				if a.rejected != nil {
					a.rejected()
				}
				w.Header().Set("WWW-Authenticate", srv.Challenge(bundle, present))
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			gr := &grant{access: access, principal: user, view: a.views[a.viewKey(access)]}
			checked.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), grantKey{}, gr)))
		})
	}
	ready := func(r *http.Request) (ok, pending bool) {
		gr, _ := r.Context().Value(grantKey{}).(*grant)
		if gr == nil {
			return g.started.Load(), false
		}
		for name := range gr.access {
			if sn.servers[name].rt.restarting.Load() && sn.servers[name].sup.Status().ConnectsOnItsOwn() {
				return false, true
			}
		}
		if g.started.Load() {
			return true, false
		}
		for name := range gr.access {
			if !agg.Listed(name) && sn.servers[name].sup.Status().ConnectsOnItsOwn() {
				return false, true
			}
		}
		return true, false
	}
	getServer := func(r *http.Request) *mcp.Server {
		gr, _ := r.Context().Value(grantKey{}).(*grant)
		if gr == nil || gr.view == nil {
			return nil
		}
		return gr.view.Server()
	}
	rt := newRoute(key, again)
	rt.mirrors, rt.agg = mirrors, agg
	r := cfg.Remote
	rt.handler = g.chainOn([]string{remoteHost(r)}, true, sn.remoteIP,
		rt, "remote:"+bundle, false, authorize, ready, getServer)
	return rt, nil
}

// newAuthServer makes the authorization server of the remote listener, nil without remote.
func (g *Gate) newAuthServer(cfg *config.Config) (*authserver.Server, error) {
	if cfg.Remote == nil {
		return nil, nil
	}
	return authserver.New(cfg, authserver.Options{
		StateDir: g.opts.StateDir, Logger: g.logger,
		// The client address under the current settings, which a reload may change.
		ClientIP: func(r *http.Request) string {
			if sn := g.snap.Load(); sn != nil && sn.remoteIP != nil {
				return sn.remoteIP(r)
			}
			return r.RemoteAddr
		},
	})
}
