package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const remoteBase = `
version: 1
auth:
  tokens: {laptop: t1}
admin:
  tokens: {ops: t2-admin-token}
servers:
  lights: {stdio: {command: /bin/true}}
  bills: {stdio: {command: /bin/true}}
  shop: {stdio: {command: /bin/true}, disabled: true}
`

const remoteGood = remoteBase + `
policies:
  guest:
    servers:
      lights: {tools: {allow: [status]}}
remote:
  url: https://mcp.example.com/
  listen: {addr: 127.0.0.1:9091}
  login:
    issuer: https://accounts.example.com
    clientID: "${LOGIN_ID}"
    clientSecret: "${LOGIN_SECRET}"
  clients:
    redirectURIs: [https://chat.example.com/callback]
    metadataDocumentHosts: [chat.example.com]
  bundles:
    home: {servers: [lights, bills]}
    store: {servers: [shop]}
  users:
    owner: {email: owner@example.com, access: [home]}
    guest: {email: guest@example.com, subject: "123", access: [lights, store]}
`

func TestRemoteParse(t *testing.T) {
	c, err := Parse([]byte(remoteGood), env(map[string]string{"LOGIN_ID": "id", "LOGIN_SECRET": "secret"}))
	if err != nil {
		t.Fatal(err)
	}
	r := c.Remote
	if r.URL != "https://mcp.example.com" || r.Login.ClientID != "id" || r.Login.ClientSecret != "secret" {
		t.Fatalf("remote = %+v", r)
	}
	if !slices.Equal(r.Login.Scopes, []string{"openid", "email"}) || r.RemoteAccessTTL() != time.Hour || r.RemoteRefreshTTL() != 30*24*time.Hour {
		t.Fatalf("defaults = %v %v %v", r.Login.Scopes, r.RemoteAccessTTL(), r.RemoteRefreshTTL())
	}
	if !r.DynamicRegistrationOn() || !slices.Equal(r.Listen.TrustedProxies, DefaultTrustedProxies) {
		t.Fatal("dynamic registration and trusted proxies default")
	}
	if got := c.RemoteReach("owner", "home"); !slices.Equal(got, []string{"bills", "lights"}) {
		t.Fatalf("owner on home = %v", got)
	}
	if got := c.RemoteReach("guest", "home"); !slices.Equal(got, []string{"lights"}) {
		t.Fatalf("guest on home = %v", got)
	}
	if got := c.RemoteReach("guest", "store"); len(got) != 0 {
		t.Fatalf("a disabled server is reached: %v", got)
	}
	if got := c.RemoteReach("nobody", "home"); len(got) != 0 {
		t.Fatalf("unknown user reaches %v", got)
	}
	if !slices.ContainsFunc(c.Warnings, func(w string) bool { return strings.HasPrefix(w, "remote.bundles.store") }) {
		t.Fatalf("no warning for the bundle of disabled servers: %v", c.Warnings)
	}
}

func TestRemoteErrors(t *testing.T) {
	cases := []struct {
		name, remote, want string
	}{
		{"url with path", `url: https://mcp.example.com/x`, "remote.url: must not have a path"},
		{"plain http", `url: http://mcp.example.com`, "remote.url: must be https"},
		{"same listener", `listen: {addr: "127.0.0.1:9090"}`, "remote.listen.addr: must differ"},
		{"no issuer", `login: {clientID: x}`, "remote.login.issuer: is required"},
		{"no client", `login: {issuer: https://accounts.example.com}`, "remote.login.clientID: is required"},
		{"no openid", `login: {issuer: https://accounts.example.com, clientID: x, scopes: [email]}`, "remote.login.scopes: must include openid"},
		{"no redirect", `clients: {redirectURIs: []}`, "remote.clients.redirectURIs: must name"},
		{"http redirect", `clients: {redirectURIs: [http://chat.example.com/cb]}`, "remote.clients.redirectURIs[0]: must be https"},
		{"host with port", `clients: {redirectURIs: [https://c.example.com/cb], metadataDocumentHosts: ["c.example.com:443"]}`, "metadataDocumentHosts[0]"},
		{"long access", `tokens: {accessTTL: 48h}`, "remote.tokens.accessTTL: must be positive and at most 24h"},
		{"unknown server", `bundles: {home: {servers: [nope]}}`, "remote.bundles.home.servers[0]: is not a server"},
		{"bundle named like a server", `bundles: {lights: {servers: [lights]}}`, "remote.bundles.lights: has the name of a server"},
		{"user named like a token", `users: {laptop: {email: a@example.com, access: [home]}}`, "remote.users.laptop: has the name of a token"},
		{"user named like an admin token", `users: {ops: {email: a@example.com, access: [home]}}`, "remote.users.ops: has the name of a token"},
		{"non-ascii email", `users: {owner: {email: "ówner@example.com", access: [home]}}`, "remote.users.owner.email: must be"},
		{"bad domain", `login: {issuer: https://accounts.example.com, clientID: x, authoritativeDomains: [Gmail.com]}`, "remote.login.authoritativeDomains[0]"},
		{"bad email", `users: {owner: {email: "Owner <o@example.com>", access: [home]}}`, "remote.users.owner.email: must be a plain email"},
		{"same email", `users: {a: {email: o@example.com, access: [home]}, b: {email: O@example.com, access: [home]}}`, "remote.users.b.email: is also the address of the user a"},
		{"unknown access", `users: {owner: {email: o@example.com, access: [nope]}}`, "remote.users.owner.access[0]: is not a bundle"},
		{"no access", `users: {owner: {email: o@example.com, access: []}}`, "remote.users.owner.access: must name"},
	}
	defaults := map[string]string{
		"url":     `url: https://mcp.example.com`,
		"listen":  `listen: {addr: "127.0.0.1:9091"}`,
		"login":   `login: {issuer: https://accounts.example.com, clientID: x}`,
		"clients": `clients: {redirectURIs: [https://chat.example.com/cb]}`,
		"bundles": `bundles: {home: {servers: [lights]}}`,
		"users":   `users: {owner: {email: o@example.com, access: [home]}}`,
		"tokens":  ``,
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key := strings.SplitN(tc.remote, ":", 2)[0]
			var b strings.Builder
			b.WriteString(remoteBase + "remote:\n")
			for _, k := range []string{"url", "listen", "login", "clients", "bundles", "users", "tokens"} {
				v := defaults[k]
				if k == key {
					v = tc.remote
				}
				if v != "" {
					b.WriteString("  " + v + "\n")
				}
			}
			_, err := Parse([]byte(b.String()), noEnv)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRemotePolicyNamesUnknown(t *testing.T) {
	_, err := Parse([]byte(remoteBase+`
policies:
  stranger:
    servers:
      lights: {tools: {allow: [status]}}
`), noEnv)
	if err == nil || !strings.Contains(err.Error(), "or a user in remote.users") {
		t.Fatalf("err = %v", err)
	}
}
