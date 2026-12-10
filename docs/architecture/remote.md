# Remote access

[Docs](../README.md) / [Architecture](README.md) / **Remote access**

How the remote listener serves bundles of servers to OAuth clients, such as hosted chat assistants. The behaviour is specified in [`openspec/specs/remote-access/spec.md`](../../openspec/specs/remote-access/spec.md); the keys are in [Configuration](../configuration/README.md#remote-access).

## Packages

| Package | Contents |
| --- | --- |
| [`internal/authserver`](../../internal/authserver/server.go) | The authorization server: metadata, dynamic registration and client ID metadata documents, the sign-in through the login provider, codes, tokens and refresh, the state file |
| [`internal/gate`](../../internal/gate/remote.go) | The remote listener and its mux, a route per bundle with a view per user, the reload of the authorization server |
| [`internal/config`](../../internal/config/remote.go) | The `remote` block, its defaults, validation, and `RemoteReach`: the servers of a bundle a user reaches |

## Request path

```text
client ─▶ reverse proxy (TLS for remote.url) ─▶ remote.listen.addr
            Recover ─▶ Host of remote.url ─▶ mux
              /.well-known/…, /oauth/…  ─▶ authserver.Handler
              /<bundle>/mcp             ─▶ the bundle's route: Authenticate ─▶ the user's view ─▶ chain
              anything else             ─▶ 404
```

The remote listener has its own mux, built into each snapshot (`snapshot.remoteMux`), so none of the main listener's routes, tokens, health, status, metrics or escrow handlers is on it. A bundle's route is built like the aggregate endpoint: one `proxy.Aggregate` of the bundle's servers and one `proxy.View` per distinct access, where a user's access is every server of the bundle in `RemoteReach(user, bundle)`, each under the user's name, so that `policies.<user>` applies as a token policy does. The route's authorize step asks `authserver.Server.Authenticate` for the user of the bearer token on this bundle and serves that user's view; a refused request gets 401 with the `WWW-Authenticate` challenge naming the bundle's resource metadata. The rest of the chain (cross-origin protection, the startup hold, the body limit, the re-serve of a request whose route a reload retired) is the one every route has, with the Host of `remote.url` and the proxy settings of the remote listener.

## Authorization server

`authserver.Server` keeps, under one mutex:

| What | Where | Lifetime |
| --- | --- | --- |
| Registered clients, refresh grants (digest of the current and the last retired refresh tokens), subjects recorded at first sign-in | `remote/state.json` in the state directory, mode `0600`, written atomically on change | a client unused for 30 days, or registered and never used for a day, is forgotten; a grant until its refresh token expires |
| Access tokens, by digest | memory | `remote.tokens.accessTTL` |
| Authorization codes, by digest | memory | 60 seconds, single use |
| Sign-ins in progress, by the state sent to the provider | memory | 10 minutes, at most 1000 |

Tokens and codes are 32 random bytes, base64url; only their SHA-256 digests are kept. `sweepLocked` drops what expired, grants whose user left the config or no longer reaches a server of the bundle, and idle clients; it runs at start, on reload (`Reconfigure`) and before the requests that add entries. A grant's end removes its access tokens with it.

The login provider is found by OpenID Connect discovery (`github.com/coreos/go-oidc/v3`) on first use and again after a reload changes `remote.login` or `remote.url`. The gate is a confidential client of the provider with PKCE and a nonce; the ID token is verified for signature, issuer, audience, expiry and nonce, then matched to a user by `email` with `email_verified`, and by `sub` against `subject` or the subject recorded at the user's first sign-in.

## Tests

`internal/gate/remote_test.go` runs a gate with a remote listener against the fake provider of `internal/testkit/oidc.go`: sign-ins and refusals, the checks of `/oauth/authorize`, codes and refresh rotation, the isolation of the listeners, a restart and a reload, the metadata, and a sign-in by the MCP SDK's own OAuth client (`auth.AuthorizationCodeHandler`) with dynamic registration. `internal/authserver` tests client ID metadata documents, registration limits, confidential clients and the state file.
