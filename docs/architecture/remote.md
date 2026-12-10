# Remote access

[Docs](../README.md) / [Architecture](README.md) / **Remote access**

How the remote listener serves bundles of servers to OAuth clients, such as hosted chat assistants. The behaviour is specified in [`openspec/specs/remote-access/spec.md`](../../openspec/specs/remote-access/spec.md); the keys are in [Configuration](../configuration/README.md#remote-access).

## Packages

| Package | Contents |
| --- | --- |
| [`internal/authserver`](../../internal/authserver/server.go) | The authorization server: metadata, dynamic registration and client ID metadata documents, the sign-in through the login provider, codes, tokens and refresh, the state file |
| [`internal/gate`](../../internal/gate/remote.go) | The remote listener and its mux, a route per bundle with a view per user, the reload of the authorization server |
| [`internal/config`](../../internal/config/remote.go) | The `remote` block, its defaults, validation, and `RemoteReach`: the servers of a bundle a user reaches |
| [`internal/control`](../../internal/control/control.go) | The control socket: the sign-ins (`authserver.Server.Grants`) and their revocation (`Revoke`), the tool lists, the check and reload, for `mcp-gate access` |
| [`internal/access`](../../internal/access/state.go), [`internal/accesstui`](../../internal/accesstui/model.go) | `mcp-gate access`: the users, their access and tool policies read from the config file and written back entry by entry, and the terminal UI over them |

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
| Clients that signed someone in, refresh grants (with the account and bundle URL of the sign-in, the digest of the current and of the last retired refresh tokens), the subjects recorded at first sign-in (with issuer and address) | `remote/state.json` in the state directory, mode `0600`, written atomically on change | a client until unused for 30 days without a grant; a grant `refreshTTL` from its sign-in, or until its user, address, subject, issuer or `remote.url` changes |
| Access tokens, by digest | memory | `accessTTL`, until the next refresh of their grant |
| Authorization codes, by digest | memory | 60 seconds, single use |
| Nonces of sign-ins whose provider answer came | memory | until the sign-in expires, at most 10000 |

A client registered but not yet used is kept by no one but itself: its client ID is `r.` and the sealed registration, valid for a day, and it is stored when it first signs someone in. A sign-in in progress is kept by no one but the browser. `/oauth/authorize` seals the checked request (AES-GCM, a key made at start, `seal.go`) into the consent page, and the confirmation seals it again, with the nonce and PKCE verifier toward the provider, into the provider's `state`. Both carry the value of the browser's binding cookie, itself sealed by the gate so that a planted value is replaced, and are accepted only with that cookie and while the client, redirect URI and bundle are still allowed; the provider's answer is accepted once, so a confirmation posted from another site, or a provider's answer opened in another browser, gets an error page. So filling the server with sign-ins costs nothing, and a restart ends those in progress.

Tokens and codes are 32 random bytes, base64url; only their SHA-256 digests are kept. `sweepLocked` drops what expired, grants that `grantValidLocked` no longer holds, stale subject records and idle clients; it runs at start, on reload (`Reconfigure`), and on a code exchange or refresh with a real code or refresh token, so that requests anyone can send never pay for it. A grant's end removes its access tokens with it.

`Grants` lists the grants that still hold, each named by the first 16 hex digits of the SHA-256 of its internal ID, and `Revoke` ends one by that name as a removed user's grant ends (`dropGrantLocked`, then the state file is written); the control socket serves both, so the state file has one writer.

`limit.go` rate-limits registration, the sign-in endpoints and, generously, the token endpoint per client address (an IPv6 address by its /64), at most 10000 addresses per limit with the least recently seen forgotten, taken from `remote.listen.trustedProxies` through the gate's `ClientIP` function, and lets warnings caused by unauthenticated requests through at about one a second. Client ID metadata documents are cached for 5 minutes, failures included, with at most 4 fetches at once; a request waits up to 5 seconds for one.

The login provider is found by OpenID Connect discovery (`github.com/coreos/go-oidc/v3`) on first use, again after a reload changes `remote.login` or `remote.url`, and not sooner than 30 seconds after a failure. The gate is a confidential client of the provider with PKCE and a nonce; the ID token is verified for signature, issuer, audience, expiry, nonce and `azp`, then matched to a user by its ASCII `email` with `email_verified`, and by `sub` against `subject`, or against the subject recorded at the user's first sign-in when the address is in `authoritativeDomains`.

## Tests

`internal/gate/remote_test.go` runs a gate with a remote listener against the fake provider of `internal/testkit/oidc.go`, with a cookie-keeping client that confirms the consent page: sign-ins and refusals, the browser binding, subject pinning and look-alike addresses, the checks of `/oauth/authorize`, codes and refresh rotation, the isolation of the listeners, a restart and a reload, the metadata, and a sign-in by the MCP SDK's own OAuth client (`auth.AuthorizationCodeHandler`) with dynamic registration. `internal/authserver` tests client ID metadata documents, registration limits and rate limits, the sealer, confidential clients and the state file.
