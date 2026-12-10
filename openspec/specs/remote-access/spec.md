# remote-access Specification

## Purpose

With `remote` set, the gate serves named bundles of servers on a second listener to remote MCP clients, such as hosted chat assistants, that sign in with OAuth. The gate is the OAuth authorization server of these routes: a client registers itself dynamically or names a client ID metadata document, the person behind it signs in with an external OpenID Connect provider, and only the users the config lists get a token. A user reaches only the servers the config grants them, on every bundle; the routes and tokens of the main listener are not served there.

## Requirements

### Requirement: Remote listener and routes

With `remote` set, the gate SHALL serve on `remote.listen.addr`, apart from `listen.addr`: each bundle at exactly `/<bundle>/mcp`, the protected resource metadata of each bundle at `/.well-known/oauth-protected-resource/<bundle>/mcp`, the authorization server metadata at `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`, and the endpoints `/oauth/authorize`, `/oauth/callback`, `/oauth/token` and, when dynamic registration is on, `/oauth/register`. Every other path, including a server's own route, `/mcp`, `/_healthz`, `/_readyz`, `/_status`, `/_metrics` and `/_escrow/`, SHALL get 404 there. Every request SHALL carry the Host of `remote.url`, with or without its port, or get 403. The tokens of `auth.tokens`, of a server's `auth.tokens` and of `admin.tokens` SHALL NOT be accepted on the remote listener, and remote tokens SHALL NOT be accepted on `listen.addr`.

#### Scenario: Only the remote routes

- **WHEN** a request on the remote listener asks for `/alpha/mcp` of a server `alpha`, `/mcp`, `/_status` and `/home/mcp` of a bundle `home`
- **THEN** the first three get 404, and `/home/mcp` without a token gets 401

#### Scenario: Tokens do not cross listeners

- **WHEN** a client sends the global token `laptop` to `/home/mcp` on the remote listener, and a remote access token to `/alpha/mcp` on the main listener
- **THEN** both get 401

#### Scenario: Wrong Host

- **WHEN** a request reaches the remote listener with the Host `other.example.com`
- **THEN** it gets 403

### Requirement: Bundles and users

`remote.bundles.<bundle>.servers` SHALL name the servers a bundle serves, and `remote.users.<user>.access` SHALL name the bundles and servers a user may reach. A user SHALL reach on a bundle exactly the enabled servers that are both in the bundle and in the user's access, where a bundle in the access stands for all its servers; a bundle on which a user reaches no server SHALL refuse that user's sign-in. The route of a bundle SHALL serve the servers a user reaches as the aggregate endpoint serves its members, with tools and prompts named `<server>__<name>`, the server's filters, the user's token policy (`policies.<user>`), redaction, file scanning, escrow and the audit line, whose `principal` SHALL be the user's name. A user name SHALL differ from every token name.

#### Scenario: Different users on one bundle

- **WHEN** the bundle `home` serves `lights` and `bills`, the user `owner` has `access: [home]`, and the user `guest` has `access: [lights, shop]`
- **THEN** `owner` lists the tools of `lights` and `bills` on `/home/mcp`, `guest` only those of `lights`, a call of `bills__pay` by `guest` fails as one of an unknown tool, and the audit lines name `owner` and `guest`

#### Scenario: Policy of a user

- **WHEN** `guest` has the policy `tools: {allow: [status]}` on `lights`
- **THEN** `guest` lists only `lights__status` on `/home/mcp`

#### Scenario: Nothing to reach

- **WHEN** `guest` signs in for a bundle that serves only `bills`
- **THEN** the sign-in ends with the error `access_denied` sent to the client's redirect URI, and no code is issued

### Requirement: Metadata

The protected resource metadata of a bundle SHALL name as `resource` the bundle's URL, `remote.url` followed by `/<bundle>/mcp`, and as its only authorization server `remote.url`. The authorization server metadata SHALL name `remote.url` as `issuer`, the endpoints under it, `response_types_supported` `[code]`, `grant_types_supported` `[authorization_code, refresh_token]`, `code_challenge_methods_supported` `[S256]`, `token_endpoint_auth_methods_supported` `[none, client_secret_post, client_secret_basic]`, `authorization_response_iss_parameter_supported` true, `registration_endpoint` only when dynamic registration is on, and `client_id_metadata_document_supported` true only when `remote.clients.metadataDocumentHosts` is set. A request to a bundle route without a valid token SHALL get 401 with `WWW-Authenticate: Bearer resource_metadata="<the bundle's metadata URL>"`, and with `error="invalid_token"` when it carried one.

#### Scenario: Discovery

- **WHEN** a client posts to `/home/mcp` without a token, reads the metadata the challenge names, and then the authorization server metadata
- **THEN** it learns the resource `https://mcp.example.com/home/mcp`, the issuer `https://mcp.example.com` and the authorize, token and registration endpoints under it

### Requirement: Clients

Every redirect URI a client uses SHALL be one of `remote.clients.redirectURIs`, compared exactly. With `remote.clients.dynamicRegistration` (on by default), `/oauth/register` SHALL register a client whose redirect URIs are all allowed, with the token endpoint auth method `none`, `client_secret_post` or `client_secret_basic` (the default), and return a new random client ID, and for the last two a random secret, which the token endpoint SHALL then require; a registration with another redirect URI or another auth method SHALL be refused with `invalid_redirect_uri` or `invalid_client_metadata`. A metadata document client SHALL be public and SHALL NOT name another auth method. A client ID that is an https URL on a host of `remote.clients.metadataDocumentHosts` SHALL be read as a client ID metadata document: fetched over https without following redirects, within 5 seconds and 64 KiB, and accepted only when it is JSON whose `client_id` equals the URL and whose `redirect_uris` include the one requested. Any other client ID that was not registered SHALL be refused. At most 1000 registered clients SHALL be kept; a client unused for 30 days, and the oldest one past the limit, SHALL be forgotten together with its grants.

#### Scenario: Dynamic registration

- **WHEN** a client registers with the redirect URI `https://chat.example.com/callback`, which the config allows, and another registers with `https://evil.example.com/cb`
- **THEN** the first gets a client ID and the second `invalid_redirect_uri`

#### Scenario: Client ID metadata document

- **WHEN** a client uses as client ID `https://chat.example.com/oauth/client.json`, on an allowed host, whose document names that URL and an allowed redirect URI, and another uses a document on a host not in the list
- **THEN** the first is sent to sign in, and the second gets an error page without being redirected

### Requirement: Authorization

`/oauth/authorize` SHALL take only `response_type=code` with a `code_challenge` of method `S256`, a known client, an allowed redirect URI of that client, and a `resource` that is the URL of a bundle; a request with an unknown client or a redirect URI that is not allowed SHALL get an error page and SHALL NOT be redirected, and any other error SHALL be sent to the redirect URI as `error` with the client's `state`. The gate SHALL then send the browser to the provider of `remote.login`, found by OpenID Connect discovery of its `issuer`, with a state, a nonce and PKCE of its own, kept for at most 10 minutes. On `/oauth/callback` it SHALL exchange the code, verify the ID token (signature, issuer, audience, expiry and nonce), and accept only a user of `remote.users` whose `email` equals the token's `email`, ignoring letter case, with `email_verified` true. A user with `subject` set SHALL also match the token's `sub`; for a user without it, the first accepted sign-in SHALL record the `sub` in the state directory, and later sign-ins with another `sub` SHALL be refused. The gate SHALL then send the browser to the client's redirect URI with a single-use code valid for 60 seconds, the client's `state` and `iss`. Every refused sign-in SHALL be logged with its reason and without the code, tokens or the email address of a person not in the config.

#### Scenario: Owner signs in

- **WHEN** the provider signs in `Owner@Example.com` with `email_verified` true, a user `owner` has the email `owner@example.com`, and the client then exchanges the code with its verifier
- **THEN** it gets an access token and a refresh token, and lists the tools of the bundle

#### Scenario: Stranger

- **WHEN** the provider signs in an address no user has, or the user's address with `email_verified` false
- **THEN** the client's redirect URI gets `error=access_denied`, no code is issued, and the log names the reason

#### Scenario: Subject changes

- **WHEN** `owner` signed in once with the subject `111`, and later a sign-in with the same address carries the subject `222`
- **THEN** the second is refused with `access_denied`

### Requirement: Tokens

`/oauth/token` SHALL exchange a code once, only for the client it was issued to, with the same redirect URI, the verifier of its challenge and, when sent, the same `resource`, and SHALL refuse a code used twice and revoke what its first exchange issued. It SHALL issue an opaque random access token valid for `remote.tokens.accessTTL` (one hour by default) and bound to the bundle of the code, and a refresh token valid for `remote.tokens.refreshTTL` (30 days by default). A refresh SHALL issue a new pair and retire the old refresh token; a retired refresh token used again SHALL revoke the whole grant. Only SHA-256 digests of tokens SHALL be kept, refresh grants, registered clients and recorded subjects in a file of mode `0600` in the state directory, so that they survive a restart, access tokens only in memory. An access token SHALL be accepted only on the route of its bundle, only while its user is in the config and the user's access reaches a server of that bundle.

#### Scenario: Refresh rotation

- **WHEN** a client refreshes its grant, and the old refresh token is used again later
- **THEN** the first refresh returns a new pair, the reuse gets `invalid_grant`, and the new pair stops working

#### Scenario: Token of another bundle

- **WHEN** a client with a token for `home` posts to `/shop/mcp`
- **THEN** it gets 401 with `error="invalid_token"`

#### Scenario: Restart

- **WHEN** the gate restarts after a client signed in
- **THEN** the old access token gets 401, and the refresh token gets a new pair

#### Scenario: User removed

- **WHEN** a reload removes the user `guest`, or takes from it the access to every server of `home`
- **THEN** its access tokens for `home` get 401 at once and its refresh tokens `invalid_grant`
