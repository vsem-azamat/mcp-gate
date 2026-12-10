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

`remote.bundles.<bundle>.servers` SHALL name the servers a bundle serves, and `remote.users.<user>.access` SHALL name the bundles and servers a user may reach. A user SHALL reach on a bundle exactly the enabled servers that are both in the bundle and in the user's access, where a bundle in the access stands for all its servers; a bundle on which a user reaches no server SHALL refuse that user's sign-in. The route of a bundle SHALL serve the servers a user reaches as the aggregate endpoint serves its members, with tools and prompts named `<server>__<name>`, the server's filters, the user's token policy (`policies.<user>`), redaction, file scanning, escrow and the audit line, whose `principal` SHALL be the user's name. A user name SHALL differ from every token name, including those of `admin.tokens`.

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

Every redirect URI a client uses SHALL be one of `remote.clients.redirectURIs`, compared exactly. With `remote.clients.dynamicRegistration` (on by default), `/oauth/register` SHALL register a client whose redirect URIs are all allowed, with the token endpoint auth method `none`, `client_secret_post` or `client_secret_basic` (the default), and return a new random client ID, and for the last two a random secret, which the token endpoint SHALL then require; a registration with another redirect URI or another auth method SHALL be refused with `invalid_redirect_uri` or `invalid_client_metadata`. A metadata document client SHALL be public and SHALL NOT name another auth method. A client ID that is an https URL on a host of `remote.clients.metadataDocumentHosts` SHALL be read as a client ID metadata document: fetched over https without following redirects, within 5 seconds and 64 KiB, and accepted only when it is JSON whose `client_id` equals the URL and whose `redirect_uris` include the one requested. A document SHALL be read again at most every 5 minutes, failures included, and at most 4 SHALL be fetched at once, a request waiting up to 5 seconds for a free fetch; a URL with a query or a port SHALL NOT be read. Any other client ID that was not registered SHALL be refused. A registration SHALL cost the server neither memory nor disk: the client ID SHALL be the registration sealed (as below), valid for a day and until the gate restarts, and the client SHALL be stored only when it first signs someone in. A stored client SHALL be kept in the state file until it is unused for 30 days and holds no grant; past 1000 such clients the oldest without a grant SHALL be forgotten.

#### Scenario: Dynamic registration

- **WHEN** a client registers with the redirect URI `https://chat.example.com/callback`, which the config allows, and another registers with `https://evil.example.com/cb`
- **THEN** the first gets a client ID and the second `invalid_redirect_uri`

#### Scenario: Registration flood

- **WHEN** a client registers and its user goes to sign in, and meanwhile 1000 more registrations arrive from many addresses
- **THEN** the first client's sign-in completes, and no registration is kept by the server or writes the state file

#### Scenario: Client ID metadata document

- **WHEN** a client uses as client ID `https://chat.example.com/oauth/client.json`, on an allowed host, whose document names that URL and an allowed redirect URI, and another uses a document on a host not in the list
- **THEN** the first is sent to sign in, and the second gets an error page without being redirected

### Requirement: Authorization

`/oauth/authorize` SHALL take only `response_type=code` with a `code_challenge` of method `S256`, a known client, an allowed redirect URI of that client, and a `resource` that is the URL of a bundle; a request with an unknown client or a redirect URI that is not allowed SHALL get an error page and SHALL NOT be redirected, and any other error SHALL be sent to the redirect URI as `error` with the client's `state`. A valid request SHALL get a consent page that names the bundle, the client's own name as unverified text and the redirect URI, cannot be framed, and posts the request back to `/oauth/authorize` sealed (encrypted and authenticated with a key held only in memory) and valid for 10 minutes; the page SHALL set the browser's binding cookie (`HttpOnly`, `SameSite=Lax`, with `remote.url` on https `Secure` and named with the `__Host-` prefix), keeping one the gate sealed itself and replacing any other, and seal its value into the request. The confirmation SHALL be accepted only with that cookie, and only while the client, its redirect URI and the bundle are still allowed. The gate SHALL then send the browser to the provider of `remote.login`, found by OpenID Connect discovery of its `issuer` (a failed discovery is not tried again for 30 seconds), with a nonce and PKCE of its own and, as state, the sealed sign-in; nothing of a sign-in in progress SHALL be kept by the server. `/oauth/callback` SHALL accept only a sealed sign-in that has not expired, once, with the browser's binding cookie, while the client, its redirect URI and the bundle are still allowed, and get an error page otherwise. It SHALL exchange the code, verify the ID token (signature, issuer, audience, expiry, nonce, and `azp` when present), and accept only a user of `remote.users` whose `email` equals the token's `email`, ignoring ASCII letter case, with `email_verified` true; a token address with a character outside printable ASCII SHALL be refused. A user with `subject` set SHALL also match the token's `sub`. For a user without it whose address is in a domain of `remote.login.authoritativeDomains`, the first accepted sign-in SHALL record the issuer, address and `sub` in the state directory, and later sign-ins with another `sub` SHALL be refused; the record SHALL be dropped when the user's address or the issuer changes, or the user gets a `subject`. A sign-in of a user without `subject` outside those domains SHALL be refused and logged with the token's `sub`, for the operator to set. The gate SHALL then send the browser to the client's redirect URI with a single-use code valid for 60 seconds, the client's `state` and `iss`. Every refused sign-in SHALL be logged with its reason and without the code, tokens or the email address of a person not in the config.

#### Scenario: Owner signs in

- **WHEN** the provider signs in `Owner@Example.com` with `email_verified` true, a user `owner` has the email `owner@example.com`, and the client then exchanges the code with its verifier
- **THEN** it gets an access token and a refresh token, and lists the tools of the bundle

#### Scenario: Stranger

- **WHEN** the provider signs in an address no user has, or the user's address with `email_verified` false
- **THEN** the client's redirect URI gets `error=access_denied`, no code is issued, and the log names the reason

#### Scenario: Sign-in finished in another browser

- **WHEN** an attacker starts a sign-in and gets a victim to confirm its consent page, or to open the provider's answer, in the victim's browser, which lacks the attacker's binding cookie
- **THEN** the gate shows an error page and issues no code

#### Scenario: Address the provider does not own

- **WHEN** the user `far` has the address `far@example.org`, no `subject`, and `example.org` is not in `remote.login.authoritativeDomains`
- **THEN** its sign-in is refused, and the log names the `sub` to set as `remote.users.far.subject`

#### Scenario: Look-alike address

- **WHEN** the provider signs in `owner@example.coK` with the Kelvin sign K (U+212A) for the user `owner@example.com`
- **THEN** the sign-in is refused

#### Scenario: Subject changes

- **WHEN** `owner` signed in once with the subject `111`, and later a sign-in with the same address carries the subject `222`
- **THEN** the second is refused with `access_denied`

### Requirement: Tokens

`/oauth/token` SHALL exchange a code once, only for the client it was issued to, with the same redirect URI (required when the authorization request named one), the verifier of its challenge and, when sent, the same `resource`, and SHALL refuse a code used twice; when its own client uses it twice, what its first exchange issued SHALL be revoked. It SHALL issue an opaque random access token valid for `remote.tokens.accessTTL` (one hour by default) and bound to the bundle of the code, and a refresh token; the grant they belong to SHALL end `remote.tokens.refreshTTL` (30 days by default) after the sign-in, which refreshes do not extend, and no access token SHALL outlive it. A refresh SHALL issue a new pair, retire the old refresh token and end the access tokens issued before; any of the last 256 retired refresh tokens used again SHALL revoke the whole grant. A user SHALL hold at most 50 grants, the oldest ending first. `/oauth/register` SHALL accept at most 10 registrations at once, then 10 an hour, from one client address (an IPv6 address by its /64, behind `remote.listen.trustedProxies` the forwarded one), and `/oauth/authorize`, `/oauth/callback` and `/oauth/token` SHALL be rate limited per address as well, the token endpoint generously since hosted clients share addresses; the limits SHALL track at most 10000 addresses each, forgetting the least recently seen, so that many addresses cannot make others share a limit; form and JSON bodies SHALL be read within 10 seconds and 64 KiB. Only SHA-256 digests of tokens SHALL be kept, refresh grants, registered clients and recorded subjects in a file of mode `0600` in the state directory, so that they survive a restart, access tokens only in memory. An access token SHALL be accepted, and a grant refreshed, only on the route of its bundle and only while its user is in the config with the address, the `subject` (when set) and the provider of the sign-in, `remote.url` is unchanged, and the user's access reaches a server of that bundle.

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

- **WHEN** a reload removes the user `guest`, changes its address, or takes from it the access to every server of `home`
- **THEN** its access tokens for `home` get 401 at once and its refresh tokens `invalid_grant`
