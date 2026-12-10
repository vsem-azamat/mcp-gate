# control-socket Specification

## Purpose

A running gate answers local management requests on a unix socket in its state directory: the tools each server lists, the remote sign-ins it holds, the revocation of a sign-in, the check of a config file with the gate's own environment, and a reload whose outcome the caller learns. The state the gate owns (the remote state file, the catalogs, the environment with its secrets) stays inside the gate process; tools such as `mcp-gate access` ask it instead of reading or writing that state behind its back. The socket needs no token: it is reachable only on the host, by the gate's user from outside the gate's own process tree, and by root.

## Requirements

### Requirement: Socket

With a state directory, the gate SHALL listen on `control.sock` in it, created with mode `0600`, once `Run` starts serving, and SHALL remove it at shutdown. The socket SHALL be opened as the escrow socket is: its directory SHALL be root's or the gate's user's and writable by nobody else, a stale socket file nothing listens on SHALL be replaced, and anything else at the path SHALL be left alone. A socket that cannot be opened, such as one whose path is longer than 103 bytes, SHALL be logged as a warning and the gate SHALL serve without it. Without a state directory there SHALL be no control socket.

#### Scenario: Socket in the state directory

- **WHEN** the gate runs with the state directory `/var/lib/mcp-gate`
- **THEN** `/var/lib/mcp-gate/control.sock` exists with mode `0600` while it runs, and is gone after it stops

### Requirement: Peers

Every request SHALL be authorized by the peer credentials the kernel reports for the connection, decided when the peer connects (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS). A peer SHALL be served when its user is the gate's user and, on Linux, it is neither the gate nor one of its descendants (the walk up the process tree of the escrow socket, failing closed), or when its user is root and the gate does not run as root. Any other peer, and every peer where the system does not report credentials, SHALL get 403 and nothing else, so that a stdio server, which runs as the gate's user inside its tree, cannot use the socket directly. As on the escrow socket, the tree check is not a boundary against the gate's user, whose processes can leave the tree; the socket SHALL therefore offer that user nothing it cannot do through the config file, SIGHUP and the state directory: no secret, token or token digest, and no value the config takes from the environment (a check still tells whether a file is valid with them). On macOS the process tree is not checked, so the gate's user, its stdio servers included, is served.

#### Scenario: A stdio server is refused

- **WHEN** a process started by the gate connects to the control socket and asks for the sign-ins
- **THEN** it gets 403

#### Scenario: The operator is served

- **WHEN** the gate's user runs `mcp-gate access` from a login shell
- **THEN** its requests are served

### Requirement: Requests

The socket SHALL serve HTTP/1.1 with JSON bodies, request bodies limited to 4 MiB and read within 10 seconds, at these paths; any other path or method SHALL get 404 or 405:

- `GET /v1/tools`: for every enabled server, its state and the tools its catalog serves now, after the server's own filters and without the tools held by tool pins, each with `name`, `title`, `description` and `readOnly`: `true` or `false` from the tool's `annotations.readOnlyHint` when the tool has annotations, and absent when it has none.
- `GET /v1/grants`: the refresh grants of the remote listener that are still valid, each with an `id`, the user, the bundle, the client's name as it registered it (unverified text), the client ID when it is a metadata document URL, the hosts of the client's redirect URIs, and when it was signed in, last refreshed and ends. The `id` SHALL be derived from the grant (the first 16 hex digits of the SHA-256 of its internal ID), so that neither tokens nor token digests leave the gate. Without `remote` the list SHALL be empty.
- `POST /v1/grants/revoke` with `{"id": "<id>"}`: SHALL end that grant as a removed user's grants end, at once: its refresh token gets `invalid_grant` and its access tokens 401 from then on, and the state file is written. An unknown `id` SHALL get 404.
- `POST /v1/check` with a config file as the body: SHALL check it as `mcp-gate check` does without `-connect`, with the gate's environment (the file decoded, `${VAR}` expanded, validated, the escrow key resolved, and the gate built from it without starting anything and without the gate's state directory), and answer `{"ok": true, "warnings": [...]}` or `{"ok": false, "error": "..."}`. The error names fields and unset variables, never values. One check SHALL run at a time.
- `POST /v1/reload`: SHALL reload the config file as SIGHUP does, and answer once the reload is over with `{"ok": true}` or `{"ok": false, "error": "..."}`, with `config`, the absolute path of the file the gate reads. A reload SHALL end when the shutdown begins. Reloads through the socket and through SIGHUP SHALL NOT run at the same time.

#### Scenario: Revoke a sign-in

- **WHEN** the user `guest` signed in through a client, and the operator revokes that grant on the control socket
- **THEN** the client's next request with its access token gets 401, its refresh gets `invalid_grant`, and the grant is no longer listed

#### Scenario: Check with the gate's environment

- **WHEN** a config naming `${LOGIN_CLIENT_ID}`, set only in the gate's environment, is checked on the control socket, and then a config with an invalid user email
- **THEN** the first is `ok`, and the second gets an error naming `remote.users.<user>.email` without the address

#### Scenario: Reload with its outcome

- **WHEN** the config file on disk no longer loads and a reload is asked on the control socket
- **THEN** the answer is `ok: false` with the error, and the gate keeps serving the config it had
