# access-command Specification

## Purpose

`mcp-gate access` is a terminal UI, run on the gate's host (over SSH, for example), to manage who may use the remote listener: the users of `remote.users`, the servers each reaches, the tools each may call there, and the sign-ins the gate holds. It edits the config file in place, keeping its comments and layout, and applies the change to the running gate through the control socket at once.

## Requirements

### Requirement: Command

`mcp-gate access [-config <file>] [-state-dir <dir>]` SHALL open the UI on the config file (by default `$CONFIGURATION_DIRECTORY/gate.yaml`, else `/etc/mcp-gate/gate.yaml` for root and `$XDG_CONFIG_HOME/mcp-gate/gate.yaml` or `~/.config/mcp-gate/gate.yaml` for other users) and reach the gate through `control.sock` in the state directory (by default `$STATE_DIRECTORY`, else `/var/lib/mcp-gate` for root and `$XDG_STATE_HOME/mcp-gate` or `~/.local/state/mcp-gate` for other users), as the shipped systemd units place them. A file without `remote` SHALL be an error, exit status 2, before the UI opens. The command SHALL NOT read the gate's environment file or print values the config takes from the environment. When the control socket cannot be reached, the UI SHALL still edit the config, say that the gate is not reachable, show no live tool lists or sign-ins, and check a save with its own environment.

The UI SHALL work in a terminal of 80 by 24 characters or more without a mouse: a users pane, a servers pane for the selected user, a tools pane for the selected server, and a line of key help. Every name, description, address and client name it shows SHALL have control characters and other characters a terminal does not show as themselves replaced, as `mcp-gate toolpins diff` writes them, so that a tool description or client name cannot move the cursor or hide text.

#### Scenario: Gate not running

- **WHEN** `mcp-gate access` opens a config whose gate is stopped
- **THEN** the users and their servers are shown and can be edited, and the status line says the gate is not reachable

#### Scenario: Escape sequence in a description

- **WHEN** a server lists a tool whose description holds an escape sequence that clears the screen
- **THEN** the UI shows it as `\u{001B}[2J` and the screen is not cleared

### Requirement: Users

The users pane SHALL list the users of `remote.users` by name with their address. Adding a user SHALL ask for a name and an email address and refuse, before anything is written, a name that is not a valid user name, that a user or a token already has, and an address that config validation would refuse or that another user has. A new user SHALL reach nothing until servers are ticked for it, and SHALL NOT be saved before it reaches at least one server. Removing a user SHALL remove its `remote.users` entry and its `policies` entry; a user removed since the last save SHALL NOT be added again before a save. A user whose `access`, a bundle in it, or tool policies name a `${VAR}` SHALL NOT be edited, since what the gate expands it to is not known; it can be removed.

#### Scenario: Invalid address

- **WHEN** a user is added with the address `not an address`
- **THEN** the form says the address is invalid and no user is added

### Requirement: Servers

The servers pane SHALL list, sorted, every server of every bundle and every server of `servers` that is in no bundle but that config validation would take in one (not public, and with a name a bundle's prefixed tool names fit), with a mark when the user reaches it, a mark for a disabled server, a mark for a server in no bundle, and for a reached server the number of its tools the user may call out of those the gate lists. A server is reached when it, or a bundle that holds it, is in the user's `access`. Toggling a server SHALL rewrite the user's `access` from the list the file had when the UI opened: its bundles whose servers are all still reached stay, its servers that are still reached or in no bundle stay, in their order, and each reached server none of these cover is added by name, sorted. So unticking a server of a bundle replaces the bundle by its other servers, and ticking it again gives the bundle back. Unticking the last server a user reaches SHALL be refused with a message to remove the user instead, since `access` cannot be empty.

Ticking a server that is in no bundle SHALL add it to the end of the config's only bundle, and SHALL be refused, with a message to add it to a bundle by hand, when there are several bundles, when that bundle names a `${VAR}`, when another user names the server itself in its `access` (it would reach it through the bundle too), or when a user that cannot be edited here names the bundle or a `${VAR}` in its `access`. A refused or failed toggle SHALL leave the edits as they were. Adding the server to the bundle SHALL NOT change what any other user reaches: the `access` of each other user that names the bundle is rewritten as above for the servers it reached before, and the `access` of the others is left as it is, so a user whose `access` names the bundle gets the bundle's other servers by name. When a server added to a bundle since the UI opened is reached by no user any more, it SHALL be taken out of the bundle again, and the `access` of the other users rewritten for what they reach, which gives back the lists they had. The block list of a bundle's servers SHALL get the new server as one new line after its last item, so that the comments of the other items stay; a flow list is written anew.

#### Scenario: Leave a bundle

- **WHEN** `owner` has `access: [home]`, `home` serves `bills` and `lights`, and `bills` is unticked
- **THEN** `access` becomes `[lights]`, and ticking `bills` again makes it `[home]`

#### Scenario: Server from outside the bundle

- **WHEN** the only bundle `all` serves `bills` and `lights`, `guest` has `access: [all]`, `owner` has `access: [lights]`, the config also defines `notes`, and `notes` is ticked for `owner`
- **THEN** `notes` is added to `all`, `owner` gets `access: [lights, notes]`, `guest` gets `access: [bills, lights]` and does not reach `notes`, and unticking `notes` again gives back the file as it was

### Requirement: Tools

The tools pane SHALL list the tools the gate lists for the selected server, with `read` for a tool whose `readOnlyHint` is true, `write` for one with annotations without it, and `?` for one without annotations, the description of the tool under the cursor on a detail line, and a tick for each tool the user's policy (`policies.<user>.servers.<server>.tools`) lets through. A name the policy allows that the gate does not list SHALL be shown as not listed. Toggling a tool, or the shortcuts for every listed tool, only the read-only ones (both refused while the gate's list of the server's tools is not known), or none, SHALL write the policy's `tools` as an `allow` list of the ticked names (keeping, for a single toggle, allowed names the gate does not list), so that a tool the server adds later is not ticked; when nothing is ticked it SHALL write `tools: none`, never an empty `allow` list, which on a server's own filter exposes every tool. Clearing the policy SHALL remove the `tools` filter, so that every tool, including later ones, is let through; a server policy left without filters SHALL be removed, and a user's policy left without servers too. The policy's `prompts` and `resources` SHALL be kept.

#### Scenario: Read-only shortcut

- **WHEN** `lights` lists `status` (read-only), `set` (annotated, not read-only) and `scan` (no annotations), and the read-only shortcut is used for `guest`
- **THEN** the policy becomes `tools: {allow: [status]}`

#### Scenario: Untick the last tool

- **WHEN** `guest` may call only `status` on `lights` and it is unticked
- **THEN** the policy becomes `tools: none`

### Requirement: Save

Saving SHALL show the changes, one line per server added to a bundle (with the users that reach it), per user and per server, and write nothing until they are confirmed. It SHALL then build the new file from the one on disk, changing only the entries edited: the comments, blank lines, order and quoting of everything else SHALL stay byte for byte, and an edited entry keeps the style (block or flow) it had. The new file SHALL be checked as `mcp-gate check` checks it: through the control socket with the gate's environment when the gate is reachable, else with the command's own environment; a file that fails the check SHALL NOT be written, and the error SHALL be shown. When the file on disk changed since the UI read it, or mixes CRLF and LF line ends, the save SHALL be refused, and run as root, so SHALL a save into a directory that another user owns or may write. The file SHALL be written atomically: the previous one copied to `<file>.bak-<UTC time>` with its mode, the new one written to a temporary file in the same directory with the previous mode and owner, synced, and renamed over it; a symlink is followed, so the file it points to is replaced. The gate SHALL then be reloaded through the control socket, and the outcome shown. When the reload fails, or the gate reports that it serves another file, the previous file SHALL be written back, so that the file on disk matches what the gate serves; when the gate took the reload but its answer did not arrive, the new file SHALL stay and the UI SHALL say that the outcome is in the gate's log.

#### Scenario: Comments survive

- **WHEN** a config with comments above, beside and below the users and policies is saved after one user's access changed
- **THEN** every line of the file is unchanged but the `access` line of that user, and a backup holds the previous file

#### Scenario: Invalid result

- **WHEN** a save would produce a config that fails the check
- **THEN** the error is shown, the file and its backup are not written, and the edits stay in the UI

#### Scenario: Applied at once

- **WHEN** a save removes the access of `guest` to `bills` while the gate runs
- **THEN** the gate reloads, and `guest` no longer lists the tools of `bills`

### Requirement: Sign-ins

A sign-ins view SHALL list the grants the gate reports on the control socket (user, client name, redirect hosts, bundle, signed in, last refreshed, ends) and revoke the selected one after a confirmation, through the control socket, then list them again. Without the control socket it SHALL say that the gate is not reachable.

#### Scenario: Revoke

- **WHEN** the operator revokes the sign-in of `guest` through a client
- **THEN** the gate ends that grant at once, and the view no longer lists it
