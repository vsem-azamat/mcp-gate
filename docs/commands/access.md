# access

[Docs](../README.md) / [Commands](README.md) / **access**

`mcp-gate access` is a terminal UI on the gate's host for the people who use the remote listener: who may sign in, which servers each reaches, which tools each may call there, and the sign-ins the gate holds. The behaviour is specified in [`access-command`](../../openspec/specs/access-command/spec.md) and, for the gate's side, [`control-socket`](../../openspec/specs/control-socket/spec.md); the keys it edits are in [Configuration](../configuration/README.md#remote-access).

```console
$ ssh gate-host
$ mcp-gate access                      # the user service: ~/.config/mcp-gate/gate.yaml
$ sudo mcp-gate access                 # the system service: /etc/mcp-gate/gate.yaml
$ mcp-gate access -config ./gate.yaml -state-dir ./state
```

```text
╭ Users ───────────╮╭ guest · servers ─────────╮╭ lights · tools ──────────────╮
│▸owner         2/2││ [ ] bills                ││ [x] status               read│
│ guest         1/2││▸[x] lights            1/3││ [ ] set_light           write│
│ + add (a)        ││                          ││ [ ] scan                    ?│
╰──────────────────╯╰──────────────────────────╯╰──────────────────────────────╯
status: Show the status of every light.
space toggle · a all · r read-only · n none · c clear · s save · g sign-ins · q
```

It needs no secrets: it reads the config without expanding `${VAR}`, and asks the running gate, through its control socket, for what only the gate has (the tools its servers list, the sign-ins, the check of a config with the gate's environment, the reload). Run it as the user the gate runs as, or as root for the system service; the defaults of `-config` and `-state-dir` are those of the shipped [systemd units](../operations/systemd.md), and `$CONFIGURATION_DIRECTORY` and `$STATE_DIRECTORY` win when set. Exit status: 0 when the UI ends, 2 when the config cannot be read or has no `remote` block. It works in an 80×24 terminal over plain SSH, with the keyboard only.

## Panes

| Pane | Shows | Keys |
| --- | --- | --- |
| Users | `remote.users`, with how many bundle servers each reaches; the detail line shows the address and `access` | `a` add (name and address, checked as `mcp-gate check` checks them), `x` remove (also removes `policies.<user>`; save before adding the same name again) |
| Servers | every server of every bundle and every server in no bundle that a bundle could hold (`no bundle`), `[x]` when the user reaches it, `off` when disabled, and the tools the user may call out of those the gate lists | `space` toggles whether the user reaches the server |
| Tools | the tools the gate lists for the server: `read` (`readOnlyHint`), `write` (annotated, not read-only) or `?` (no annotations), and names the policy allows that the server does not list; the detail line shows the description | `space` toggle, `a` all listed, `r` only the read-only ones, `n` none, `c` clear the policy |

`tab` and the arrow keys move between panes, `s` saves, `g` opens the sign-ins, `R` reads the tool lists again, `q` quits (asking first when there are unsaved changes). Names, descriptions, addresses and client names are shown with control and invisible characters escaped as `\u{XXXX}`, as [`toolpins diff`](toolpins.md#diff) does, so a tool description cannot drive the terminal.

## How edits map to the config

- **Servers**: a user reaches a server when `access` names it or a bundle that holds it. A toggle rewrites `access` from the list it had when the UI opened: bundles whose servers are all still reached stay, servers stay or go, and servers not covered are added by name. Unticking one server of `[home]` gives `[lights]`; ticking it again gives `[home]` back. A user must reach at least one server; to take everything away, remove the user.
- **Servers in no bundle**: ticking one adds it to the end of the config's only bundle, and the other users keep reaching what they reached: a user whose `access` names the bundle gets its other servers by name instead. In a block list the server is one new line after the last item, so the comments of the others stay. When no user reaches it any more, it leaves the bundle again and the other users get their lists back. With several bundles, a bundle that names a `${VAR}`, another user that names the server itself in `access`, or a user that cannot be edited here (see Variables) whose `access` names the bundle or a variable, the tick is refused: add the server to a bundle by hand.
- **Tools**: a toggle or a preset writes `policies.<user>.servers.<server>.tools` as an `allow` list of the ticked names, so that a tool the server adds later is not ticked. A toggle keeps allowed names the server does not list now (they show as `not listed`); `r` and `a` write only listed names. With nothing ticked it writes `tools: none`: never `allow: []`, which on a server's own filter means every tool and which a policy refuses. `c` removes the `tools` filter, so every tool, now and later, is let through; a server entry left without filters, and a user's policy left without servers, are removed. `prompts` and `resources` filters are kept as they are. A `deny` list becomes the equivalent `allow` list on the first toggle. `a` and `r` need the gate's list of the server's tools, and are refused without it.
- **Variables**: a user whose `access`, a bundle in it, or tool policies name a `${VAR}` cannot be edited here, since what the gate expands it to is not known; edit it by hand.

## Save

`s` lists the changes, one line per server added to a bundle (with who reaches it), per user and per server, and `y` confirms. Then:

1. The new file is built from the one read: only the edited entries (and new lines of a bundle's block list) are written anew, in the style (block or flow) they had, and every other line, comment and blank line stays byte for byte. Entries under a YAML anchor or merge key are refused; edit those by hand.
2. It is checked as [`check`](check.md) checks it, by the running gate with its own environment; when the gate is not reachable, here with this shell's environment, which usually lacks the secrets of `gate.env`, so start the gate first. A file that fails is not written and the error is shown whole.
3. When the file on disk changed since the UI read it, nothing is written: quit and open it again. A file that mixes CRLF and LF line ends is refused too, and so, for root, is a directory that another user owns or may write (such as a group-writable `/etc/mcp-gate`).
4. The previous file is copied to `<file>.bak-<UTC time>` with its mode, and the new one written to a temporary file in the same directory, with the previous mode and owner, synced and renamed over it. A symlink is followed.
5. The gate reloads through the control socket, and the outcome is shown. When the reload fails, or the gate serves another file than `-config` names, the previous file is written back, so the file on disk is what the gate serves. When the gate is not reachable, the new file stays and applies at the gate's next start or reload; when the gate took the reload but did not answer, the new file stays and the outcome is in its log.

Removing a user, or the access to a bundle, ends that user's tokens for it at once, as any reload does (see [Remote access](../configuration/README.md#remote-access)).

## Sign-ins

`g` lists the refresh grants the gate holds: user, client name (as the client registered it, unverified), the hosts of its redirect URIs, bundle and end; the detail line shows when it signed in and last refreshed. `x` revokes the selected one after a confirmation: the gate ends the grant and its access tokens at once, so the client's next request gets 401 and its refresh `invalid_grant`, and the person must sign in again. The gate does the revocation itself, so the state file it owns is never written underneath it.
