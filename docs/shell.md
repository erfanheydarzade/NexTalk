# NexTalk shell — the primary interface

`nextalk shell` is a complete operational interface over the whole
transport ecosystem: identities, contacts, mailboxes, runtime transports,
messages, handshakes, and end-to-end file transfers — without leaving the
prompt. Every shell command runs the same shared handler as its one-shot
CLI twin (`internal/transportops`), so behavior can never drift between
the two frontends.

```text
╭─[nextalk:alice@filerelay]
╰─❯ help
```

## Concepts

- **Session.** The shell remembers who you are (`use identity alice`) and
  which relay you use (`use relay filerelay`). Commands fall back to the
  session instead of demanding `-i`/`--via` every time. `context` shows the
  session; nothing secret is ever written to disk for it.
- **Profiles.** A profile is a local environment, not a cryptographic identity.
  It owns its identity keys, mailboxes, contacts and non-secret defaults.
  Profiles are stored below the OS user's config directory (`nextalk`), or
  `$NEXTALK_HOME` when set. Different OS accounts are isolated by the OS;
  named profiles separate people sharing one OS account.
- **Short IDs.** Peer and local identity slots accept exact IDs or an unambiguous
  case-sensitive prefix of at least four characters. Tab completes from known
  peers and local identities. Ambiguous prefixes are rejected, never guessed.
- **Commands are modular.** Each command self-registers with a name,
  aliases, description, arguments, flags, and handler
  (`internal/shellcmd`, `cmd/shell/commands.go`) — there is no giant
  switch/case, and `help`, Tab completion, and suggestions all read the
  same registry, so they can never disagree.
- **Legacy shells still exist.** `switch <name>` enters the old
  per-transport sub-shells (offline, worker, proxy). They keep working
  unchanged; new work belongs in the unified tree.

## Output modes

Repo-wide rule, enforced by the shared handlers:

- **stdout** — machine-readable output only.
- **stderr** — logs and human UI only.

In the interactive shell both streams reach your terminal, so `xfer send`
prints a friendly `✓ Transfer created` card. With `--json` (per command)
or `set json on`, stdout carries exactly one JSON document per command —
pipe-safe for scripts. Exit codes follow: `0` clean, nonzero on error.

## Secrets

Secret values (read_secret bearers, download tickets' raw secret is part of
the shareable ticket artifact and prints in full, but mailbox `read_secret`
and private keys) print as `********` in human output unless you explicitly
opt in:

```text
nextalk> transport register --router $R
Mailbox a1b2c3...d4e5 minted and attached.
read_secret: ********
```

- `--show-secrets` reveals values for one command; `set show-secrets on`
  reveals them session-wide.
- `--json` machine output always carries real values (explicit request).
- The shell never writes history to disk: history lines can contain pasted
  blobs and bearers, so history is in-memory only (`history` lists it).
- `transport attach --secret` (and `xfer` secret flags) prompt with hidden
  input when the flag is omitted — no shoulder-surfing, no shell history
  entry containing the value... (the command line itself is still recorded;
  pass secrets via prompt, not flags, when that matters).

## Profiles and saved defaults

`--profile <name>` selects a profile for one CLI invocation; otherwise
`NEXTALK_PROFILE` wins over the saved startup profile. With no selected or
saved profile, NexTalk preserves the legacy working-directory layout.

```text
profile create alice use       # create and switch now
identity init                  # this key belongs to alice
profile remember               # remember current identity and relay
profile startup alice          # use alice on future launches
profile list
profile use bob                # switch; identity and learned peers reset
profile import                 # copy old CWD data into the active profile
```

`profile import` copies recognized identity, mailbox, context, delivery and
contacts files from the current working directory (or `from <dir>`). It never
deletes the originals or overwrites files already in the profile. `profile
delete <name>` only removes an empty profile; move or remove its data yourself
before deleting it. One process uses one active profile at a time.

Repeated non-secret parameters can be saved as defaults:

```text
profile default set via filerelay
profile default set shard https://shard.example
profile default set via backup-relay command "message send"
profile default list
profile default unset shard
```

Precedence is: explicitly typed value, command-specific default, profile-wide
default, then the command's built-in/session fallback. Secrets, passwords,
tokens, tickets, file paths, peer recipients (`to`/`from`) and local identity
selectors (`id`/`identity`) are refused
because profile settings are plain JSON and a saved recipient could route a
message to the wrong peer. For a boolean default set to true, type e.g. `json
false` on a command to override it explicitly.

Contacts, identities, mailboxes and conversation metadata are profile-local.
Installed transports and their configuration remain shared by profiles under
the same OS account (they are not copied when switching profiles).

## Command reference

Inside the unified shell, named parameters are words without dashes, e.g.
`xfer send to bob file ./movie.mp4 json`; boolean parameters are bare words
(`json`). A boolean profile default can be explicitly overridden with
`json false`. This shell syntax is separate from the one-shot Cobra CLI's
`--name value` syntax. `help` after any command shows its full usage.
`[transport]` positionals fall back to the session relay; `id <value>` falls
back to the session identity when omitted.

### Transport management (`transport ...`)

Same operations as `nextalk transport ...`:

| Command | Does |
|---|---|
| `transport list [--json]` | installed transports, enabled/running/caps |
| `transport install <package.ntx \| id \| url> [--enable] [--allow-downgrade] [--platform p]` | validate, extract, hash-pin; ids/URLs run the signed easy-install pipeline |
| `transport info <id \| url>` | verify a signed descriptor and show what would be installed |
| `transport easy-install <id \| url> [--router u] [--register \| --identity id] [--no-enable]` | verify → install → config → enable → register identity, in one go |
| `transport remove <id>` | confirm, then stop/delete/forget |
| `transport enable\|disable <id>` | flip the enabled flag (disable stops) |
| `transport status [id]` | one transport, or every running one |
| `transport config <id> <json>` | opaque config blob for next start |
| `transport attach mailbox M secret S shard U [router R]` | subscribe a mailbox (secret prompts hidden) |
| `transport detach mailbox M` | unsubscribe (confirms) |
| `transport poll [--mailbox M] [--limit N] [--format human\|json]` | fetch + dispatch (decrypt + store, like worker listen) |
| `transport send-frame [--to P \| --mailbox M --shard U] -f frame.bin` | deliver a pre-encrypted frame |
| `transport register [router U]` | mint a mailbox for the active identity (tag derived internally; secret redacted; `--show-secrets` reveals) |
| `transport resolve to P router U` | recipient pubkey → mailbox + shard |

### File transfers (`xfer ...`)

| Command | Does |
|---|---|
| `xfer send to PEER file FILE [mailbox M shard U] [chunk-size N]` | encrypt + upload + seal; prints ID + ticket; records the session transfer (`upload` alias) |
| `xfer recv (--ticket B64 \| --transfer H --mailbox M --secret S --manifest B64) -o OUT [--from PEER]` | resume-check, download, verify, decrypt (`download` alias) |
| `xfer resume --transfer H [--ticket B64 --shard U \| --mailbox M --secret S]` | progress + missing ranges, no download |
| `xfer cancel transfer H mailbox M [secret S]` | abort (mailbox owner only; confirms; tickets never cancel) |
| `xfer inspect <ticket>` | decode a ticket offline: who/what/where (secret redacted unless enabled) |
| `xfer list` | transfers created this session |

### Relay diagnostics (`relay ...`)

| Command | Does |
|---|---|
| `relay list` | installed message-capable transports |
| `relay ping [transport]` | start-if-enabled + liveness check |
| `relay info [transport]` | manifest, caps, attachments (never secrets) |

### Messaging and handshake

| Command | Does |
|---|---|
| `message send <peer> <text...> [ticket T] [via id] [mailbox M shard U]` | encrypt + deliver; `--ticket` appends a transfer ticket as its own line; `--mailbox/--shard` address the recipient explicitly (required on address-shared relays like filerelay) |
| `peer connect <peer> [via id] [mailbox M shard U]` | send a handshake offer (peer answers on poll; poll again to finish) |
| `peer address <peer> mailbox M shard U` | record a peer's explicit relay address so offers/answers/messages route without per-command flags |
| `peer list` | peers known to this profile/session (with recorded addresses) |
| `mailbox [thread]` | list threads, or read one (prefixes accepted) |

### Identity, contacts, session

| Command | Does |
|---|---|
| `identity init\|load <id>\|list\|use <id>\|info` | create/select/inspect identities (never prints key material) |
| `contact add\|remove\|list\|info\|note\|rename` | address book |
| `use identity <id>` / `use relay <id>` | select session context |
| `context` | identity, relay, active transfers |
| `alias [name [expansion...]]` | list/define aliases (`xsend`→`xfer send`, `xget`→`xfer recv` built in) |
| `set <json\|show-secrets\|transports-dir> <value>` | session modes |
| `history` / `clear` / `help [command...]` / `switch [name]` / `exit` | shell plumbing |

## File transfer shell workflow

```text
╭─[nextalk:-@-]
╰─❯ use identity alice
╭─[nextalk:alice@-]
╰─❯ use relay filerelay
╭─[nextalk:alice@filerelay]
╰─❯ xfer send --to bob -f ./movie.mp4 --mailbox <A> --shard $R
✓ Transfer created

ID:
abc123...

Ticket:
BgEB...

file "movie.mp4" (88000 bytes, transfer abc123...) via http://127.0.0.1:8080

send the ticket to the recipient inside an E2E message; it carries the download secret
╰─❯ message send bob "Here is the file" --ticket BgEB... --mailbox <B> --shard $R
Message sent to bob....
```

Recipient (any shell, any machine):

```text
╰─❯ transport poll -i bob
[+] Message from alice... (stored in mailbox)
╰─❯ xfer recv BgEB... -o movie.out.mp4
Received 88000 bytes -> movie.out.mp4
```

(`xfer recv` takes a bare ticket positionally. Inspect first with
`xfer inspect BgEB...`. For address-shared relays, record the peer once —
`peer address bob --mailbox <B> --shard $R` — and offers, answers, and
messages route without repeating `--mailbox/--shard`.)

## Scripting

Every command has a non-interactive form: pipe lines into the shell, or use
the one-shot CLI twins. Piped stdin runs each line and exits nonzero if any
line failed; `#` starts a comment:

```bash
printf 'use relay filerelay\nxfer list --json\n' | nextalk shell > out.json
nextalk transport xfer-send filerelay --json -i alice --to bob -f f.bin | process-ticket
```

`--json` guarantees exactly one document per command on stdout; human UI
stays on stderr where `2>/dev/null` can drop it.

## Shell plugins (future transports)

A plugin is a command subtree: call `registry.Register([]string{"mygroup",
"mycommand"}, &shellcmd.Command{...})` from any package imported by the
shell binary — no switch/case to edit, and completion, `help`, aliases, and
suggestions pick it up automatically. External (out-of-process) transports
need no plugin: the generic `transport`/`xfer`/`relay` commands already
drive any installed `.ntx`/`.wasm` module by capability.

## Legacy sub-shells

`switch` (no args) lists the compiled-in transport shells; `switch worker`
enters one with your session identity carried over. They are frozen in
place: bug fixes only, all new surface goes in the unified tree above.
