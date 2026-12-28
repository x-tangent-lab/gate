# CLI & Control Socket Reference

Normative reference for the optional `gate` binary (`--features command`), driven by `x-tangent-lab-clic`.

---

## Invocation & Configuration Layering

`gate` is a root command (`#[derive(Clic)]`, `overrides = "both"`). Settings merge in order from lowest to highest precedence:

1. Built-in defaults
2. Configuration files passed with `-c` / `--config <path>` (repeatable; `.toml` or `.json`, merged left to right) or `GATE_CONFIG`
3. `GATE_*` environment variables (e.g. `GATE_FORMAT=json`, `GATE_DRAIN=5s`, `GATE_PROXY__ALLOW='["example.com:443"]'`, `GATE_PROXY__CLIENT_PASSWORD=...`)
4. CLI arguments (flag form `--key=val` / `--key val` or bare `key=val`)

---

## Global Flags & Shortcuts

| Flag | Default | Purpose |
| --- | --- | --- |
| `-q`, `--quiet` | off | Suppress normal stdout lifecycle and connection events (`clic::Verbosity`) |
| `--format text\|json` | `text` | Output format: plain-text lines or NDJSON event objects |
| `-d`, `--drain <duration>` | none | Gracefully drain active connections on `SIGINT`/`SIGTERM` up to `<duration>` |
| `--control <path>` | none | Bind an owner-only (`0o600`) non-blocking Unix control socket for live `rules`/`allow`/`deny`/`stats`/`close`/`drain` commands |
| `-l`, `--listen <addr>` | required | Top-level `listen` address (`IP:port`, Unix path starting with `/` or `.`, or Linux `vsock://<cid>:<port>`) |
| `-w`, `--workers <n>` | `1` | Top-level `workers` count (`SO_REUSEPORT` loops for TCP listeners) |
| `-a`, `--allow <rules>` | `[]` | Shortcut remapped to `proxy.allow` |
| `-c`, `--config <path>` | none | Load a `.toml` or `.json` config file (repeatable) |
| `--unset <path>` | — | Clear an inherited config key |
| `--print-config [toml\|json]` | — | Print the merged effective configuration (redacting `through_password` and `client_password`) and exit `0` |
| `--print-default-config [toml\|json]` | — | Print default configuration schema and exit `0` |
| `--completions <bash\|zsh\|fish>` | — | Emit shell completion script and exit `0` |
| `-h`, `--help`, `-V`, `--version` | — | Print help or version and exit `0` |

---

## Configuration Schema

### Top-level keys

| Key | Type | Default | Purpose |
| --- | --- | --- | --- |
| `listen` | string | required | IP:port (port `0` picks an ephemeral port), Unix socket path starting with `/` or `.`, or Linux `vsock://<cid>:<port>` |
| `workers` | `usize >= 1` | `1` | Independent `SO_REUSEPORT` event loops (TCP listeners only) |
| `mode` | octal string | none | Permission bits `0000`–`0777` (e.g. `"0660"` or `"0o660"`) for a listening Unix socket (Unix listeners only) |

### `[proxy]` keys

| Key | Type | Default | Purpose |
| --- | --- | --- | --- |
| `allow` | list of rules | `[]` | Allowed rules (`example.com:443`, `example.com:8000-8999`, `*.example.com:*`, `192.0.2.7:443`, `[2001:db8::7]:443`, `10.0.0.0/8:443`, `[fc00::/7]:*`, `*:443`, `*:*`) |
| `deny` | list of rules | `[]` | Denied rules (always overrides `allow`, on requested hosts and resolved IPs) |
| `request_limit` | duration | `"10s"` | Whole-request read timeout |
| `connect_limit` | duration | `"10s"` | Per-address outbound connect timeout |
| `max_connections` | `usize >= 1` | `64` | Concurrency cap across all `workers` (split evenly across workers) |
| `idle_limit` | duration | none | Quiet timeout across both directions |
| `max_duration` | duration | none | Hard per-connection lifetime ceiling even while bytes flow |
| `max_bytes` | `u64` | none | Cumulative per-connection byte cap across both directions |
| `keepalive` | duration | none | TCP keepalive idle duration (`Keepalive::from_idle`) |
| `source` | IP address | none | Outbound local TCP bind IP |
| `through` | upstream | none | Upstream proxy (`[http\|socks5h\|socks5][+unix\|+vsock]://[user:pass@]<target>`) |
| `through_username` | string | none | Upstream username (mutually exclusive with credentials embedded in `through`) |
| `through_password` | secret | none | Upstream password (`clic::Secret`, redacted in `--print-config`, configurable via `GATE_PROXY__THROUGH_PASSWORD`) |
| `client_username` | string | none | Require clients to authenticate with this username via HTTP Basic (`407`) or SOCKS 5 RFC 1929 |
| `client_password` | secret | none | Required client password (`clic::Secret`, redacted in `--print-config`, configurable via `GATE_PROXY__CLIENT_PASSWORD`; rotatable via `SIGHUP`) |

### Duration Grammar

Durations accept one or more `<integer><unit>` segments with optional whitespace (e.g. `250ms`, `10s`, `2m 30s`, `1h30m`, `1d`, `1w`). Supported units: `ns`/`nsec`/`nsecs`, `us`/`µs`/`μs`/`usec`/`usecs`, `ms`/`msec`/`msecs`, `s`/`sec`/`secs`/`second`/`seconds`, `m`/`min`/`mins`/`minute`/`minutes`, `h`/`hr`/`hrs`/`hour`/`hours`, `d`/`day`/`days`, `w`/`week`/`weeks`.

### Relative Paths & Platform Validation

- Unix socket paths starting with `.` in a config file resolve relative to that config file's directory; on the CLI they resolve relative to the current working directory.
- On macOS, `vsock://` listeners and `+vsock://` upstreams are rejected during validation with an explicit error stating that `AF_VSOCK` is supported on Linux only.
- Static credentials (`client_username`/`client_password`) are compared in constant time.

---

## Output Formats (`--format text` and `--format json`)

Stdout events are emitted asynchronously through a dedicated writer thread backed by a bounded `4,096`-line queue so a stalled stdout pipe never blocks event loops, decision workers, or shutdown (clean shutdown waits at most `250ms` for pending lines to flush). If the queue fills, excess lines are dropped and counted; once space opens, a `dropped` notice is emitted before the next line.

| Event | `--format text` | `--format json` (NDJSON) |
| --- | --- | --- |
| Listener bound | `listening on <place>` | `{"event":"listening","place":"<place>"}` |
| Connection allowed | `<n> allowed <dest>` | `{"event":"allowed","connection":<n>,"peer":...,"identity":...,"protocol":"connect"\|"http"\|"socks5","destination":"<dest>","resolved":"<ip>"}` |
| Connection refused | `<n> refused <dest\|-> <why>` | `{"event":"refused","connection":<n>,"peer":...,"identity":...,"protocol":...,"destination":...,"reason":"<kebab-case>","error":...}` |
| Connection ended | `<n> ended <dest> sent <s> received <r>` | `{"event":"ended","connection":<n>,"peer":...,"identity":...,"protocol":...,"destination":"<dest>","sent":<s>,"received":<r>,"duration_ms":<ms>,"reason":"<kebab-case>"}` |
| Reload succeeded | `reloaded` | `{"event":"reloaded"}` |
| Output queue overflow | `dropped <count> line(s)` | `{"event":"dropped","count":<count>}` |

Optional JSON fields (`peer`, `identity`, `protocol`, `destination`, `resolved`, `error`) are omitted when `None`.

---

## Live Config Reload (`SIGHUP`)

`SIGHUP` re-parses the startup `-c`/`--config` files with the original startup environment variables and CLI overrides:

- Atomically swaps `allow` and `deny` rules across all workers (active connections continue uninterrupted).
- Rotates `client_username` and `client_password` in place when client authentication was enabled at startup (enabling or disabling client auth logs a restart note).
- Updates Unix listening socket `mode` in place via `chmod` when changed.
- Prints `reloaded` (or `{"event":"reloaded"}`) on success.
- On invalid config or permission errors, logs `gate: reload failed: <reason>` to `stderr` while keeping existing rules active.
- When started without `-c`/`--config` files, logs `gate: SIGHUP ignored: no config file was given` to `stderr` and changes nothing.

---

## Control Socket Protocol (`--control <path>`)

When `--control <path>` is specified, `gate` binds a non-blocking, owner-only (`0o600`) Unix stream socket multiplexed on the main thread's `poll` loop alongside signal delivery.

- Up to `64` concurrent control clients.
- Maximum single command line length: `8192` bytes.
- Maximum queued unread reply buffer per client: `256 KiB` (slow readers beyond the cap are disconnected without stalling other clients).
- Whitespace-delimited tokens honoring single and double quotes (`\"` / `\\` escapes inside double quotes).

| Command | Reply | Effect |
| --- | --- | --- |
| `rules` | `ok <allow_count> <deny_count>` followed by `allow <rule>` and `deny <rule>` lines | Snapshot current `allow` and `deny` rules |
| `allow [<rule>...]` | `ok <count>` or `err <reason>` | Replace `allow` rules atomically across all workers (empty list clears `allow`) |
| `deny [<rule>...]` | `ok <count>` or `err <reason>` | Replace `deny` rules atomically across all workers (empty list clears `deny`) |
| `stats` | `ok active=<n> accepted=<n> joined=<n> sent=<n> received=<n>` | Aggregate live atomic counters across all workers |
| `close <connection>` | `ok <connection>` or `err <reason>` | Evict one active connection by number (`reason: "closed"`) |
| `drain [<duration>]` | `ok draining` or `err <reason>` | Initiate graceful drain (overriding `--drain` if `<duration>` is provided) and exit `0` |

---

## Signals & Exit Codes

- **Signal delivery:** `signalfd` on Linux; async-signal-safe `sigaction` writing to a non-blocking `FD_CLOEXEC` self-pipe on macOS.
- **`SIGINT` / `SIGTERM`:**
  - Without `--drain`: stops immediately, flushes final `ended` reports (bounded at `250ms`), removes Unix listener and `--control` socket files created by this process (verified by `(dev, ino)`), and exits `0`.
  - With `--drain <duration>` (or control `drain`): stops accepting immediately and drains active connections on background threads while continuing to poll signals. A **second `SIGINT`/`SIGTERM`** escalates immediately via `Handle::stop()` while still flushing final reports and cleaning up Unix sockets.
- **Exit codes:**
  - `0`: clean shutdown (or `--help`, `--version`, `--print-config`, `--print-default-config`, `--completions`).
  - `1`: configuration validation failure, bind/permission error, or runtime startup failure.
  - `2`: CLI argument/usage parsing error.
