# gate Specification

Scope: Normative behavioral specification for `gate` (`x-tangent-lab-gate`), covering its HTTP and SOCKS 5 proxy protocols, allow/deny rule evaluation, local-address protection, authentication, custom policies and dialers, upstream proxy chaining, lifecycle reporting, Rust library API, optional `serde` and `command` features, and repository layout.

---

## Scope

What `gate` does:

- Serves a listening stream socket it is given as a proxy (`TcpListener`, `UnixListener`, or on Linux `vsock::VsockListener`), in whatever network that socket lives.
- Serves three kinds of client on that same socket: HTTP `CONNECT host:port`, plain-HTTP page requests by absolute URL (`GET http://example.com/ HTTP/1.1`), and SOCKS 5 (auto-detected from the first byte).
- Optionally authenticates proxy clients via `Authenticator` (HTTP Basic `407 Proxy Authentication Required` and SOCKS 5 RFC 1929 username/password), attaching `identity` to `Request` and `Report`.
- Lets a connection through when permitted by its O(1)-indexed `allow`/`deny` `RuleSet` (with inclusive port ranges `start-end` and `deny`-overrides-`allow`) or a caller-supplied `Policy` (with per-connection `Overrides` for limits, `source`, and `through`, plus optional `check_resolved`), and refuses everything else.
- Resolves names on its own side (or via a caller-supplied `Dialer` returning any `wire::Stream`: TCP, Unix, or on Linux `AF_VSOCK`), so clients need no name service.
- Reaches a local or private address only when an explicit IP or CIDR `allow` rule matches it (or when a custom `Policy` explicitly allows that requested or resolved IP) — never via `*` — and connects directly to the checked address.
- Copies the bytes both ways as they are via `wire` (`epoll` + `splice(2)` on Linux, `kqueue` on macOS).
- Reports per-connection lifecycle events (`Allowed`, `Refused`, `Ended`) with peer address, identity, protocol, destination, resolved IP, byte counts, duration, and end reason.
- Forwards allowed connections through an upstream HTTP (`http://`, `http+unix://`, and on Linux `http+vsock://`) or SOCKS 5 (`socks5h://`, `socks5://`, plus `+unix://` and Linux `+vsock://`) proxy with optional credentials when configured.
- Supports atomic live replacement of `allow` and `deny` rules without interrupting active connections, single-connection eviction (`close`), graceful `drain(timeout)`, and immediate stop on `Drop` or `Handle::stop`.
- Ships as a minimal default Rust library (depending solely on `wire`), with optional `--features serde` and `--features command` (`gate` CLI powered by `x-tangent-lab-clic`).

What `gate` does not do:

- Terminate TLS or inspect payloads beyond the head of a plain-HTTP page request.
- Carry UDP, or traffic of a program that does not speak HTTP proxy or SOCKS 5.
- Check resolved IPs when delegating remote DNS to an `http://` or `socks5h://` upstream proxy (`socks5://` resolves locally and applies `Policy::check_resolved`, `deny`, and local-address checks before tunneling).
- Support SOCKS `BIND` / `UDP ASSOCIATE`, GSSAPI / custom SOCKS auth methods beyond no-auth (`0x00`) and RFC 1929 username/password (`0x02`), or SOCKS 4.
- Assume anything about its caller: where the listening socket lives and who connects to it is the caller's business.

---

## Protocol & Proxy Rules

### Socket, concurrency, and connection numbering

- The caller gives `gate` a listening stream socket (`TcpListener`, `UnixListener`, or on Linux `vsock::VsockListener`). The library opens no listening sockets itself.
- Connections are numbered monotonically from `1` per served listener in accept order.
- At most `max_connections` connections are active simultaneously per listener; excess clients wait in the OS listen backlog until a slot frees.
- A connection counts against `max_connections` from accept until it ends (during request reading, dialing, and byte copying).

### Protocol detection and `request_limit`

- The first byte determines the protocol: `0x05` is SOCKS 5; anything else is HTTP.
- Bytes are read through a transport-agnostic `Buffered` reader (no `peek()`), handing any trailing bytes read past the request head to `wire::Connection::prepend` so pipelined data is never lost on TCP, Unix, or `AF_VSOCK`.
- A client has `request_limit` (default `10s`) counted from accept to send its entire request (including SOCKS 5 negotiation and optional authentication). A slow-drip client that sends one byte at a time is still refused once `request_limit` expires.
- A client that sends nothing before `request_limit` expires is answered as HTTP (`400 Bad Request`).
- Once the request is read, `request_limit` no longer applies.

### HTTP requests

- A request head ends at `\r\n\r\n` and must be at most `8192` bytes total including the terminating empty line.
- A request is valid UTF-8 text. Its request line is `<method> <target> <version>` separated by single ASCII spaces, where `<method>` is an HTTP token and `<version>` is `HTTP/1.0` or `HTTP/1.1`.
- Each header line is separated by `\r\n`, contains no bare `\r` or `\n`, and starts with a valid HTTP token name followed by `:` (or space/tab obs-fold continuing a preceding header, never as the first header line).
- Anything else (non-UTF-8, bare CR/LF, missing/extra spaces, invalid method or header name, leading continuation line, unsupported version) is refused as `Refusal::Unreadable` (`400 Bad Request`).
- Method `CONNECT` selects tunnel mode; any other method selects plain-HTTP page forwarding.

### HTTP `CONNECT`

- Target must be `<host>:<port>` with digits-only port in `1..=65535`.
- `<host>` is a domain name, canonical IPv4 address, or bracketed IPv6 address.
- Domain names contain only ASCII letters, digits, `-`, `.`, and `_`, have no empty labels, are non-empty and at most `253` bytes, drop a single trailing `.`, and fold to ASCII lowercase. Non-canonical numeric IPv4 notations (`127.1`, `0177.0.0.1`, `0x7f000001`, `2130706433`) are rejected as `Refusal::Unreadable`.
- IPv6 addresses normalize to canonical RFC 5952 form (`[2001:DB8:0:0::7]:80` -> `2001:db8::7`).
- Once the outbound connection is established, `gate` writes `HTTP/1.1 200 Connection established\r\n\r\n` and hands both streams to `wire`.

### Plain-HTTP page requests

- Target must begin with `http://` (ASCII case-insensitive), followed by a valid `<host>` with optional `:<port>` (defaulting to port `80`), optionally followed by `/` or `?`.
- Targets with userinfo (`http://user@example.com/`), empty host, invalid host/port, or ASCII control/whitespace bytes in the path are `Refusal::Unreadable`.
- Targets with another form (origin-form `/`, `https://...`, bare `host:port`, `OPTIONS *`) are refused as `Refusal::NotATunnel` (`405 Method Not Allowed`, `Allow: CONNECT`).
- When allowed and forwarded directly (or over a SOCKS 5 upstream), `gate` rewrites the head into origin form:
  - Request line: `<method> <origin-path> <version>` (empty path becomes `/`; bare `?query` becomes `/?query`).
  - `Host: <authority>` derived strictly from the validated URL target (ignoring any client-supplied `Host` header).
  - Client headers preserved in order, stripping `host`, `connection`, `keep-alive`, `proxy-connection`, `proxy-authorization`, and any header names nominated by `Connection` (plus their continuation lines).
  - Final `Connection: close\r\n\r\n`.
- One plain-HTTP request is carried per connection; any request body (e.g. `POST`) flows through `wire` immediately after the rewritten head.
- If writing the head to the destination fails, `gate` refuses the client with `Refusal::Unreachable` (`502 Bad Gateway`).

### SOCKS 5 (RFC 1928 & RFC 1929)

- Speaks SOCKS version `5` (`CONNECT` command `0x01` only; `BIND`/`UDP ASSOCIATE` are refused with `Refusal::NotATunnel`, reply code `0x07`).
- Without an `Authenticator`, requires method `0x00`, replying `[5, 0]`, or `[5, 0xff]` and closing immediately (RFC 1928 §3).
- With an `Authenticator`, requires method `0x02` (RFC 1929 username/password): clients not offering `0x02` receive `[5, 0xff]` and close with `Refusal::AuthRequired`; clients offering `0x02` send credentials within `request_limit` and receive `[1, 0]` (attaching `identity`) or `[1, 1]` and immediate close with `Refusal::AuthRequired`.
- Supports IPv4 (`ATYP=1`), domain name (`ATYP=3`, validated and normalized identically to HTTP hostnames), and IPv6 (`ATYP=4`). Rejects port `0`, invalid names, unknown `ATYP`, or bad version as `Refusal::Unreadable`.
- Replies are 10 bytes (`[5, reply, 0, 1, 0, 0, 0, 0, 0, 0]`).

### Destinations, port specs, rules, and upstream proxies

- `Destination`: validated concrete host (domain name or canonical IP) and non-zero port `1..=65535` (`NotADestination`).
- `PortSpec`: single port (`443`), inclusive range (`8000-8999`, rejecting `0` or `start > end`, canonicalizing `p-p` to `p`), or wildcard `*` (`PortSpec::ANY`, `EVERY_PORT = 0`) (`NotAPortSpec`).
- `Rule`: validated `Target` (`Any` `*`, `Name` `example.com`, `Subdomain` `*.example.com`, `Ip`, or masked `Cidr` with IPv4-mapped IPv6 canonicalized to IPv4) and `PortSpec` (`NotARule`).
- `Upstream`: `[http|socks5h|socks5][+unix|+vsock]://[user:pass@]<target>` (or bare `host:port` for HTTP TCP), rejecting wildcards and port `0` (`NotAnUpstream`). `+vsock://` is supported on Linux only. `Credentials` redact passwords in `Debug` output and reject empty usernames, `:` in usernames, or CR/LF (`InvalidCredentials`).

### Rule evaluation, authentication, custom policy, and local addresses

- `RuleSet` compiles `allow` and `deny` rules into O(1) hash indexes for exact names, dot-walked subdomains, and exact IPs, plus CIDR/wildcard lists.
- **`deny` always overrides `allow`**, evaluated both on the requested destination and on every resolved IP address (for direct connections and `socks5://` upstreams).
- In `allow`, `*` matches every domain name and every non-local IP address, never local addresses; explicit IP and CIDR `allow` rules match local addresses they cover. In `deny`, `*` matches every host including local addresses.
- **Local / private addresses (`is_local`):**
  - IPv4: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, `0.0.0.0/8`, `224.0.0.0/4`, `255.255.255.255`.
  - IPv6: `::1`, `::`, `fc00::/7`, `fe80::/10`, `ff00::/8`, and IPv4-mapped forms (`::ffff:0:0/96`) checked by their mapped IPv4 address.
- Direct connections resolve names on the proxy side, filter addresses through `Policy::check_resolved` (if installed) or `RuleSet` + `is_local`, and dial the checked `SocketAddr` directly (preventing DNS-rebinding TOCTOU). If all resolved addresses are denied -> `Refusal::Denied`; if all are unpermitted local addresses -> `Refusal::Local`. Each candidate address gets `connect_limit` (default `10s`).
- With `Server::authenticator` / `Server::authenticator_fn`:
  - HTTP requires a single unambiguous `Proxy-Authorization: Basic <base64>` header (always stripped from forwarded plain-HTTP requests; missing/rejected -> `407 Proxy Authentication Required` with `Proxy-Authenticate: Basic realm="gate"`).
  - SOCKS 5 requires RFC 1929 authentication (`0x02`).
- With `Server::policy` / `Server::decide` / `serve_with`: `Policy::decide(&Request)` returns `Allow`, `AllowWith(Overrides)` (overriding `idle_limit`, `max_duration`, `max_bytes`, `keepalive`, `source`, or `through`), `Refuse(Refusal)`, or `Defer`. `Policy::check_resolved(&Request, IpAddr)` returns `None` (built-in checks), `Some(true)` (explicitly allow), or `Some(false)` (veto with `Refusal::Denied`).
- With `Server::dialer`: custom `Dialer` receives `DialContext` (exposing `check_address` and `is_stopping`) and returns `Dialed` with any `Outbound` (`Tcp`, `Unix`, or on Linux `Vsock`), optional `resolved` IP, and optional `prepend_to_client` bytes.

### Upstream proxy chaining (`through`)

- Policy and rules run first; refused connections never touch the upstream proxy.
- Upstream handshakes run via `Buffered` over TCP, Unix, or (on Linux) `AF_VSOCK`, passing trailing bytes read past the upstream reply to `wire::Connection::prepend_to_client` so server-first banners are preserved.
- `http` upstreams send `CONNECT` (with optional Basic `Proxy-Authorization`) for tunnel requests and require an `HTTP/1.0` or `HTTP/1.1` `2xx` status line; plain-HTTP page requests forward in proxy form (injecting Basic `Proxy-Authorization` if configured).
- `socks5h` upstreams delegate domain names remotely (`ATYP=3`) and write plain-HTTP heads in origin form over the tunnel.
- `socks5` upstreams resolve names locally first, apply `Policy::check_resolved`, `deny`, and `is_local`, and tunnel to the checked IP (`ATYP=1`/`4`).

### Refusal mapping

| Condition | `Refusal` | HTTP Response | SOCKS 5 Reply | Text Line |
| --- | --- | --- | --- | --- |
| Malformed, oversized, or timed-out request | `Unreadable` | `400 Bad Request` | `1` | `unreadable request` |
| Missing or rejected authentication | `AuthRequired` | `407 Proxy Authentication Required` (`Proxy-Authenticate: Basic realm="gate"`) | `[5, 0xff]` / `[1, 1]` (`2` if policy-refused) | `authentication required` |
| Non-proxy HTTP target or non-CONNECT SOCKS cmd | `NotATunnel` | `405 Method Not Allowed` (`Allow: CONNECT`) | `7` | `not a request for a destination` |
| Destination not on allow list | `NotListed` | `403 Forbidden` | `2` | `not listed` |
| Explicitly denied by `deny` or `Policy` | `Denied` | `403 Forbidden` | `2` | `denied` |
| All resolved addresses are unpermitted local IPs | `Local` | `403 Forbidden` | `2` | `local address not listed` |
| Dial, lookup, or upstream failure | `Unreachable(io::Error)` | `502 Bad Gateway` | `4` | `unreachable: <error>` |

All HTTP refusal responses include `Content-Length: 0` and close the client connection.

### Copying, limits, reporting, live reload, and shutdown

- Once allowed, `wire` copies bytes both ways on its event loop (`epoll` + `splice(2)` on Linux, `kqueue` on macOS) honoring half-close, `idle_limit`, `max_duration`, `max_bytes`, `keepalive`, and outbound `source` IP.
- Allowed connections emit `Event::Allowed { resolved }` followed by `Event::Ended { sent, received, duration, reason }` (bytes exclude request/handshake heads). Refused connections emit `Event::Refused(Refusal)`.
- Callback panics in `on_report` are caught; panics in decision hooks (`Authenticator`, `Policy`, `Dialer`) are caught by `wire`'s worker pool, freeing the connection slot and notifying `Server::on_server_event` with `ServerEvent::DecisionPanicked`.
- Live rule updates (`allow`, `deny`, `rules`) swap an `Arc<RuleSet>` atomically; active connections continue uninterrupted.
- `Gate::drain(timeout)` stops accepting immediately, waits up to `timeout` (or indefinitely for `None`) for active connections to finish, force-closes stragglers on expiry, flushes all final reports, and returns final `Stats`. `Handle::stop()` stops a running gate or escalates an in-progress `drain` immediately. Dropping `Gate` stops immediately and flushes all final reports before returning.

---

## Library API & Cargo Features

Crate `x-tangent-lab-gate` (library name `gate`, optional binary `gate`):

- **`default = []`:** library only, depending solely on `x-tangent-lab-wire`.
- **`serde`:** adds `Serialize`/`Deserialize` for `Proxy`, `Rule`, `Destination`, `Upstream`, `UpstreamScheme`, `Protocol`, `Report`, `Event`, and `Refusal` (with `deny_unknown_fields` on `Proxy`, duration strings via built-in `duration.rs`, keepalive shorthand or full table, kebab-case `EndReason`, and string round-trip for `io::Error`).
- **`command`:** builds the `gate` binary powered by `x-tangent-lab-clic`, `libc`, and `rustix` (zero `serde`).

See [`reference/cli-and-control.md`](reference/cli-and-control.md) for the normative `gate` command specification.

---

## Platform Support & Limits

- **Supported platforms:** Linux (`epoll`, `splice`, `eventfd`, `signalfd`, `SO_REUSEPORT`, `AF_VSOCK`) and macOS (`kqueue`, non-blocking `CLOEXEC` self-pipes, `SO_REUSEPORT`; `AF_VSOCK` is Linux-only behind `#[cfg(target_os = "linux")]`).
- **Limits:** HTTP request and upstream `CONNECT` response heads are capped at `8192` bytes; domain names are at most `253` bytes; plain-HTTP connections carry one request; hostname-only allowlists cannot defend against domain fronting inside TLS because `gate` does not terminate TLS.

---

## Repository Layout

- `Cargo.toml`: virtual workspace (`members = ["crates/gate"]`), shared metadata (`0.1.0`, `MIT OR Apache-2.0`), and single-source dependency versions.
- `crates/gate/Cargo.toml`: `x-tangent-lab-gate` crate (`[lib] name = "gate"`, `[[bin]] name = "gate"` behind `command`, features `default = []`, `serde`, `command`).
- `crates/gate/src/`: `lib.rs`, `text.rs`, `allow.rs`, `http.rs`, `socks.rs`, `proxy.rs`, `duration.rs`, `read.rs`, `write.rs`, `main.rs`, `output.rs`, `control.rs`.
- `crates/gate/tests/`: `gate.rs`, `command.rs`, `data.rs`, `stress.rs`, `bench.rs`, `support/mod.rs`, `trial/mod.rs`.
- `docs/`: `README.md`, `spec.md`, `guide.md`, `architecture.svg`, `reference/cli-and-control.md`, `adr/0001..0004`.
- `ci.cimple`, `deny.toml`, `scripts/build_llms_full.py`, `llms.txt`, `llms-full.txt`, `.github/`.
