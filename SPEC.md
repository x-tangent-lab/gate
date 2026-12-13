# gate

Connect each connection accepted on a socket to its destination, or refuse it, and copy the bytes both ways. It serves the socket as a proxy that lets a connection through when its host and port are on the caller's list.

This describes the crate on 13 December 2026.

## Scope

What it does:

- Serves a listening stream socket that it is given as a proxy (TCP, Unix domain socket, or Linux `AF_VSOCK`), in whatever network that socket lives.
- Serves three kinds of client on that one socket: one that asks to connect with `CONNECT host:port`, one that asks for a page over plain HTTP by the address of the page, and one that speaks SOCKS 5.
- Optionally authenticates proxy clients via `Authenticator` (HTTP Basic `407 Proxy Authentication Required` and SOCKS 5 RFC 1929 username/password), propagating `identity` to `Request` and `Report`.
- Lets a connection through when permitted by its O(1)-indexed `allow`/`deny` `RuleSet` (including inclusive port ranges `start-end`) or a caller's `Policy` (with per-connection `Overrides` for limits, `source`, and `through`, plus optional `check_resolved`), and refuses everything else.
- Looks names up on its own side (or via a caller-supplied `Dialer` returning any `wire::Stream`: TCP, Unix, or `AF_VSOCK`), so the client needs no name service.
- Reaches an address on this machine or on a private network only when an explicit IP or CIDR `allow` rule matches it (or when a custom `Policy` explicitly allows that requested IP or resolved IP).
- Copies the bytes both ways as they are.
- Tells the caller what happens to each connection, including peer address, authenticated identity, protocol, resolved IP, byte counts, duration, and end reason.
- Goes out through another HTTP or SOCKS 5 proxy over TCP, Unix domain socket, or Linux `AF_VSOCK` (with optional authentication) when told of one.
- Takes new `allow` / `deny` rules while it serves.
- Stops when the caller drops it.
- Is a library, and a root command configured via `clic` 2.1 (`.toml`/`.json` files, `GATE_*` env vars, and CLI flags/key=value overrides).

It is built on the `wire` crate, which serves the socket and copies the bytes. The gate adds what a proxy is: it reads the request, decides with the list, connects, answers and reports.

What it does not do:

- Read what a connection carries, beyond the head of a request for a page. Encryption stays between the client and its destination.
- Carry UDP, or the traffic of a program that does not use a proxy.
- Check which address a name leads to when it goes out through an `http://` or `socks5h://` upstream proxy, which is the one that looks the name up (`socks5://` resolves locally and checks local-address and `deny` rules first).
- Support SOCKS `BIND` / `UDP ASSOCIATE`, GSSAPI / custom SOCKS auth methods beyond no-auth and RFC 1929 username/password, or speak an earlier version of SOCKS.

What it must not know:

- Anything of its caller. A caller gives it a listening socket and a list. Where the socket lives and who connects to it is the caller's business.

## Rules

### The socket and its connections

- The caller gives the gate a listening stream socket (`TcpListener`, `UnixListener`, or `vsock::VsockListener`). The gate opens none itself.
- Built on `wire` `v1.1.1`, the gate serves the socket on an `epoll` + `splice(2)` loop with cached decision workers for request parsing and dialing.
- It numbers the connections from 1, in the order it accepted them.
- It serves no more connections at the same time than `max_connections`. A client that comes while that many are open waits until one of them has ended.
- A connection counts from the moment it is accepted until it ends: while its request is read, while its destination is opened, and while its bytes are copied.

### What a client sends first

- The first byte of a connection tells what the client speaks: a byte of 5 is SOCKS 5, and anything else is HTTP. The gate reads into a buffer and hands any trailing bytes read past the request to `wire`'s `prepend` so nothing is lost on any transport (TCP, Unix, or vsock).
- A client has `request_limit` to send its whole request, counted from the moment the gate takes the connection. A client that sends one byte at a time, each in time, is still refused when the whole has not come in time.
- A client that sends nothing in time is answered as a client of HTTP.
- The gate takes nothing from the connection after the request. What the client sends right after its request, even in the same piece, goes to the destination.
- Once the request is read, `request_limit` no longer holds.
- A program goes through the gate when its environment names it, as in `HTTPS_PROXY=http://127.0.0.1:3128`, or `ALL_PROXY=socks5h://127.0.0.1:3128` for one that speaks SOCKS. With the `h`, the program leaves names to the gate, which is what a list of names needs.

### A request of HTTP

- A request ends with an empty line. The gate reads up to that line and no further.
- The gate gives a request up once 8192 bytes have come without that end (a whole request including its final empty line is at most 8192 bytes).
- A request is text. Its first line is a method (an HTTP token), a target and a version, with one space between them. The version is `HTTP/1.0` or `HTTP/1.1`.
- Each header line is separated by `\r\n`, holds no bare `\r` or `\n`, and starts with a valid HTTP token name followed by `:`, or with a space or tab continuing a preceding header (never as the first header line).
- A request that is not so cannot be read: bytes that are not text, bare `\r` or `\n`, a first line that is not three words or has two spaces together, an invalid method or header name, a leading continuation line, or another version.
- The method `CONNECT` makes it a request to connect. Any other method makes it a request for a page.

### A request to connect

- The target of a request to connect is a host, a colon and a port, as in `CONNECT example.com:443 HTTP/1.1`. This is what a program sends when `HTTPS_PROXY` names the proxy.
- The port is written with digits only, and is from 1 to 65535.
- The host is a name, an IPv4 address, or an IPv6 address between brackets.
- A name is made of the letters of ASCII, digits, `-`, `.` and `_`, with no empty labels. It is not empty and has at most 253 characters. The gate drops a final dot and puts the name in lower case. Non-canonical numeric IPv4 notations (such as `127.1`, `0177.0.0.1`, `0x7f000001`, or `2130706433`) are refused as unreadable.
- An IPv6 address is put in its usual form: `[2001:DB8:0:0::7]:80` asks for the address `2001:db8::7`.
- A target that is none of this cannot be read:
  - one with no host or no port;
  - a port that is 0, above 65535, signed or not a number;
  - a host with a `/` or a `@` in it;
  - an IPv6 address without its brackets;
  - brackets around a name.
- The headers of a request to connect change nothing.
- Once the way to the destination is open, the gate answers `HTTP/1.1 200 Connection established` and an empty line. Then it copies the bytes.

### A request for a page

- The target of a request for a page is the address of the page, which starts with `http://`, in capitals or not, as in `GET http://example.com/ HTTP/1.1`. This is what a program sends when `HTTP_PROXY` names the proxy.
- The host of the address is what stands before the first `/` or `?`. It is read as the host of a request to connect is, with a port or without one. A page with no port is on port 80.
- An address with no host, or with a user before its host as in `http://user@example.com/`, cannot be read.
- A request with any other target names no destination, and is refused for that:
  - a path alone, as in `GET / HTTP/1.1`;
  - an address that is not over plain HTTP, as in `GET https://example.com/ HTTP/1.1`;
  - a host and a port alone;
  - `OPTIONS * HTTP/1.1`.
- The gate passes the request on to the destination before anything else, as the server of the page takes it:
  - The first line has the method and the version that the client wrote, and the path in the place of the address. A page with no path has the path `/`. A `?` that follows the host directly comes after that `/`.
  - A `Host` header comes next. It holds the host that the address names, as the address writes it, with its port when it has one. What the client wrote for one is dropped, so that a request cannot be for another site than the one that was let through.
  - The client's headers follow in their order, without the ones that were for the proxy: `host`, `connection`, `keep-alive`, `proxy-connection`, `proxy-authorization`, and any header nominated by `Connection`, in capitals or not. A line that starts with a space or a tab goes on with the header before it, and is kept or dropped with it.
  - A path with ASCII control characters or whitespace cannot be read.
  - `Connection: close` comes last, then the empty line.
- That server answers the client itself, and closes: a connection carries one such request.
- What follows the head of the request, such as the body of a `POST`, is copied to the destination with the bytes of the connection.
- The gate writes no answer of its own to a request for a page that went on. It answers one that it refuses. One that it cannot write to the destination is refused as not reachable.

### A client of SOCKS 5

- The gate speaks version 5 of SOCKS (RFC 1928), plus optional username/password authentication (RFC 1929) when an `Authenticator` is installed.
- Without an `Authenticator`, the gate requires method `0x00` (no authentication), answers `[5, 0]`, or answers `[5, 0xff]` and closes immediately (RFC 1928 §3).
- With an `Authenticator`, the gate requires method `0x02` (RFC 1929 username/password): clients that do not offer `0x02` receive `[5, 0xff]` and close with `Refusal::AuthRequired`; clients offering `0x02` send RFC 1929 credentials within `request_limit` and receive `[1, 0]` on acceptance (attaching `identity`) or `[1, 1]` and immediate close with `Refusal::AuthRequired` on rejection.
- The request names its destination by an IPv4 address, by an IPv6 address, or by a name. A name is read as one of HTTP is: the same characters, at most 253 of them, put in lower case.
- Of what a client can ask for, the gate does one thing: connect. A request for anything else, such as to listen for a connection, is refused as one that names no destination.
- A request with another version, another kind of address, a name that is not one, or the port 0 cannot be read.
- The offer, optional authentication, and the request together come within `request_limit`.
- The destination is judged by the same list and policy as one of HTTP.
- An answer to a request is ten bytes: the version, the reply, and an address and a port that are left empty. They stand for the address the gate connected from, which no client needs.

### Destinations, rules, and upstream proxies as text

- A concrete `Destination` is a validated host (domain name, IPv4, or bracketed IPv6) and a port from 1 to 65535 (`example.com:443`, `[2001:db8::7]:443`). Wildcards and port `0` are rejected (`NotADestination`).
- A `PortSpec` is a single port (`443`), an inclusive range (`8000-8999`, rejecting `0` or `start > end`, canonicalizing `p-p` to `p`), or `*` (`PortSpec::ANY`; `EVERY_PORT = 0` converts to `PortSpec::ANY`).
- A `Rule` in `allow` or `deny` is a validated target (`example.com`, `*.example.com`, `192.0.2.7`, `[2001:db8::7]`, `10.0.0.0/8`, `[fc00::/7]`, or `*`) and a `PortSpec`. Malformed patterns (`*example.com`, `*.`, `*.0.0.1`, paths, invalid CIDRs, inverted/zero port ranges) are rejected at parse time (`NotARule`).
- An `Upstream` (`through`) is `[http|socks5h|socks5][+unix|+vsock]://[user:pass@]<target>` targeting a concrete TCP `Destination`, a Unix socket path (starting with `/`, `./`, or `../`), or a concrete Linux `AF_VSOCK` `<cid>:<port>` (rejecting wildcards and port `0` with `NotAnUpstream`). `Credentials` redact their password in `Debug` output.

### Rules, custom policy, authentication, and custom dialers

- A gate has a compiled, O(1)-indexed `RuleSet` (`allow`/`deny` with deny precedence, hash-indexed on exact names, dot-walked subdomains, and exact IPs). `RuleSet`, `Verdict`, and `is_local` are public for reuse inside custom `Policy` implementations.
- `deny` always wins over `allow`, checked both on the requested destination and on resolved IPs (for direct connections and `socks5://` upstreams).
- In `allow`, `*` matches every domain name and every non-local IP address, never local addresses; explicit IP and CIDR entries match local addresses they cover. In `deny`, `*` matches every host including local addresses.
- With `Server::authenticator` / `Server::authenticator_fn`, HTTP clients must supply a single valid `Proxy-Authorization: Basic <base64>` header (always stripped before forwarding plain HTTP; missing/invalid yields `407 Proxy Authentication Required` with `Proxy-Authenticate: Basic realm="gate"`), and SOCKS 5 clients must complete RFC 1929 authentication. Accepted `identity` values are attached to `Request` and `Report`.
- With `Server::policy` (or `Server::decide` / `serve_with`), a caller provides a `Policy` receiving `Request` (`connection`, `peer`, `identity`, `protocol`, `destination`) returning `Decision::Allow`, `Decision::AllowWith(Overrides)` (including per-connection `source` and `through` overrides), `Decision::Refuse(Refusal)`, or `Decision::Defer`. `Policy::check_resolved` optionally inspects, allows (`Some(true)`), or vetoes (`Some(false)` -> `Refusal::Denied`) each resolved IP before dialing.
- With `Server::dialer`, a caller can replace `DirectDialer` with a custom `Dialer` receiving `DialContext` (including `check_address` and `is_stopping`) and returning `Dialed` with any `Outbound` (`Tcp`, `Unix`, or `Vsock`) plus optional `resolved` IP and `prepend_to_client` bytes.

### Local addresses

- An address is local when it is on this machine or on a network that is not the public one:
  - Over IPv4: the loopback (127.0.0.0/8), the private ranges (10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16), the shared range (100.64.0.0/10), the link-local range (169.254.0.0/16), 0.0.0.0/8, multicast (224.0.0.0/4) and broadcast (255.255.255.255).
  - Over IPv6: the loopback (::1), the unspecified address (::), and the unique local (fc00::/7), link-local (fe80::/10) and multicast (ff00::/8) ranges.
- A local address is reached only when the list holds that address itself, with a port that stands for the one asked for. This holds whether the client asked for the address or for a name that leads to it.
- A client that asks for a local address that the list does not hold is refused as not listed, also when the list holds `*`.
- A client that asks for a name on the list is let through to the addresses that the name leads to, but the local ones that the list does not hold. When none is left, it is refused, and the reason says that the address is local.
- A listed name can then not be pointed at a service that only this machine or its network should reach.
- The gate connects to the address that it just checked, so the name cannot lead somewhere else in between.

### Reaching a destination

- The gate looks a name up itself. A name that cannot be looked up is not reachable.
- It tries the addresses in the order that the lookup gives them, and keeps the first that accepts the connection.
- Each address has `connect_limit` to accept.
- When none accepts, the destination is not reachable, and the refusal holds the error of the last address tried.

### Going out through another proxy

- With `through` (`Upstream`), the gate connects to no destination itself. It forwards allowed connections through an upstream HTTP (`http://`, `http+unix://`, `http+vsock://`, or bare `host:port`) or SOCKS 5 (`socks5h://`, `socks5://`, plus `+unix://` and `+vsock://`) proxy, with optional username/password authentication (HTTP Basic `Proxy-Authorization` or SOCKS 5 RFC 1929).
- Policy and rules decide first. Refused requests never reach the upstream proxy.
- Upstream handshakes run through `Buffered` over TCP, Unix, and `AF_VSOCK`, handing any trailing bytes read past the upstream reply (such as a server-first banner) to `wire::Connection::prepend_to_client` so nothing is lost on any transport.
- For HTTP upstreams: `CONNECT` requests (from HTTP `CONNECT` or SOCKS 5 clients) send `CONNECT` (plus Basic `Proxy-Authorization` if configured) and require an `HTTP/1.0` or `HTTP/1.1` `2xx` status line. Plain-HTTP page requests go on in proxy form (with Basic `Proxy-Authorization` injected if configured).
- For `socks5h` upstreams: opens a SOCKS 5 `CONNECT` tunnel passing domain names remotely (ATYP=3); plain-HTTP page requests are then written in origin form over the tunnel.
- For `socks5` upstreams: resolves names locally first (applying post-DNS `Policy::check_resolved`, `deny`, and local-address checks) and opens a SOCKS 5 `CONNECT` tunnel to the checked IP address (ATYP=1/4).

### What a client is told

| What happened | The `Refusal` | Answer of HTTP | Reply of SOCKS | In a line |
|---|---|---|---|---|
| The request cannot be read, or does not come in time | `Unreadable` | `HTTP/1.1 400 Bad Request` | 1 | `unreadable request` |
| Client authentication is missing or rejected | `AuthRequired` | `HTTP/1.1 407 Proxy Authentication Required`, with `Proxy-Authenticate: Basic realm="gate"` | `[5, 0xff]` / `[1, 1]` (or 2 if policy-refused) | `authentication required` |
| The request names no destination | `NotATunnel` | `HTTP/1.1 405 Method Not Allowed`, with `Allow: CONNECT` | 7 | `not a request for a destination` |
| The destination is not on the allow list | `NotListed` | `HTTP/1.1 403 Forbidden` | 2 | `not listed` |
| The destination is explicitly denied by `deny` or custom policy | `Denied` | `HTTP/1.1 403 Forbidden` | 2 | `denied` |
| The destination is on the list, and every address it leads to is local and not explicitly allowed | `Local` | `HTTP/1.1 403 Forbidden` | 2 | `local address not listed` |
| The destination cannot be reached | `Unreachable`, with the error | `HTTP/1.1 502 Bad Gateway` | 4 | `unreachable: ` and the error |

- A connection that is let through gets the reply 0 of SOCKS, or the 200 of a request to connect.
- Each answer of HTTP to a refusal says `Content-Length: 0`.
- The gate closes a connection that it refuses.
- A client that has left gets no answer. Its refusal is reported all the same.

### Copying the bytes

- Once a connection is let through, `wire` copies bytes both ways on its `epoll` loop using Linux `splice(2)` as they come.
- A side that has finished sending ends that way only: the other side is told, and may still send.
- The connection ends when both sides have finished sending, or when one of them breaks.
- With `idle_limit`, it also ends once neither side has sent anything for that long, both ways together. Without `idle_limit`, a connection may be quiet for as long as it likes.
- With `max_duration`, it ends once that lifetime has elapsed even while traffic continues to flow.
- With `max_bytes`, cumulative bytes across both directions are capped at that limit.
- With `keepalive`, TCP keepalive probing (`SO_KEEPALIVE`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`) is enabled on joined TCP ends.
- With `source`, outbound TCP connections are bound to that local IP address.
- `idle_limit`, `max_duration`, `max_bytes`, and `keepalive` hold from the moment the connection is let through. Before that, `request_limit` and `connect_limit` do.

### Reports

- The gate tells the caller three things of a connection: it was let through, it was refused and why, it ended and how many bytes it carried each way.
- A report holds the connection number, optional peer address, optional protocol (`HttpConnect`, `Http`, `Socks5`), optional concrete destination, and what happened (`Allowed { resolved }`, `Refused(Refusal)`, or `Ended { sent, received, duration, reason }` where `reason` is `wire::EndReason`).
- The destination is as the gate read it: a name in lower case, an address in its usual form. There is none when the request could not be read, or named no destination.
- A connection that is let through has two reports: one when the way is open, and one when it ends. A connection that is refused has one.
- The bytes are counted from the moment the connection is let through: `sent` from the client to the destination, and `received` from the destination to the client. The request, the answer of the gate, and the head of a request for a page are not counted.
- The function of the caller is called from the threads of the gate. Two calls may run at the same time, and the reports of two connections come in any order. A connection waits while the function runs for it. Panics in the report callback are caught so a buggy reporter cannot abort connection handoff or terminate the `epoll` loop; panics in decision hooks are caught by `wire`'s worker pool, freeing the slot and notifying `Server::on_server_event` with `ServerEvent::DecisionPanicked`.
- A report is written as one line, whose parts have one space between them:

| What happened | The line |
|---|---|
| Let through | The number, `allowed`, the destination |
| Refused | The number, `refused`, the destination, why |
| Ended | The number, `ended`, the destination, `sent`, the bytes from the client, `received`, the bytes from the destination |

- In a line, a `-` stands for the destination when there is none. Why a connection was refused is the text in the last column of the table of refusals.

### A new list

- The caller can replace the list while the gate serves.
- A connection is judged by the list as it is when the gate takes the connection, before its request is read.
- A connection that was let through before goes on, whatever the new list says of its destination.
- Nothing else of a proxy changes while it serves.

### Stopping

- The gate stops immediately when the caller drops it: the listening socket closes, every connection ends, and workers dialing multiple addresses abort before trying remaining addresses.
- With `drain(timeout)`, the gate stops accepting new connections immediately, lets active connections finish up to `timeout` (or indefinitely when `None`), force-closes stragglers once `timeout` elapses, flushes all final reports, and returns the final `Stats`.
- The last reports are made before `drop` or `drain` returns.
- A client that has not sent its request yet is closed at once: stopping does not wait for `request_limit`.
- A connection currently blocked inside a single `connect_timeout` ends within `connect_limit`.

### A proxy and its reports as data

- With the feature `serde`, a `Proxy` is read from any format that `serde` knows, and written to it in the form it is read from.
- Its keys have the names of its fields. A key that is none of them is an error.
- `allow` must be there. Each other key may be left out. The table of the command's description says what then stands for it.
- A destination is its text, in the list and in `through`.
- A limit of time is a text that `humantime-serde` reads, such as `"10s"`.
- A report is read and written too: the number of the connection, its destination if it has one, and what happened. What happened, and why a connection was refused, have their names in lower case with a hyphen between the words.
- The error of a destination that could not be reached is written as what it says. One that is read back says the same, and has no kind.

## The library

- Configure and serve any supported listening socket (`TcpListener`, `UnixListener`, or `vsock::VsockListener`) as a proxy via `Server::new(proxy)` (`.decide(...)`, `.on_report(...)`, `.on_server_event(...)`, `.serve(listener)`), or via the convenience functions `serve` and `serve_with`.
- Describe the proxy with a `#[non_exhaustive]` `Proxy` (built with `Proxy::new()` / `Proxy::default()` and fluent builder methods): `allow`, `deny`, `request_limit`, `connect_limit`, `max_connections`, `idle_limit`, `max_duration`, `max_bytes`, `keepalive`, `source`, and `through`.
- Construct validated value types through constructors (or `FromStr`), with private fields and getters:
  - `Destination::new(host, port)` / `TryFrom<SocketAddr>` (`.host()`, `.port()`, error `NotADestination`);
  - `Rule::any`, `Rule::name`, `Rule::subdomain`, `Rule::ip`, `Rule::cidr`, `Rule::from(Destination)` (`.target()`, `.port()`, error `NotARule`, `EVERY_PORT = 0`);
  - `Credentials::new(username, password)` (`.username()`, `.password()`, redacted `Debug`, error `InvalidCredentials`);
  - `Upstream::http`, `Upstream::socks5`, `Upstream::socks5h`, `.with_credentials(creds)` (`.scheme()`, `.destination()`, `.credentials()`, error `NotAnUpstream`).
- Control a running or draining `Gate` directly or from any thread via `Gate::handle() -> Handle`: `allow`, `deny`, `rules`, `current_rules`, `stats`, `close(connection)`, and `Handle::stop()` (which stops a running gate or escalates an in-progress `Gate::drain` immediately without blocking).
- Gracefully drain and stop a `Gate` with `drain(timeout)`, or stop immediately by dropping it.
- Observe per-connection lifecycle events (`#[non_exhaustive]` `Report`, `Event`, `Refusal`, re-exported `EndReason`) and non-fatal operational events (`#[non_exhaustive]` `ServerEvent`: `AcceptError`, `WorkerSpawnFailed`, `DecisionPanicked`).
- Apply per-connection transport overrides with `#[non_exhaustive]` `Overrides::new()` (`.idle_limit`, `.max_duration`, `.max_bytes`, `.keepalive`) returned in `Decision::AllowWith`.

The features in `Cargo.toml`:

- `default = []`: library only, depending on `wire` alone.
- `serde`: `Proxy`, `Rule`, `Destination`, `Upstream`, and `Report` (including `EndReason`) can be read from and written to any `serde` format. Brings in `serde` and `humantime-serde`.
- `command`: the `gate` root command. Brings in `clic` 2.1, `humantime`, `libc`, and `rustix`, with no `serde` dependency.

## The command

Root command driven by `clic` 2.1 (`#[derive(Clic)]`, `overrides = "both"`).

**Global options**

- `-q`, `--quiet`: suppress normal stdout event lines (`clic::Verbosity`).
- `--format text|json`: plain-text lines (default) or NDJSON event objects (`clic::Format`), emitted over a dedicated non-blocking writer thread (`src/output.rs`, 4,096-line bounded queue with `dropped` notices and 250ms bounded shutdown flush).
- `-d`, `--drain <duration>`: on `SIGINT`/`SIGTERM`, stop accepting new connections and let active ones finish up to `<duration>` before force-closing; a second `SIGINT`/`SIGTERM` escalates immediately via `Handle::stop()`.
- `--control <path>`: bind an owner-only (`0o600`) non-blocking multiplexed Unix control socket (up to 64 concurrent clients, 8 KiB line cap, 256 KiB per-client output buffer cap) for live `rules`, `allow`, `deny`, `stats`, `close`, and `drain` commands.
- Short CLI shortcuts: `-l`/`--listen`, `-w`/`--workers`, `-d`/`--drain`, `-a`/`--allow` (remapped to `proxy.allow`).
- Built-in `clic` flags: `-h`/`--help`, `-V`/`--version`, `-c`/`--config <file>` (`.toml` or `.json`, repeatable), `--unset <path>`, `--print-config [toml|json]` (redacting `through_password` and `client_password`), `--print-default-config [toml|json]`, and `--completions <bash|zsh|fish>`.

**Listener & `[proxy]` keys**

| Key | In | Type | Default | Purpose |
|---|---|---|---|---|
| `listen` | Top | text | required | IP:port (port `0` picks free port), Unix path (`/` or `.`), or `vsock://<cid>:<port>` |
| `workers` | Top | `usize >= 1` | `1` | Independent `SO_REUSEPORT` `epoll` loops (TCP only) |
| `mode` | Top | octal string | none | Permission bits (`0000`–`0777`, e.g. `"0660"`) for a listening Unix socket |
| `allow` | `[proxy]` | list of rules | `[]` | Allowed rules (names, `*.domain`, IPs, CIDRs, `*`, ports or `*`) |
| `deny` | `[proxy]` | list of rules | `[]` | Denied rules (overrides `allow`, on requested host and resolved IPs) |
| `request_limit` | `[proxy]` | duration | `"10s"` | Whole-request timeout |
| `connect_limit` | `[proxy]` | duration | `"10s"` | Per-address connect timeout |
| `max_connections` | `[proxy]` | `usize >= 1` | `64` | Concurrent connection cap (split evenly across `workers`) |
| `idle_limit` | `[proxy]` | duration | none | Quiet timeout across both directions |
| `max_duration` | `[proxy]` | duration | none | Hard lifetime ceiling per connection |
| `max_bytes` | `[proxy]` | `u64` | none | Cumulative byte cap across both directions per connection |
| `keepalive` | `[proxy]` | duration | none | TCP keepalive idle duration (`Keepalive::from_idle`) |
| `source` | `[proxy]` | IP address | none | Outbound local TCP bind IP |
| `through` | `[proxy]` | upstream | none | Upstream proxy (`[http://|socks5h://|socks5://][user:pass@]host:port`) |
| `through_username` | `[proxy]` | text | none | Upstream username (mutually exclusive with embedded URL credentials) |
| `through_password` | `[proxy]` | secret | none | Upstream password (`clic::Secret`, redacted in `--print-config`) |
| `client_username` | `[proxy]` | text | none | Required client auth username (HTTP Basic & SOCKS 5 RFC 1929) |
| `client_password` | `[proxy]` | secret | none | Required client auth password (`clic::Secret`, redacted in `--print-config`) |

**Signals, live reload (`SIGHUP`), and `--control`**

- `SIGINT`/`SIGTERM` are received on the main thread via `signalfd` (blocked before worker or output threads spawn). When draining (`--drain` or control `drain`), draining runs on background threads signaling an `eventfd` while the main thread continues polling `signalfd`; a second `SIGINT`/`SIGTERM` escalates immediately via `Handle::stop()`. All final `ended` reports flush to `Output` (bounded at 250ms), created Unix sockets are unlinked after `(dev, ino)` verification, and the process exits `0`.
- `SIGHUP` reloads `-c`/`--config` files only (with startup env and CLI overrides), atomically swaps `allow`/`deny` rules across all workers, rotates `client_username`/`client_password` in place when client auth was enabled at startup, updates Unix socket `mode` in place if changed, and prints `reloaded` (or `{"event":"reloaded"}`). Invalid configs log `reload failed` to `stderr` without altering active rules. If started without `-c` config files, `SIGHUP` logs `gate: SIGHUP ignored: no config file was given` and changes nothing.
- `--control <path>` runs non-blockingly on the main thread's `poll` loop alongside `signalfd` with `0o600` permissions, up to 64 concurrent clients, an 8192-byte line limit, a 256 KiB per-client output buffer cap, and inode-checked cleanup on exit. Supports `rules`, `allow [<rule>...]`, `deny [<rule>...]`, `stats`, `close <connection>`, and `drain [<duration>]`.
- Validation errors and bind failures exit `1` without serving; CLI usage errors exit `2`.

**Examples**

The two worked examples (TOML files, shell commands, and folded library code) live in `README.md`, which is the single place for them. `cargo test` runs the library examples as documentation tests.

## Requirements and limits

- Linux (`epoll`, `splice`, `eventfd`, `signalfd`, `SO_REUSEPORT`, `AF_VSOCK`).
- The shell commands in `README.md` use `python3` and `curl`; `cargo test` runs the library examples.
- An HTTP request head (or upstream HTTP `CONNECT` answer head) is capped strictly at 8192 bytes.
- A domain name has at most 253 characters, ASCII letters/digits/`-`/`.`/`_`, no empty labels, and rejects legacy numeric IPv4 notations (`127.1`, `0177.0.0.1`, `0x7f000001`, `2130706433`).
- A plain-HTTP connection carries one request.
- A list of host names can be bypassed by domain fronting: a client that asks for an allowed name and then speaks to another site behind the same server is let through.

## Files

- `Cargo.toml`: features (`default = []`, `command`, `serde`), version `1.0.0`, and pinned dependency versions.
- `ci.cimple`: CI graph (`@quick`, `@rust`, `@stress`, `@bench`) executed by pinned `cimple` `v1.0.0`.
- `README.md`: scope, command reference, and examples (also the library crate root docs).
- `src/lib.rs`: public SemVer `1.0` API (`Destination`, `PortSpec`, `Rule`, `Target`, `RuleSet`, `Verdict`, `is_local`, `Upstream`, `UpstreamScheme`, `UpstreamTarget`, `Credentials`, `Protocol`, `Request`, `Overrides`, `Decision`, `Authenticator`, `Policy`, `Dialer`, `DirectDialer`, `DialContext`, `Dialed`, `Outbound`, `Proxy`, `Report`, `Event`, `Refusal`, `ServerEvent`, `Server`, `Listener`, `Handle`, `Gate`, `serve`, `serve_with`, and re-exports `EndReason`, `Stats`, `Keepalive`, `vsock`).
- `src/text.rs`: parsing, formatting, and error types (`NotADestination`, `NotAPortSpec`, `NotARule`, `NotAnUpstream`, `InvalidCredentials`) for `Destination`, `PortSpec`, `Rule`, `Upstream` (TCP/Unix/`AF_VSOCK`), host names, CIDR masking, and RFC 4648 Base64 encoding/decoding.
- `src/allow.rs`: public O(1)-indexed `RuleSet` (`allow`/`deny` with deny precedence), `PortSpec` range matching, IPv4/IPv6 CIDR matching, and `is_local` private-network detection.
- `src/http.rs`: HTTP proxy protocol (`CONNECT`, plain-HTTP page forwarding with strict header/path validation, hop-by-hop header stripping, refusals including `407 Proxy Authentication Required`, and Basic `Proxy-Authorization` parsing/encoding).
- `src/socks.rs`: SOCKS 5 server (RFC 1928 + optional RFC 1929 client auth) and transport-agnostic upstream client (`socks5h`/`socks5` over TCP, Unix, and `AF_VSOCK`).
- `src/proxy.rs`: transport-agnostic buffered stream reader (`Buffered`), protocol detection, client authentication, `Policy` evaluation, `DirectDialer` and custom `Dialer` execution, and handoff preparation (`prepend` + `prepend_to_client`).
- `src/read.rs` / `src/write.rs`: `serde`-only helpers (proxy defaults, keepalive shorthand/full form, `EndReason`, `io::Error` text round-trip).
- `src/main.rs`: root `gate` binary driven by `clic` 2.1 (`Verbosity`, `Format`, `-l`/`-w`/`-d`/`-a` shortcuts, `proxy.client_username`/`client_password`, `SIGHUP`, `signalfd` + two-stage drain escalation, TCP `workers`, Unix `mode`, `vsock://`).
- `src/output.rs`: CLI-only bounded non-blocking stdout writer thread (4,096-line queue, overflow `dropped` notices, 250ms bounded shutdown flush, text and JSON formatting).
- `src/control.rs`: CLI-only `0o600` non-blocking multiplexed Unix control socket server (up to 64 clients, `rules`, `allow`, `deny`, `stats`, `close`, `drain`).
- `tests/`: `gate.rs` (library integration tests), `command.rs` (CLI integration tests), `data.rs` (`serde` round-trip tests), `stress.rs` (adversarial robustness and fd/thread accounting suite), `bench.rs` (release throughput, latency, and footprint benchmarks), and `trial/mod.rs` (child process harness with signal support).

## Tests

The tests need no internet: proxies, destinations, and mock upstreams run on loopback, temporary Unix sockets, or Linux `AF_VSOCK` loopback when available.

- **Rules & text** (`src/text.rs`, `src/allow.rs`): destination/port-spec/rule/upstream round-trips (TCP, Unix, `AF_VSOCK`), validated constructors, Base64 encode/decode vectors, strict rejection of malformed rules/ranges and wildcards, legacy IPv4 and empty-label rejection, CIDR masking and matching (including IPv4-mapped IPv6), deny-overrides-allow, 10,000-rule indexed `RuleSet`, and local/private ranges.
- **HTTP & upstream parsing** (`src/http.rs`, `src/proxy.rs`): address parsing, plain-HTTP rewriting, `Connection`-nominated hop-by-hop stripping, Basic `Proxy-Authorization` extraction, bare `\r`/`\n` and obs-fold smuggling rejection, and upstream `CONNECT` status-line validation.
- **Library integration** (`tests/gate.rs`): allow/deny/CIDR/port-range/post-DNS checks, live rule replacement, limits (`idle_limit`, `max_duration`, `max_bytes`, `source`, strict 8192-byte head limit, slowloris), plain HTTP, SOCKS 5 (including RFC 1928 `[5, 0xff]` immediate close), Unix socket listeners, `Server` builder + `Handle` (`close`, `stop`, `rules`, `stats`), `EndReason` accuracy, panic isolation (`ServerEvent::DecisionPanicked` and `on_report`), `Policy` (`check_resolved` + per-connection `source`/`through` overrides), `Authenticator` (HTTP `407` & SOCKS 5 RFC 1929 + `identity`), custom `Dialer` (`UnixStream` outbound), and TCP/Unix HTTP & SOCKS 5 upstreams preserving server-first banners via `prepend_to_client`.
- **Command integration** (`tests/command.rs`): config files, env vars, CLI overrides, short flags (`-l`, `-w`, `-d`, `-a`), text and NDJSON `--format json` output, `--print-config` secret redaction (`through_password`, `client_password`), client authentication, invalid configs and exit codes `1`/`2`, `SIGHUP` reload and error retention, `SIGTERM` + `--drain`, double-`SIGTERM` drain escalation, Unix socket `mode` + in-place reload + cleanup, TCP `workers` (`SO_REUSEPORT`), multiplexed `--control` (`rules`, `allow`, `deny`, `stats`, `close`, `drain`) around stalled clients, and non-blocking operation under a stalled stdout pipe.
- **Serialization** (`tests/data.rs`): full `serde` round-trip of `Proxy` (including port ranges, `deny`, `Keepalive`, TCP/Unix/`AF_VSOCK` `Upstream`s with redacted `Credentials`) and `Report` (including `identity`, `Refusal::AuthRequired`, and every `EndReason`).
- **Adversarial stress** (`tests/stress.rs`): O(1) threads and exact zero fd leaks under 240 live HTTP + SOCKS 5 tunnels, hard TCP `RST` (`SO_LINGER=0`) storms under 16 KiB buffers verifying zero shared-pipe corruption, adversarial/smuggling/1-byte-fragmented HTTP & SOCKS 5 corpora, panics inside `Authenticator`/`Policy`/`Dialer`/`on_report` under tight `max_connections`, concurrent live rule reloads + `Handle::close` + repeated `Drop`/`drain` under fire, and `AF_VSOCK` loopback when available.
- **Release benchmarks** (`tests/bench.rs`, `#[ignore]`): single-stream HTTP `CONNECT`, SOCKS 5, and 4-worker `SO_REUSEPORT` bulk `splice(2)` throughput, 10,000-rule `RuleSet::check` throughput and end-to-end handshake latency (p50/p95/p99), 500-tunnel thread & `VmRSS` footprint, and end-to-end `gate` CLI throughput/RSS.
- **README doctests**: `cargo test` compiles and executes both library examples in `README.md`.

## Decisions

- **Release `v1.0.0` with adversarial stress suite, release benchmarks, and `cimple` `v1.0.0` CI.** On 13 December 2026 the owner approved adding `tests/stress.rs`, `tests/bench.rs`, and `ci.cimple` driven by pinned `cimple` `v1.0.0` (incremental `--base` on PRs, `--everything` on `main`), bumping the crate version to `1.0.0`, and tagging `v1.0.0` on `main`.
- **Hardened CLI daemon (`src/output.rs`, multiplexed `src/control.rs`, two-stage drain, client auth, short flags, `AGENTS.md`).** On 13 December 2026 the owner approved hardening the `gate` binary to match `wire` `v1.1.1`: moving stdout writing onto a dedicated bounded non-blocking thread (`4096` lines, overflow `dropped` notices, 250ms shutdown flush), replacing blocking per-client control handling with a multiplexed non-blocking server (64 concurrent clients, 256 KiB output buffer cap, new `close <connection>` command), adding two-stage `SIGINT`/`SIGTERM` drain escalation via `Handle::stop()`, adding `clic` 2.1 short flags (`-l`, `-w`, `-d`, `-a`), adding CLI client auth (`proxy.client_username`/`client_password`), and aligning `AGENTS.md` with `wire`.
- **Extensible `Policy`, `Dialer`, `Authenticator`, public indexed `RuleSet`, port ranges, and Unix/`AF_VSOCK` upstreams.** On 13 December 2026 the owner approved adding the `v1.0.0` extensibility layer: `PortSpec` inclusive port ranges (`start-end`), public O(1)-indexed `RuleSet` / `Verdict` / `is_local`, the `Policy` trait (`decide` + `check_resolved`) with per-connection `Overrides::{source,through}`, the `Dialer` trait (`DirectDialer`, `DialContext`, `Dialed`, `Outbound` across TCP/Unix/`AF_VSOCK`), optional client authentication via `Authenticator` (HTTP `407` Basic + SOCKS 5 RFC 1929, attaching `identity` to `Request` and `Report`), and Unix (`+unix://`) / Linux `AF_VSOCK` (`+vsock://`) upstream proxies using `Buffered` + `wire::Connection::prepend_to_client` (eliminating `TcpStream::peek`).
- **SemVer-stable `v1.0.0` API surface, `Server`, `Handle`, `EndReason`, panic isolation, and `default = []`.** On 13 December 2026 the owner approved preparing `gate` for `v1.0.0`: making `default = []` (library-only by default, matching `wire`), sealing `Destination`/`Rule`/`Credentials`/`Upstream` fields behind validated constructors and getters, marking extensible structs/enums/struct-variants `#[non_exhaustive]` with fluent builders on `Proxy` and `Overrides`, adding `Server` builder with `ServerEvent` forwarding and panic isolation on `decide` and `report` callbacks, exposing `Gate::handle() -> Handle` (`allow`, `deny`, `rules`, `current_rules`, `stats`, `close`, `stop`) and `Gate::close`, and surfacing `wire::EndReason` on `Event::Ended`.
- **Update dependencies to `wire` `v1.1.1`, `clic` `v2.1.0`, and latest crates.io patches.** On 13 December 2026 the owner requested updating dependencies: `wire` moved from `v0.2.0` to `v1.1.1` (adopting `wire::Config`, root `wire::Keepalive`, and `wire::Ended` in `on_end`), `clic` moved from `v1.1.0` to `v2.1.0` (dropping redundant `#[clic(default)]` on the nested `proxy` struct), and `serde`/`serde_json`/transitive lockfile entries moved to their latest compatible versions.
- **Upgrade CLI to `clic` `v1.1.0` root command, `SIGHUP` reload, `--control`, and `v0.2.0`.** On 7 December 2026 the owner approved upgrading the `gate` binary to a `clic` 1.1 root command (removing `serde` from `command`), replacing 1s file polling with `SIGHUP` config-file reload, adding `signalfd` + `--drain`, `-q`/`--format json`, `--control <path>`, TCP `workers`, Unix `mode`, `vsock://`, `through_username`/`through_password` (`clic::Secret`), expanding CI to test feature combinations, and releasing `v0.2.0`.
- **Generic policy, validated rules, enriched reports, and upstream auth/SOCKS 5.** On 7 December 2026 the owner approved separating concrete `Destination` from validated `Rule` (adding IPv4/IPv6 CIDR ranges and `deny`-overrides-`allow`), adding `serve_with` custom policy hooks with per-connection `Overrides`, enriching `Report` with `peer`, `protocol`, `resolved`, `duration`, and `Refusal::Denied`, and adding `Upstream` with HTTP Basic `Proxy-Authorization` and SOCKS 5 (`socks5h://`, `socks5://`) support.
- **Upgrade to `wire` `v0.2.0`.** On 7 December 2026 the owner approved upgrading the transport engine to `wire` `v0.2.0` (`epoll` + `splice(2)` data plane, buffered request reading with `prepend`, unified `Listener` over TCP/Unix/vsock, `Gate::stats`, `Gate::drain`, `Proxy::default`, and transport controls `max_duration`, `max_bytes`, `keepalive`, and `source`).
- **Harden proxy engine and pre-compile the allowlist.** On 7 December 2026 the owner approved fixing strict HTTP request size and header/smuggling validation, rejecting non-canonical numeric IPv4 notations, fixing upstream `CONNECT` status parsing, closing immediately on SOCKS 5 auth rejection per RFC 1928 §3, retrying `EINTR` during protocol detection, pre-compiling the allowlist behind `RwLock<Arc<_>>`, and deduplicating README examples out of `SPEC.md`.
- **The library is frozen.** Nothing in it changes without the owner's yes: not to fix a bug, not to add a feature. Whoever finds something wrong or missing says what it is and what the change would be, and waits. This is the owner's rule of 26 November 2026: "those libraries should be stable from now on. do not make a change to those libraries without my approval (bug fixing, adding feature, etc)".
- **The crate is called `gate`.** It was `relay` until 7 December 2026. The owner asked "how should we rename relay ?", was proposed `gate`, and answered: "ok, let's use gate". The crate, its library, its command and the type of what serves took the name. Nothing else changed: the proxy, the keys of a description and the lines of a report are as they were.
- **An independent library.** Another project could use it, so it is a solution of its own, with its own tests, and it knows nothing of the projects that use it. The owner's rule, in `AGENTS.md`.
- **A generic solution.** By the owner's rule, an independent library does not assume who uses it: when it can offer everything its mechanism allows, it does. Before the freeze, the libraries went through a round of generic features, which the owner approved one by one.
- **A proxy with a list of what is allowed.** What is not on the list is refused. The owner agreed in November 2026 that a program which is confined goes out only through a proxy with such a list, with the network off otherwise.
- **A library and a command.** By the owner's rule, a crate that does a job is both. The command does the job from a description that holds what the library is given, under the same names, and it can do nothing that the library cannot.
- **A chain.** The command takes its description as a chain of TOML files and operations, which the owner designed on 26 November 2026, because one TOML file for each call does not suit what changes at each call. In the owner's words, the arguments are "just a list of strings, multiple toml / override can be chained". No key has a `--` before it. A list of plain values, such as `allow`, stays a list and is replaced whole.
- **One place for each thing.** By the owner's rule, every piece of logic lives in one place. Serving a socket and copying bytes are in the `wire` crate, and the gate holds only what a proxy is.
- **It names no other component.** Its README, its comments, its messages and its examples name no other component, but the libraries it is built on. The one line that may is the line of the README that says what the crate must not know. Where the crate has a limit, it states the limit and stops. This is the owner's rule, recalled on 25 November 2026: "What did I say about not spilling information between library / crates ?"
- **Few examples.** By the owner's rule, a README shows a few toy examples, each showing several capabilities, with comments that name each one. An example is a file for the command, with the same in code folded below it. The tests run the code.
- **Tests.** By the owner's rule, the tests cover what is critical or difficult and nothing else, with the edge cases, and check properties in place of single examples. The crate is tested on its own.
- **A repository of its own, and no `test-support`.** On 5 December 2026 the owner wrote of the libraries: "I'm thinking about moving the libraries to their own individual repo, to make sure they are developped independently, with their initial spec." On 7 December 2026 the owner was asked: "Shall I move `gate` to its own repo now, the same way as `wire`? That means its three command tests are kept with their helper inside, the README test is dropped, there is no `test-support`, and the tag is `v0.1.0`." The owner answered: "yes move it ! that's the whole point of renaming it". `test-support` is a crate of the repository that this crate came from. The tests of the command used it to start the command and to read what it prints: what they need of it is now `tests/trial/mod.rs`. One more test typed the commands that the README shows and compared what they print: it is removed, and nothing takes its place.

Not confirmed by the owner:

- That the freeze covers the README and the tests of the crate is a reading that the owner was told and did not correct.
- The `~` of an operation that must change what is there. The owner asked for the operation. The sign was chosen for them, and they have not objected.
- An operation with `~` needs its exact path to be there, so it refuses a key that the files leave out: `~proxy.idle_limit=5m` is refused with "nothing is at `proxy.idle_limit`".
- The value of an operation is read as what its key takes, and as TOML when it is written as TOML.
- That the rule on naming no other component also covers the toy names of examples is a reading, not the owner's words.
- The type of what serves was `Relay` and is `Gate`, as the crate. The owner chose the name of the crate, and was not asked about the type.

## Not built

Nothing is planned.

## Open

Nothing is open.
