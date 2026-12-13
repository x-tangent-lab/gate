# gate

Connect each connection accepted on a socket to its destination, or refuse it, and copy the bytes both ways.

## Scope

- Serve any listening stream socket it is given — **TCP**, **Unix domain socket**, or **Linux `AF_VSOCK`** — in whatever network that socket lives, on `wire`'s `epoll` + `splice(2)` loop.
- Serve three kinds of client on that same socket: HTTP `CONNECT host:port` (`HTTPS_PROXY`), plain HTTP forward-proxy requests (`GET http://example.com/`, `HTTP_PROXY`), and SOCKS 5 (`ALL_PROXY=socks5h://...`, auto-detected from the first byte).
- Pass a plain-HTTP page request on to its server in origin form (with the path from the URL, `Host:` set strictly from the URL, proxy and `Connection`-nominated hop-by-hop headers stripped, and `Connection: close`), carrying one request per connection.
- Decide each connection by validated, O(1)-indexed **`allow` and `deny` rules** (names, `*.domain`, canonical IPs, IPv4/IPv6 CIDR subnets, `*`, and single ports, inclusive port ranges `8000-8999`, or `*`) where **`deny` always overrides `allow`**, or via a caller-supplied **`Policy` trait** (`Server::policy` / `Server::decide` / `serve_with`) with per-connection transport/routing `Overrides` (`idle_limit`, `max_duration`, `max_bytes`, `keepalive`, `source`, `through`) and optional post-DNS `check_resolved`.
- Optionally authenticate clients via the **`Authenticator` trait** (`Server::authenticator` / `Server::authenticator_fn`) using HTTP Basic (`407 Proxy Authentication Required`) or SOCKS 5 RFC 1929 username/password auth, propagating `identity` to `Request` and `Report`.
- Look names up on its own side so clients need no name service, or plug in a custom **`Dialer` trait** (`Server::dialer`, defaulting to `DirectDialer`) returning any `wire::Stream` (`TcpStream`, `UnixStream`, or `VsockStream`).
- Reach local or private addresses (`127.0.0.0/8`, RFC 1918, `100.64.0.0/10`, `169.254.0.0/16`, `0.0.0.0/8`, multicast/broadcast, `::1`, `::`, `fc00::/7`, `fe80::/10`, `ff00::/8`, and IPv4-mapped forms) only when explicitly permitted by an IP or CIDR `allow` rule (or `Policy::check_resolved`) — never via `*` — and connect directly to the checked address.
- Forward allowed connections through an upstream **HTTP** (`http://`, `http+unix://`, `http+vsock://`, with optional Basic `Proxy-Authorization`) or **SOCKS 5** (`socks5h://` remote DNS or `socks5://` local DNS, plus `+unix://` and `+vsock://` transports, with optional RFC 1929 auth) proxy when configured.
- Enforce concurrency (`max_connections`) and per-connection transport controls (`idle_limit`, `max_duration`, `max_bytes`, TCP `keepalive`, and outbound `source` IP).
- Report rich connection lifecycle events (`connection`, `peer`, `identity`, `protocol`, `destination`, `Allowed { resolved }`, `Refused(Refusal)`, and `Ended { sent, received, duration, reason }`), isolate callback panics with `Server::on_server_event`, and expose live atomic `Stats`.
- Control a running or draining gate from any thread via `Gate::handle()` (`allow`, `deny`, `rules`, `current_rules`, `stats`, `close`, `stop`), gracefully `drain(timeout)` active connections, or stop immediately on `Drop`.

It is built on the `wire` crate, which serves sockets on `epoll` + `splice(2)`. `gate` adds what a proxy is: request parsing, policy/rule evaluation, dialing, protocol answers, and structured reporting.

## What it does not do

- Terminate TLS or inspect payloads beyond the head of a plain-HTTP page request.
- Carry UDP, or traffic of a program that does not speak HTTP proxy or SOCKS 5.
- Check resolved IPs when delegating remote DNS to an `http://` or `socks5h://` upstream proxy (`socks5://` resolves locally and applies `deny` and local-address checks).
- Support SOCKS `BIND` / `UDP ASSOCIATE`, GSSAPI / custom SOCKS auth methods beyond no-auth and RFC 1929 username/password, or speak SOCKS 4.

## What it must not know

Sandboxes, agents, or anything of a project that uses it. A caller gives it a listening socket and rules or policy. Where the socket lives and who connects to it is the caller's business.

## The command

The crate is a library and a root command configured via `clic` 2.1 (`overrides = "both"`): `.toml` or `.json` files via `-c`/`--config`, `GATE_*` environment variables, and `--flag` or `key=value` CLI overrides.

```text
gate -c gate.toml
gate -c gate.toml --proxy.idle-limit 5m --format json -d 5s
gate -l 127.0.0.1:3128 -a '["example.com:443"]'
gate --control /run/gate.ctl -l ./proxy.sock mode=0660
```

**Global options**

- `-q`, `--quiet`: suppress normal stdout event lines.
- `--format text|json`: plain-text lines (`text`, default) or NDJSON event objects (`json`). Stdout is written on a dedicated thread with a bounded 4,096-line queue so a stalled stdout pipe never blocks connections (overflow lines are counted and reported via `dropped N lines` / `{"event":"dropped","count":N}`).
- `-d`, `--drain <duration>`: on `SIGINT`/`SIGTERM`, stop accepting new connections and wait up to `<duration>` for active connections to finish before force-closing; a second `SIGINT`/`SIGTERM` escalates immediately via `Handle::stop()` while still flushing final reports and cleaning up sockets.
- `--control <path>`: bind an owner-only (`0o600`) non-blocking multiplexed Unix control socket (up to 64 concurrent clients) for live `rules`, `allow`, `deny`, `stats`, `close`, and `drain` commands.
- Short shortcuts: `-l`/`--listen`, `-w`/`--workers`, `-d`/`--drain`, `-a`/`--allow` (remapped to `proxy.allow`).
- Built-in `clic` flags: `-h`/`--help`, `-V`/`--version`, `-c`/`--config <file>` (repeatable), `--unset <path>`, `--print-config [toml|json]` (redacting `through_password` and `client_password`), `--print-default-config [toml|json]`, and `--completions <bash|zsh|fish>`.

**Configuration keys**

- `listen`: IP:port (port `0` picks a free port), Unix socket path starting with `/` or `.`, or `vsock://<cid>:<port>`.
- `workers`: independent `SO_REUSEPORT` `epoll` loops for a TCP listener (default `1`).
- `mode`: octal permission bits (`0000`–`0777`, e.g. `"0660"`) for a listening Unix socket.
- `[proxy]`:
  - `allow`: list of allowed rules (`"example.com:443"`, `"example.com:8000-8999"`, `"*.example.com:*"`, `"192.0.2.7:443"`, `"[2001:db8::7]:443"`, `"10.0.0.0/8:443"`, `"[fc00::/7]:*"`, `"*:443"`, `"*:*"`). Default `[]`.
  - `deny`: list of denied rules (always overrides `allow`, both on requested hosts and resolved IPs). Default `[]`.
  - `request_limit`: whole-request timeout (default `"10s"`).
  - `connect_limit`: per-address connect timeout (default `"10s"`).
  - `max_connections`: concurrency cap across workers (default `64`).
  - `idle_limit`: quiet timeout across both directions (optional).
  - `max_duration`: hard lifetime ceiling per connection (optional).
  - `max_bytes`: cumulative byte cap across both directions per connection (optional).
  - `keepalive`: TCP keepalive idle duration (`Keepalive::from_idle`, optional).
  - `source`: local IP address to bind outbound TCP connections to (optional).
  - `through`: upstream proxy (`"[http|socks5h|socks5][+unix|+vsock]://[user:pass@]<target>"`, optional).
  - `through_username` / `through_password`: separate upstream credentials (`through_password` is a `clic::Secret`, redacted in `--print-config` and configurable via `GATE_PROXY__THROUGH_PASSWORD`).
  - `client_username` / `client_password`: require clients to authenticate via HTTP Basic (`407`) or SOCKS 5 RFC 1929 (`client_password` is a `clic::Secret`, redacted in `--print-config` and configurable via `GATE_PROXY__CLIENT_PASSWORD`; rotatable via `SIGHUP`).

**Signals & live control**

- **`SIGINT` / `SIGTERM`**: stop cleanly (draining up to `--drain` if set; a second `SIGINT`/`SIGTERM` escalates an active drain immediately), flush all final `ended` reports, remove Unix socket files created by the process, and exit `0`.
- **`SIGHUP`**: reload `-c`/`--config` files (with startup env/CLI overrides) to swap `allow`/`deny` rules, rotate `client_username`/`client_password`, and update Unix socket `mode` in place without ending active connections, printing `reloaded` (or logging `reload failed` while keeping existing rules active). Ignored with a notice when started without config files.
- **`--control <path>` line protocol**:
  - `rules` → `ok <allow_count> <deny_count>` followed by `allow <rule>` and `deny <rule>` lines
  - `allow [<rule>...]` → `ok <count>` or `err <reason>`
  - `deny [<rule>...]` → `ok <count>` or `err <reason>`
  - `stats` → `ok active=<n> accepted=<n> joined=<n> sent=<n> received=<n>`
  - `close <connection>` → `ok <connection>` or `err <reason>` (evicts one connection with `reason: "closed"`)
  - `drain [<duration>]` → `ok draining` and graceful shutdown

**In a build**, no optional features are enabled by default (`default = []`), so library consumers depend on `wire` alone. Build the `gate` binary with `--features command` (`clic`, `humantime`, `libc`, `rustix`, no `serde`). The optional `serde` feature enables serialization/deserialization of `Proxy`, `Rule`, `Destination`, `Upstream`, and `Report`.

## Requirements

Linux (`epoll`, `splice`, `eventfd`, `signalfd`, `SO_REUSEPORT`, `AF_VSOCK`).

## Examples

Each example is a file with shell commands, followed by the same capability with the library folded below. `cargo test` runs the library code as documentation tests.

### Let listed destinations through, deny overrides, and chain proxies

```toml
# gate.toml
listen = "127.0.0.1:3129"

[proxy]
# Allow a loopback web server by address/name, plus external domains on 443.
allow = ["127.0.0.1:8733", "localhost:8733", "example.com:443", "*.example.net:443"]
deny = ["blocked.example.net:*"]
```

```console
$ echo "a page of the server" > page.txt
$ python3 -m http.server --bind 127.0.0.1 8733 > /dev/null 2>&1 & server=$!
$ until curl -sf -o /dev/null http://127.0.0.1:8733/; do sleep 0.1; done
$ gate -c gate.toml > reports.txt & gate=$!
$ until grep -q listening reports.txt; do sleep 0.1; done
$ curl -sf -p -x 127.0.0.1:3129 http://127.0.0.1:8733/page.txt
a page of the server
$ curl -sf -x 127.0.0.1:3129 http://127.0.0.1:8733/page.txt
a page of the server
$ curl -sf --socks5-hostname 127.0.0.1:3129 http://127.0.0.1:8733/page.txt
a page of the server
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3129 http://blocked.example.net:443/
403
$ gate -c gate.toml listen=127.0.0.1:3131 proxy.through=socks5h://127.0.0.1:3129 > inside.txt & inside=$!
$ until grep -q listening inside.txt; do sleep 0.1; done
$ curl -sf -p -x 127.0.0.1:3131 http://127.0.0.1:8733/page.txt
a page of the server
$ kill $server $gate $inside
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;

use gate::{Destination, Event, Gate, Proxy, Refusal, Report, Rule, Upstream};

/// Serves a proxy with these rules on a free loopback port, optionally
/// forwarding through another proxy.
fn serve(
    allow: Vec<Rule>,
    deny: Vec<Rule>,
    through: Option<SocketAddr>,
    reports: mpsc::Sender<Report>,
) -> Result<(SocketAddr, Gate), Box<dyn Error>> {
    let mut proxy = Proxy::new().allow(allow).deny(deny);
    if let Some(other) = through {
        proxy = proxy.through(Upstream::http(Destination::try_from(other)?));
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let gate = gate::serve(listener, proxy, move |report| {
        let _ = reports.send(report);
    })?;
    Ok((address, gate))
}

fn ask(proxy: SocketAddr, bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut client = TcpStream::connect(proxy)?;
    client.write_all(bytes)?;
    let mut answer = String::new();
    client.read_to_string(&mut answer)?;
    Ok(answer)
}

fn main() -> Result<(), Box<dyn Error>> {
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();
    thread::spawn(move || {
        for connection in server.incoming().flatten() {
            let mut line = String::new();
            let _ = BufReader::new(&connection).read_line(&mut line);
            let _ = (&connection).write_all(format!("got: {line}").as_bytes());
        }
    });
    let rule = |text: &str| text.parse::<Rule>().unwrap();
    let allow = vec![
        rule(&format!("127.0.0.1:{port}")),
        rule(&format!("localhost:{port}")),
        rule("example.com:443"),
        rule("*.example.net:443"),
    ];
    let deny = vec![rule("blocked.example.net:*")];
    let (reports, told) = mpsc::channel();
    let (proxy, first_gate) = serve(allow, deny, None, reports.clone())?;
    let connect =
        |proxy, to: &str| ask(proxy, format!("CONNECT {to} HTTP/1.1\r\n\r\nping\r\n").as_bytes());
    let through = "HTTP/1.1 200 Connection established\r\n\r\ngot: ping\r\n";

    // HTTP CONNECT, plain HTTP page, and SOCKS 5 on the same socket.
    assert_eq!(connect(proxy, &format!("127.0.0.1:{port}"))?, through);
    let page = format!("GET http://127.0.0.1:{port}/page.txt HTTP/1.1\r\n\r\n");
    assert_eq!(
        ask(proxy, page.as_bytes())?,
        "got: GET /page.txt HTTP/1.1\r\n"
    );

    let mut client = TcpStream::connect(proxy)?;
    client.write_all(&[5, 1, 0])?;
    let mut way = [0; 2];
    client.read_exact(&mut way)?;
    assert_eq!(way, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend(port.to_be_bytes());
    client.write_all(&request)?;
    let mut answer = [0; 10];
    client.read_exact(&mut answer)?;
    assert_eq!(answer[..2], [5, 0]);
    client.write_all(b"ping\r\n")?;
    let mut greeting = String::new();
    client.read_to_string(&mut greeting)?;
    assert_eq!(greeting, "got: ping\r\n");
    drop(client);

    // Refusals: not listed, explicitly denied, wrong port, and local without IP rule.
    let refused = |proxy, to: &str| {
        ask(proxy, format!("CONNECT {to} HTTP/1.1\r\n\r\n").as_bytes())
            .map(|answer| answer.starts_with("HTTP/1.1 403 Forbidden\r\n"))
    };
    assert!(refused(proxy, "example.org:443")?);
    assert!(refused(proxy, "blocked.example.net:443")?);
    assert!(refused(proxy, "example.com:80")?);
    assert_eq!(connect(proxy, &format!("localhost:{port}"))?, through);
    let (lone, lone_gate) = serve(
        vec![rule(&format!("localhost:{port}"))],
        vec![],
        None,
        mpsc::channel().0,
    )?;
    assert!(refused(lone, &format!("localhost:{port}"))?);

    // Chained proxy going out through the first gate.
    let (inside, inside_gate) = serve(
        vec![rule(&format!("127.0.0.1:{port}"))],
        vec![],
        Some(proxy),
        mpsc::channel().0,
    )?;
    assert_eq!(connect(inside, &format!("127.0.0.1:{port}"))?, through);

    let stats = first_gate.drain(None);
    drop((lone_gate, inside_gate, reports));
    assert_eq!(stats.joined, 5);
    let told: Vec<Report> = told.iter().collect();
    assert!(told.iter().any(|r| matches!(r.event, Event::Refused(Refusal::Denied))));
    let ended = told.iter().find_map(|report| match report.event {
        Event::Ended { sent, received, .. } if report.connection == 1 => Some((sent, received)),
        _ => None,
    });
    assert_eq!(ended, Some((6, 11)));
    Ok(())
}
```

</details>

### Learn what a program needs, then tighten live via `SIGHUP` or `Gate::allow`

```toml
# learn.toml
listen = "127.0.0.1:3135"

[proxy]
# Everything non-local, plus the loopback CIDR on every port.
allow = ["*:*", "127.0.0.0/8:*"]
```

```console
$ python3 -m http.server --bind 127.0.0.1 8741 > /dev/null 2>&1 & server=$!
$ until curl -sf -o /dev/null http://127.0.0.1:8741/; do sleep 0.1; done
$ gate -c learn.toml > asked.txt & gate=$!
$ until grep -q listening asked.txt; do sleep 0.1; done
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3135 http://127.0.0.1:8741/
200
$ sed -i 's/^allow = .*/allow = ["127.0.0.1:8741"]/' learn.toml
$ kill -HUP $gate
$ until grep -q "^reloaded$" asked.txt; do sleep 0.1; done
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3135 http://127.0.0.1:8741/
200
$ curl -s -o /dev/null -w '%{http_connect}\n' -p -x 127.0.0.1:3135 http://127.0.0.1:8742/
403
$ kill $server $gate
```

<details>
<summary>The same with the library</summary>

```rust
use std::error::Error;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;

use gate::{Event, Proxy, Rule};

fn ask(proxy: SocketAddr, port: u16) -> Result<String, Box<dyn Error>> {
    let mut client = TcpStream::connect(proxy)?;
    write!(client, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n")?;
    let mut answer = [0; 12];
    client.read_exact(&mut answer)?;
    Ok(String::from_utf8(answer[9..].to_vec())?)
}

fn main() -> Result<(), Box<dyn Error>> {
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();

    let proxy = Proxy::new().allow(["*:*".parse()?, "127.0.0.0/8:*".parse()?]);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let (reports, asked) = mpsc::channel();
    let gate = gate::serve(listener, proxy, move |report| {
        let _ = reports.send(report);
    })?;
    assert_eq!(ask(address, port)?, "200");

    // Lock down the running gate to the single observed destination.
    let report = asked.recv()?;
    assert!(matches!(report.event, Event::Allowed { .. }));
    let needed = report.destination.unwrap();
    assert_eq!(needed.to_string(), format!("127.0.0.1:{port}"));

    gate.allow(vec![Rule::from(needed)]);
    assert_eq!(ask(address, port)?, "200");
    assert_eq!(ask(address, port + 1)?, "403");
    Ok(())
}
```

</details>
