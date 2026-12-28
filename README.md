# gate

[![CI](https://github.com/x-tangent-lab/gate/actions/workflows/ci.yml/badge.svg)](https://github.com/x-tangent-lab/gate/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/x-tangent-lab-gate)](https://crates.io/crates/x-tangent-lab-gate)
[![docs.rs](https://img.shields.io/docsrs/x-tangent-lab-gate)](https://docs.rs/x-tangent-lab-gate)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-0f766e)](https://github.com/x-tangent-lab/gate/blob/main/LICENSE-MIT)

Connect each connection accepted on a socket to its destination, or refuse it, and copy the bytes both ways — a default-deny HTTP `CONNECT`, plain-HTTP, and SOCKS 5 allowlist proxy library built on [`wire`](https://github.com/x-tangent-lab/wire), with optional `serde` support and a `gate` CLI daemon powered by [`clic`](https://github.com/x-tangent-lab/clic).

![gate architecture](https://raw.githubusercontent.com/x-tangent-lab/gate/main/docs/architecture.svg)

## Install

```toml
[dependencies]
gate = { package = "x-tangent-lab-gate", version = "0.1.0" }
```

```bash
cargo install x-tangent-lab-gate --features command
```

Prebuilt Linux (`x86_64-unknown-linux-musl`) and macOS (`aarch64-apple-darwin`) CLI binaries are attached to [GitHub Releases](https://github.com/x-tangent-lab/gate/releases). Supports Linux and macOS (`AF_VSOCK` is Linux-only).

## Quick Start

Each example is a file with shell commands, followed by the same capability with the library folded below. `cargo test --doc` runs the Rust examples below.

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

## Scope

- **Multi-protocol single-socket serving:** accept HTTP `CONNECT` (`HTTPS_PROXY`), plain-HTTP forward-proxy requests (`HTTP_PROXY`, rewritten in origin form with hop-by-hop headers stripped and `Host:` derived strictly from the URL), and SOCKS 5 (`ALL_PROXY=socks5h://...`) on any `TcpListener`, `UnixListener`, or Linux `vsock::VsockListener`.
- **O(1) rules, custom policy, auth, and dialing:** evaluate validated `allow`/`deny` rules (names, `*.domain`, IPs, IPv4/IPv6 CIDRs, `*`, single ports or inclusive ranges `8000-8999`) with `deny`-overrides-`allow`, plug in a `Policy` (with post-DNS `check_resolved` and per-connection `Overrides`), authenticate clients via `Authenticator` (HTTP `407` Basic and SOCKS 5 RFC 1929), or supply a custom `Dialer` returning any `wire::Stream`.
- **Post-DNS SSRF / local-address protection:** reach loopback and private addresses only when explicitly permitted by an IP or CIDR `allow` rule (or `Policy::check_resolved`) — never via `*` — and connect directly to the checked resolved IP.
- **Upstream proxy chaining & lifecycle controls:** forward allowed connections through upstream HTTP or SOCKS 5 (`socks5h://` / `socks5://`) proxies over TCP, Unix, or Linux `AF_VSOCK` with optional credentials; enforce `max_connections`, `request_limit`, `connect_limit`, `idle_limit`, `max_duration`, `max_bytes`, TCP `keepalive`, and outbound `source` IP; report structured lifecycle events (`Allowed`, `Refused`, `Ended`); and manage live rules, single-connection `close`, graceful `drain(timeout)`, and immediate `stop` from any thread via `Gate::handle()`.
- **Non-goals:** never terminates TLS, never carries UDP or non-proxy protocols, never supports SOCKS 4 / `BIND` / `UDP ASSOCIATE`, and never assumes anything about its caller.

## Platform Support

| Capability | Linux | macOS |
| --- | --- | --- |
| Event loop & byte copy (via `wire`) | `epoll(7)` + `splice(2)` zero-copy | `kqueue(2)` + shared 64 KiB buffer |
| CLI signals & drain wakeups | `signalfd(2)` + `eventfd(2)` | Async-signal-safe `sigaction` + self-pipe |
| `TCP` / `Unix` listeners & upstreams, HTTP, SOCKS 5, `gate` CLI | Supported | Supported |
| `AF_VSOCK` (`gate::vsock`, `vsock://`, `+vsock://`) | Supported (`#[cfg(target_os = "linux")]`) | Not available (Linux kernel feature) |

## Cargo Features

| Feature | Default | Purpose |
| --- | --- | --- |
| *(default)* | On | Library only, depending solely on `x-tangent-lab-wire` |
| `serde` | Off | Serialize and deserialize `Proxy`, `Rule`, `Destination`, `Upstream`, `Report`, `Event`, `Refusal`, and `EndReason` |
| `command` | Off | `gate` CLI binary powered by `x-tangent-lab-clic` (zero `serde`), with TOML/JSON config layering, `GATE_*` env vars, `SIGHUP` reload, `--control` Unix socket, and text/NDJSON output |

## The Command

```bash
gate -c gate.toml
gate -c gate.toml --proxy.idle-limit 5m --format json -d 5s
gate -l 127.0.0.1:3128 -a '["example.com:443"]'
gate --control /run/gate.ctl -l ./proxy.sock mode=0660
```

See [`docs/reference/cli-and-control.md`](https://github.com/x-tangent-lab/gate/blob/main/docs/reference/cli-and-control.md) or run `gate --help` for the complete flag list, `[proxy]` schema, `SIGHUP` reload rules, and `--control` protocol.

## Documentation

- **Documentation index & guide:** [`docs/README.md`](https://github.com/x-tangent-lab/gate/blob/main/docs/README.md), [`docs/guide.md`](https://github.com/x-tangent-lab/gate/blob/main/docs/guide.md)
- **Normative specification & ADRs:** [`docs/spec.md`](https://github.com/x-tangent-lab/gate/blob/main/docs/spec.md), [`docs/adr/`](https://github.com/x-tangent-lab/gate/blob/main/docs/adr)
- **CLI & control-socket reference:** [`docs/reference/cli-and-control.md`](https://github.com/x-tangent-lab/gate/blob/main/docs/reference/cli-and-control.md)
- **Agent-readable documentation:** [`llms.txt`](https://github.com/x-tangent-lab/gate/blob/main/llms.txt) and [`llms-full.txt`](https://github.com/x-tangent-lab/gate/blob/main/llms-full.txt)
- **Changelog & security:** [`CHANGELOG.md`](https://github.com/x-tangent-lab/gate/blob/main/CHANGELOG.md), [`SECURITY.md`](https://github.com/x-tangent-lab/gate/blob/main/SECURITY.md)

## Contributing & License

`gate` welcomes bug reports and feature requests via GitHub Issues and does not accept external pull requests (see [`CONTRIBUTING.md`](https://github.com/x-tangent-lab/gate/blob/main/CONTRIBUTING.md)). Dual-licensed under [`MIT`](https://github.com/x-tangent-lab/gate/blob/main/LICENSE-MIT) or [`Apache-2.0`](https://github.com/x-tangent-lab/gate/blob/main/LICENSE-APACHE).
