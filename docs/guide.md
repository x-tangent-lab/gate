# `gate` Guide

This guide explains when to use each `gate` capability and provides idiomatic recipes for both the Rust library and the optional `gate` CLI daemon. For the normative contract, see [`spec.md`](spec.md). For full CLI flags, `SIGHUP` reload rules, and the `--control` socket protocol, see [`reference/cli-and-control.md`](reference/cli-and-control.md).

---

## Quick Decision Guide

1. **You want a static or live-updatable allow/deny proxy on a TCP, Unix, or Linux `AF_VSOCK` socket:**
   - Configure a `Proxy` with `allow` and `deny` `Rule`s (names, `*.domain`, IPs, CIDRs, `*`, single ports or inclusive ranges `8000-8999`) and call `gate::serve(listener, proxy, |report| ...)`.
   - Swap rules at runtime via `gate.allow(...)`, `gate.deny(...)`, `gate.rules(...)`, or a clonable `Gate::handle()`.
2. **You need per-connection authorization, dynamic routing, or custom post-DNS IP checks:**
   - Implement `Policy` (`Server::new(proxy).policy(...)`) to return `Decision::Allow`, `Decision::AllowWith(Overrides)` (overriding `idle_limit`, `max_duration`, `max_bytes`, `keepalive`, `source`, or `through`), `Decision::Refuse`, or `Decision::Defer` to the compiled `RuleSet`.
   - Override `Policy::check_resolved` to allow or veto individual resolved IPs after DNS lookup.
3. **You want proxy clients to authenticate with username/password:**
   - Attach an `Authenticator` (`Server::authenticator` or `Server::authenticator_fn`) to enforce HTTP Basic (`407`) and SOCKS 5 RFC 1929 auth, propagating `identity` onto `Request` and `Report`.
4. **You want outbound traffic to dial a custom transport (Unix socket, Linux `AF_VSOCK`, or custom tunnel):**
   - Implement `Dialer` (`Server::dialer`) returning `Dialed::new(Outbound::...)`, or set `Proxy::through(Upstream)` for upstream HTTP / SOCKS 5 proxies over TCP, Unix, or Linux `AF_VSOCK`.
5. **You want a ready-made proxy daemon with TOML/JSON configs, `SIGHUP` reload, JSON audit logs, and `--control`:**
   - Build or install with `--features command` and run `gate`.

---

## Library Recipes

### Recipe 1 — Allowlist proxy with `deny` overrides, port ranges, and live updates

`RuleSet` evaluates `deny` before `allow`, indexes exact names, subdomains, and IPs in O(1), and blocks local/private destinations unless explicitly allowed by an IP or CIDR rule.

```rust,no_run
use std::io;
use std::net::TcpListener;
use std::time::Duration;

use gate::{Event, PortSpec, Proxy, Rule, Server};

fn main() -> io::Result<()> {
    let proxy = Proxy::new()
        .allow([
            Rule::name("api.example.com", 443).unwrap(),
            Rule::subdomain("example.net", PortSpec::range(8000, 8999).unwrap()).unwrap(),
            "10.0.0.0/8:443".parse().unwrap(),
        ])
        .deny([Rule::name("internal.example.net", PortSpec::ANY).unwrap()])
        .max_connections(256)
        .idle_limit(Duration::from_secs(60))
        .max_duration(Duration::from_secs(600))
        .max_bytes(64 * 1024 * 1024);

    let listener = TcpListener::bind("127.0.0.1:3128")?;
    let gate = Server::new(proxy)
        .on_report(|report| match &report.event {
            Event::Refused(why) => eprintln!("refused #{}: {why}", report.connection),
            Event::Ended { sent, received, reason, .. } => {
                println!("ended #{}: {sent}B/{received}B ({reason:?})", report.connection);
            }
            _ => {}
        })
        .serve(listener)?;

    // Tighten or update rules live from any thread via Handle.
    let handle = gate.handle();
    handle.allow(vec![Rule::name("api.example.com", 443).unwrap()]);

    let final_stats = gate.drain(Some(Duration::from_secs(5)));
    println!("served {} joined connections", final_stats.joined);
    Ok(())
}
```

### Recipe 2 — Client authentication, custom `Policy`, and per-connection routing

Combine `Authenticator` with `Policy` to make identity-aware decisions, override per-connection byte/time limits or outbound `through`/`source`, and inspect resolved IPs in `check_resolved`.

```rust,no_run
use std::io;
use std::net::{IpAddr, TcpListener};
use std::time::Duration;

use gate::{Decision, Destination, Overrides, Policy, Proxy, Refusal, Request, Server, Upstream};

struct TenantPolicy {
    egress: Upstream,
}

impl Policy for TenantPolicy {
    fn decide(&self, req: &Request<'_>) -> Decision {
        match req.identity {
            Some("premium") => Decision::AllowWith(
                Overrides::new()
                    .idle_limit(Some(Duration::from_secs(120)))
                    .through(Some(self.egress.clone())),
            ),
            Some("restricted") => Decision::Defer, // Fall back to the live RuleSet.
            _ => Decision::Refuse(Refusal::Denied),
        }
    }

    fn check_resolved(&self, _req: &Request<'_>, ip: IpAddr) -> Option<bool> {
        // Veto a specific address even if otherwise permitted.
        if ip == "203.0.113.9".parse::<IpAddr>().unwrap() {
            return Some(false);
        }
        None // Apply built-in deny and local-address protection.
    }
}

fn main() -> io::Result<()> {
    let egress = Upstream::socks5h(Destination::new("egress.example.com", 1080).unwrap());
    let listener = TcpListener::bind("127.0.0.1:3128")?;
    let _gate = Server::new(Proxy::new())
        .authenticator_fn(|user, pass| match (user, pass) {
            ("premium", "p-secret") => Some("premium".into()),
            ("restricted", "r-secret") => Some("restricted".into()),
            _ => None,
        })
        .policy(TenantPolicy { egress })
        .serve(listener)?;
    Ok(())
}
```

### Recipe 3 — Custom `Dialer` routing selected hosts to a Unix socket

Implement `Dialer` when an allowed destination should be dialed over a non-TCP transport (such as a local Unix socket or Linux `AF_VSOCK`) while falling back to `DirectDialer` for everything else.

```rust,no_run
use std::io;
use std::net::TcpListener;
use std::os::unix::net::UnixStream;

use gate::{DialContext, Dialed, Dialer, DirectDialer, Proxy, Refusal, Rule, Server};

struct HybridDialer;

impl Dialer for HybridDialer {
    fn dial(&self, ctx: &DialContext<'_>) -> Result<Dialed, Refusal> {
        if ctx.request.destination.host() == "service.internal" {
            let stream = UnixStream::connect("/run/service.sock").map_err(Refusal::Unreachable)?;
            return Ok(Dialed::new(stream));
        }
        DirectDialer.dial(ctx)
    }
}

fn main() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:3128")?;
    let _gate = Server::new(Proxy::new().allow([Rule::name("service.internal", 80).unwrap()]))
        .dialer(HybridDialer)
        .serve(listener)?;
    Ok(())
}
```

### Recipe 4 — Chaining through an upstream proxy over TCP or Unix

Configure `Proxy::through` with an HTTP (`http://`, `http+unix://`), remote-DNS SOCKS 5 (`socks5h://`, `socks5h+unix://`), or local-DNS SOCKS 5 (`socks5://`, `socks5+unix://`) upstream (plus `+vsock://` on Linux):

- Use `socks5h://` or `http://` when the inner proxy has no DNS access and delegates name lookup to the outer proxy.
- Use `socks5://` when the inner proxy must resolve names locally and enforce `Policy::check_resolved`, `deny`, and `is_local` before forwarding the checked IP to the upstream.

### Recipe 5 — Reading `Proxy` configs and exporting `Report`s with `--features serde`

Enable `--features serde` to deserialize `Proxy` configurations from TOML, JSON, or YAML (including keepalive shorthand like `"30s"` and human-readable durations like `"250ms"` or `"5m"`) and serialize `Report` records for audit pipelines.

---

## Command Recipes (`--features command`)

### Run with layered config, NDJSON logs, and live control

```toml
# gate.toml
listen = "127.0.0.1:3128"
workers = 4

[proxy]
allow = ["api.example.com:443", "*.cdn.example.net:443"]
deny = ["blocked.cdn.example.net:*"]
max_connections = 512
idle_limit = "60s"
max_duration = "10m"
keepalive = "30s"
```

```bash
gate -c gate.toml --format json --drain 10s --control /run/gate.ctl
```

Inspect or mutate the running daemon without restarting:

```bash
printf 'rules\n' | nc -U /run/gate.ctl
printf 'allow api.example.com:443 docs.example.com:443\n' | nc -U /run/gate.ctl
printf 'stats\n' | nc -U /run/gate.ctl
printf 'close 42\n' | nc -U /run/gate.ctl
printf 'drain 5s\n' | nc -U /run/gate.ctl
```

Or edit `gate.toml` and send `SIGHUP` to swap `allow`/`deny`, rotate client auth credentials, and update Unix socket `mode` in place.
