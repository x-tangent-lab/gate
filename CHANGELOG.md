# Changelog

Notable changes to `gate` across its HTTP/SOCKS 5 allowlist proxy library, serialization layer, platform support, and optional CLI daemon.

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning 2.0.0](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-28

Initial public pre-release.

### Added
- **Multi-protocol allowlist proxy library (`x-tangent-lab-gate`):** Serves HTTP `CONNECT`, plain-HTTP forward-proxy requests (rewritten in origin form with hop-by-hop headers stripped and `Host:` derived strictly from the URL), and SOCKS 5 (RFC 1928 + RFC 1929) on the same `TcpListener`, `UnixListener`, or Linux `vsock::VsockListener` over `x-tangent-lab-wire` (`0.1.0`).
- **O(1)-indexed rules, local-address protection, and extensibility:** Validated `Destination`, `PortSpec` (including inclusive port ranges `start-end`), `Rule` (names, `*.domain`, IPs, IPv4/IPv6 CIDRs, `*`), `RuleSet` with `deny`-overrides-`allow` and post-DNS SSRF/local-address protection (`is_local`, dialing the checked IP directly), `Authenticator` (HTTP `407` Basic and SOCKS 5 RFC 1929), `Policy` (`decide`, `check_resolved`, per-connection `Overrides`), `Dialer` (`DirectDialer` and custom `Outbound` across TCP, Unix, and Linux `AF_VSOCK`), and upstream HTTP/SOCKS 5 (`socks5h://`, `socks5://`, `+unix://`, Linux `+vsock://`) proxy chaining preserving trailing/banner bytes.
- **Linux and macOS support:** Runs on Linux (`epoll` + `splice(2)`, `signalfd`/`eventfd`, `SO_REUSEPORT`, `AF_VSOCK`) and macOS (`kqueue`, async-signal-safe self-pipe signals and drain wakeups, `SO_REUSEPORT`; `AF_VSOCK` gated behind `#[cfg(target_os = "linux")]`).
- **Minimal default build, opt-in `serde`, and `gate` CLI (`--features command`):** Default library depends solely on `x-tangent-lab-wire`. `--features serde` serializes/deserializes `Proxy`, rules, upstreams, and `Report` using a built-in zero-dependency duration parser/formatter (no `humantime`). `--features command` builds the `gate` daemon powered by `x-tangent-lab-clic` (`0.1.2`) with TOML/JSON config layering, `GATE_*` env vars, secret redaction (`through_password`, `client_password`), bounded non-blocking `text`/NDJSON stdout output, `SIGHUP` reload, owner-only (`0o600`) multiplexed `--control` Unix socket (`rules`/`allow`/`deny`/`stats`/`close`/`drain`), and two-stage `SIGINT`/`SIGTERM` drain escalation.
- **Documentation & release hygiene:** `#![warn(missing_docs)]` rustdoc coverage, dual `MIT OR Apache-2.0` licensing, specification, user guide, CLI/control reference, ADRs (`docs/`), architecture diagram, agent-readable bundles (`llms.txt`, `llms-full.txt`), `deny.toml` policy, GitHub-hosted Linux + macOS CI via pinned `cimple`, and keyless crates.io OIDC + SLSA-attested Linux (`x86_64-unknown-linux-musl`) and macOS (`aarch64-apple-darwin`) CLI binaries.
