# gate Documentation

Index of the guide, normative specification, CLI and control-socket reference, and architecture decision records for `gate`.

## Reading Path

- **Start here:** [`README.md`](../README.md) — overview, installation, architecture diagram, quick start, platform support, Cargo features, and CLI summary.
- **User guide & cookbook:** [`guide.md`](guide.md) — decision guide and end-to-end recipes for allow/deny rules, `Policy`, `Authenticator`, `Dialer`, upstream proxy chaining, `Handle` / `drain`, `serde`, and the `gate` CLI.
- **Normative specification:** [`spec.md`](spec.md) — complete contract for HTTP `CONNECT`, plain HTTP, SOCKS 5, rule and local-address enforcement, upstream proxies, reporting, the Rust library API, and the optional `gate` command.

## Reference Manuals

| Document | Scope |
|---|---|
| [`reference/cli-and-control.md`](reference/cli-and-control.md) | Complete `gate` CLI flags, shortcuts, `[proxy]` schema, secret redaction, text/NDJSON output events, `SIGHUP` reload rules, `--control` Unix socket protocol, signals, and exit codes. |

## Architecture Decision Records

| ADR | Decision |
|---|---|
| [`adr/0001-allowlist-default-deny-and-post-dns-local-checks.md`](adr/0001-allowlist-default-deny-and-post-dns-local-checks.md) | Refuse everything not explicitly allowed, enforce `deny` precedence and post-DNS local-address checks with an O(1)-indexed `RuleSet`, and connect directly to the checked IP. |
| [`adr/0002-multi-protocol-single-socket-on-wire.md`](adr/0002-multi-protocol-single-socket-on-wire.md) | Detect HTTP `CONNECT`, plain HTTP, and SOCKS 5 from the first byte on a single socket, buffer handshakes transport-agnostically, and hand off bytes to `wire`'s event-loop data plane. |
| [`adr/0003-extensible-auth-policy-and-dialer-traits.md`](adr/0003-extensible-auth-policy-and-dialer-traits.md) | Expose composable `Authenticator`, `Policy` (with post-DNS checks and per-connection `Overrides`), and `Dialer` traits over sealed value types and `#[non_exhaustive]` builders. |
| [`adr/0004-opt-in-serde-and-clic-command-daemon.md`](adr/0004-opt-in-serde-and-clic-command-daemon.md) | Keep the default crate library-only (`wire` alone), isolate `serde` and the `clic`-powered CLI behind opt-in features with zero-dependency durations, bounded async stdout, and non-blocking control multiplexing. |

## Code, Agent Bundles & Policies

- **Rust crate:** [`crates/gate/src/lib.rs`](../crates/gate/src/lib.rs), [`crates/gate/src/main.rs`](../crates/gate/src/main.rs)
- **Repository CI description:** [`ci.cimple`](../ci.cimple)
- **Agent bundles:** [`llms.txt`](../llms.txt), [`llms-full.txt`](../llms-full.txt)
- **Policies:** [`CHANGELOG.md`](../CHANGELOG.md), [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`GOVERNANCE.md`](../GOVERNANCE.md), [`SECURITY.md`](../SECURITY.md)
