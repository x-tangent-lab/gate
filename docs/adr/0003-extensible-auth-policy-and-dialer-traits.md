# ADR 0003: Extensible `Authenticator`, `Policy`, and `Dialer` Traits

Scope: Explains why `gate` structures extensibility around three narrow traits (`Authenticator`, `Policy`, `Dialer`) paired with sealed validated value types and `#[non_exhaustive]` builders.

## Status

Accepted

## Context

Static `allow`/`deny` lists cover common deployments, but embedded library callers often need tenant-aware authentication, dynamic per-request authorization, custom post-DNS IP filtering, per-connection limits or upstream routing overrides, or dialing non-TCP backends (Unix sockets, Linux `AF_VSOCK`, or custom tunnels) — without forcing every simple caller to write boilerplate or exposing unvalidated internal fields that break SemVer compatibility.

## Decision

1. **Three orthogonal traits on `Server`:**
   - `Authenticator` (`Server::authenticator` / `authenticator_fn`): verifies HTTP Basic or SOCKS 5 RFC 1929 credentials and produces an `identity: String` propagated to `Request` and `Report`.
   - `Policy` (`Server::policy` / `decide` / `serve_with`): evaluates a parsed `Request`, returning `Allow`, `AllowWith(Overrides)` (overriding `idle_limit`, `max_duration`, `max_bytes`, `keepalive`, `source`, or `through`), `Refuse`, or `Defer` (falling back to the live `RuleSet`), plus optional `check_resolved` for post-DNS IP allow/veto.
   - `Dialer` (`Server::dialer`, defaulting to `DirectDialer`): receives `DialContext` (exposing `check_address` and `is_stopping`) and returns `Dialed` wrapping any `Outbound` (`Tcp`, `Unix`, or Linux `Vsock`) plus optional `resolved` IP and `prepend_to_client` bytes.
2. **Sealed value types and `#[non_exhaustive]` structs/enums:** `Destination`, `PortSpec`, `Rule`, `Credentials` (redacted `Debug`), and `Upstream` validate invariants at construction/parse time behind private fields and getters. Extensible types (`Proxy`, `Overrides`, `Request`, `DialContext`, `Dialed`, `Report`, `Event`, `Refusal`, `ServerEvent`, `Target`, `UpstreamScheme`, `UpstreamTarget`, `Outbound`) are `#[non_exhaustive]` with fluent builders.
3. **Reusable `RuleSet` and panic isolation:** `RuleSet`, `Verdict`, and `is_local` are public so custom policies can compose with built-in matching. Panics inside decision hooks are isolated by `wire` and surfaced via `ServerEvent::DecisionPanicked`; panics inside `on_report` are caught so buggy observers never abort connections.

## Alternatives Considered

- **Single monolithic hook callback:** rejected because authentication happens *before* SOCKS 5 request parsing (RFC 1929 sub-negotiation), policy runs *after* request parsing, and dialing runs *after* authorization and DNS checks.
- **Public struct fields on `Destination`/`Rule`/`Upstream`:** rejected because direct struct construction could bypass hostname, port `0`, CIDR masking, or credential CR/LF validation.

## Consequences

- Simple callers still use `gate::serve(listener, Proxy::new().allow(...), report)` in a few lines, while advanced callers plug in only the traits they need.
- Additive fields, variants, and overrides remain source-compatible across minor releases.

## Reversal Threshold

Revisit only if an authentication scheme requires multi-round challenge/response negotiation beyond username/password (e.g. GSSAPI/Negotiate), which would require a stateful session authenticator interface.
