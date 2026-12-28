# Security Policy

## Supported Versions

Security fixes are released on the latest `0.x` minor release (and the latest major release once `1.0.0` is tagged).

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities privately through GitHub Security Advisories:

- https://github.com/x-tangent-lab/gate/security/advisories/new

Include as much of the following as you can:
- Affected component and version (HTTP `CONNECT`, plain-HTTP forwarding, SOCKS 5, `RuleSet`/`Policy` or post-DNS local-address enforcement, `Authenticator`, `Dialer`, upstream proxy forwarding, `serde` layer, or the `gate` CLI / `--control` socket / `SIGHUP` reload).
- Minimal reproduction configuration or Rust API invocation and OS/kernel details.
- Impact assessment (allowlist/denylist bypass, SSRF / local-address or DNS-rebinding bypass, HTTP request smuggling or header injection, authentication bypass or credential leakage in logs/`Debug`/`--print-config`, bypass of `max_connections`/`max_bytes`/`max_duration`/`idle_limit`/`request_limit` limits, `--control` socket permission or buffer-bound bypass, or Unix socket symlink/cleanup race).

## Response Timeline

- **Acknowledgement:** within 72 hours.
- **Triage & plan:** within 7 days.
- **Fix & coordinated disclosure:** we coordinate fix release and advisory publication with the reporter before publishing details.
