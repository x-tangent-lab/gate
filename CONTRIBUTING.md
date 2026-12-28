# Contributing to `gate`

## Contribution Mode: Issues Only

`gate` is **open source, not open contribution**.

- **Welcome:** bug reports, edge-case reproductions, security reports (via [SECURITY.md](SECURITY.md)), and scoped feature proposals filed through [GitHub Issues](https://github.com/x-tangent-lab/gate/issues).
- **Not accepted:** external pull requests. Pull request creation is restricted to repository collaborators in GitHub settings so changes stay small, consistent, and tightly reviewed.

You are always free to fork and modify `gate` under the terms of `MIT OR Apache-2.0`.

## Filing a High-Signal Issue

Use the structured issue templates under `.github/ISSUE_TEMPLATE/`:

1. **Bug reports:** include the exact version, OS/kernel/toolchain, protocol/surface (`CONNECT`, plain HTTP, SOCKS 5, `RuleSet`/`Policy`, `Authenticator`, `Dialer`, upstream proxy, `serde`, or the `gate` CLI), minimal configuration or Rust reproduction, actual behavior, and expected behavior.
2. **Feature requests:** describe the concrete allowlist-proxy, authentication, policy, dialing, or daemon-lifecycle problem that cannot be expressed cleanly today and why it belongs inside `gate`'s scope.
3. **Security bugs:** never file a public issue; follow [SECURITY.md](SECURITY.md).
