# ADR 0004: Minimal Default Library, Opt-In `serde`, and Non-Blocking `clic` Daemon

Scope: Explains why `gate`'s default feature set depends solely on `wire`, why `serde` and `command` are separate opt-in features with a zero-dependency duration codec, and why the CLI decouples stdout, control sockets, and signals from the proxy data plane.

## Status

Accepted

## Context

Library consumers embedding `gate` should not pay compile time, binary size, or supply-chain exposure for CLI parsing or serialization crates they do not use. Meanwhile, the standalone `gate` daemon must stay responsive under stalled stdout pipes, stalled control clients, live `SIGHUP` reloads, and graceful or escalated shutdowns on both Linux and macOS without pulling in unmaintained duration crates (`RUSTSEC-2026-0542`).

## Decision

1. **Three minimal feature tiers (`default = []`):**
   - Default library depends solely on `x-tangent-lab-wire`.
   - `serde` adds only `serde` for serializing/deserializing `Proxy`, rules, upstreams, and `Report`.
   - `command` builds the `gate` binary with `x-tangent-lab-clic`, `libc`, and `rustix` (zero `serde`).
2. **Zero-dependency duration parser and lossless formatter (`src/duration.rs`):** Shared by `serde` and `command`, eliminating both `humantime` and `humantime-serde` and clearing `RUSTSEC-2026-0542` with zero external crates.
3. **Hardened non-blocking daemon (`src/main.rs`, `src/output.rs`, `src/control.rs`):**
   - Stdout lines (`text` or NDJSON) flow through a dedicated writer thread with a bounded `4,096`-line queue, overflow `dropped` counters, and a `250ms` shutdown flush bound so a stalled pipe never blocks connections or exit.
   - `--control <path>` binds an owner-only (`0o600`) non-blocking multiplexed Unix socket (up to `64` clients, `8 KiB` line cap, `256 KiB` per-client reply buffer cap) polled on the main loop alongside signals (`signalfd` + `eventfd` on Linux; async-signal-safe `sigaction` + non-blocking `FD_CLOEXEC` self-pipes on macOS).
   - `SIGINT`/`SIGTERM` with `--drain` drains on background threads while continuing to poll signals so a second signal escalates immediately via `Handle::stop()` without skipping final reports or inode-verified Unix socket cleanup.

## Alternatives Considered

- **Enabling `serde` or `command` by default:** rejected because library embedders should pull only `wire` by default.
- **Keeping `humantime` / `humantime-serde`:** rejected because `RUSTSEC-2026-0542` marks `humantime` unmaintained and fails `cargo deny check`.
- **Blocking `println!` and blocking per-client control accept:** rejected because a slow stdout reader or half-written control line could stall proxy workers or prevent `SIGTERM` shutdown.

## Consequences

- Default library builds stay fast and dependency-minimal; `cargo deny check` passes with zero advisories across `--all-features`.
- The `gate` daemon remains strictly built on the public library API with zero proxy capabilities hidden from library users.

## Reversal Threshold

Revisit only if `gate` needs asynchronous structured sink plugins (e.g. syslog/OTLP) beyond stdout `text`/NDJSON, which should remain outside the core CLI scope or behind a dedicated feature.
