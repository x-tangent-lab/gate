# ADR 0002: Multi-Protocol Single-Socket Serving on `wire`

Scope: Explains why `gate` serves HTTP `CONNECT`, plain-HTTP page requests, and SOCKS 5 on the same listening socket using transport-agnostic buffered reading and `wire`'s event-loop data plane.

## Status

Accepted

## Context

Real programs configure `HTTPS_PROXY`, `HTTP_PROXY`, and `ALL_PROXY=socks5h://...` differently depending on tool and runtime, yet operators should not have to expose, configure, and synchronize separate proxy sockets and rule sets for each protocol. Furthermore, `gate` must work uniformly over TCP, Unix domain sockets, and Linux `AF_VSOCK` without duplicating socket event loops or zero-copy forwarding machinery.

## Decision

1. **Single-socket first-byte protocol detection:** A leading byte of `0x05` dispatches to SOCKS 5; any other leading byte dispatches to HTTP (`CONNECT` vs plain-HTTP forward-proxy request). All three protocols share one listener, one `RuleSet`/`Policy`, one `Authenticator`, and one `Report` stream.
2. **Transport-agnostic `Buffered` reader instead of `peek()`:** Protocol detection, HTTP/SOCKS client handshakes, and upstream proxy handshakes all read through `proxy::Buffered`, which retains any trailing bytes read past the handshake (pipelined client payloads or server-first upstream banners) and hands them to `wire::Connection::prepend` and `prepend_to_client`. This avoids `TcpStream::peek`, which does not exist uniformly across Unix sockets and `AF_VSOCK`.
3. **Delegate all data-plane I/O to `wire`:** `gate` implements strictly proxy protocol semantics (parsing, auth, policy, dialing, answering, reporting) and delegates listening loops, cached worker pools, panic isolation, byte copying (`epoll` + `splice(2)` on Linux, `kqueue` on macOS), half-close, `idle_limit`, `max_duration`, `max_bytes`, `Keepalive`, `Stats`, `close`, and `drain` to `x-tangent-lab-wire`.

## Alternatives Considered

- **Separate listeners for HTTP and SOCKS 5:** rejected because callers would have to plumb multiple ports/sockets and keep two independent rule sets synchronized.
- **Re-implementing an `epoll`/`kqueue` loop inside `gate`:** rejected because it violates one-place-for-everything and duplicates `wire`'s tested L4 engine.

## Consequences

- Any transport supported by `wire` (TCP, Unix domain sockets, and on Linux `AF_VSOCK`) works identically as both a `gate` listener and an upstream proxy transport with zero data-plane duplication.
- Clients that pipeline data immediately after `CONNECT` or SOCKS 5 requests, and servers that emit banners immediately on connect (such as SSH), work losslessly across all transports.

## Reversal Threshold

Revisit only if a supported future client protocol collides with leading byte `0x05` (none of HTTP/1.x methods start with `0x05`) or requires HTTP/2+ multiplexing over a single client-to-proxy TCP connection.
