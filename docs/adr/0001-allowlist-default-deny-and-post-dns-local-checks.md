# ADR 0001: Allowlist Default-Deny and Post-DNS Local-Address Protection

Scope: Explains why `gate` refuses every destination by default, evaluates `deny` ahead of `allow` via an O(1)-indexed `RuleSet`, rejects non-canonical IPv4 and malformed HTTP/SOCKS inputs strictly, and checks resolved IPs before dialing them directly.

## Status

Accepted

## Context

An egress proxy protecting restricted clients faces two recurring bypass classes: DNS rebinding or hostile DNS records pointing an allowed domain at a loopback/private address (`127.0.0.1`, `169.254.169.254`, RFC 1918, `fc00::/7`), and parser differentials (legacy IPv4 notations like `127.1` or `0177.0.0.1`, mismatched `Host:` headers, bare CR/LF, or obs-fold request smuggling). Meanwhile, rule lists with thousands of entries must not regress per-connection handshake latency linearly.

## Decision

1. **Default-deny with `deny`-overrides-`allow`:** `RuleSet` compiles `allow` and `deny` rules into O(1) hash maps keyed on exact lowercase hostnames, dot-walked subdomain suffixes, and canonical IP addresses, plus compact CIDR and wildcard lists. Any matching `deny` rule overrides `allow` on both the requested destination and every resolved IP.
2. **Explicit opt-in for local and private addresses:** `*` in `allow` matches every domain name and every non-local IP, never local or private addresses (`is_local`). Local addresses are reachable only when explicitly permitted by an IP or CIDR `allow` rule (or `Policy::check_resolved` returning `Some(true)`).
3. **Post-DNS verification and pin-to-checked-IP dialing:** Direct connections and `socks5://` upstreams resolve names on `gate`'s side, filter every candidate IP through `Policy::check_resolved` (if installed) and `RuleSet` + `is_local`, and dial the verified `SocketAddr` directly so a second DNS lookup cannot redirect the socket.
4. **Strict canonical parsing:** Hostnames reject empty labels and legacy numeric IPv4 forms; HTTP heads are capped at `8192` bytes, reject bare `\r`/`\n` and leading obs-fold continuations, and plain-HTTP forwarding rewrites `Host:` strictly from the validated URL while stripping proxy and `Connection`-nominated hop-by-hop headers.

## Alternatives Considered

- **Linear rule scan on each connection:** rejected because 10,000-rule lists would turn handshakes into O(N) string scans; hash-indexed `RuleSet` keeps lookups O(1) and handles millions of checks per second.
- **Letting `TcpStream::connect((host, port))` resolve again after checking:** rejected because a second lookup introduces a classic DNS-rebinding TOCTOU window.
- **Allowing `*` to reach loopback/private IPs by default:** rejected because a single wildcard allow rule would silently expose local services and cloud metadata endpoints.

## Consequences

- Callers get SSRF and DNS-rebinding protection by default for direct and `socks5://` egress.
- When delegating remote DNS to an `http://` or `socks5h://` upstream proxy, post-DNS IP checks are necessarily the upstream proxy's responsibility (documented explicitly in `spec.md`).
- Because `gate` does not terminate TLS, hostname-only rules cannot prevent TLS domain fronting against a shared IP.

## Reversal Threshold

Revisit only if a future scope explicitly adds optional TLS interception or if `RuleSet` CIDR lists grow to tens of thousands of entries where a radix trie outperforms linear CIDR scan.
