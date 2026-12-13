//! What a proxy does with one connection before any byte is copied: it reads
//! the connection's request, evaluates policy and rules, connects directly or
//! via an upstream proxy, and answers.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use wire::Keepalive;
use wire::tcp;
use wire::vsock::VsockStream;

use crate::allow::{self, RuleSet, Verdict};
use crate::http::{Asked, END};
use crate::{
    Decision, Destination, Overrides, Protocol, Refusal, Request, Upstream, UpstreamScheme, http,
    socks,
};

/// Caller-supplied custom policy callback type.
pub(crate) type PolicyFn = dyn Fn(Request<'_>) -> Decision + Send + Sync;

/// Per-proxy immutable dialing and transport settings shared across connections.
pub(crate) struct Settings {
    pub request_limit: Duration,
    pub connect_limit: Duration,
    pub max_duration: Option<Duration>,
    pub max_bytes: Option<u64>,
    pub keepalive: Option<Keepalive>,
    pub source: Option<IpAddr>,
    pub through: Option<Upstream>,
}

/// A client stream before handoff to `wire`: supports blocking reads with a
/// timeout, writes, and optional peer address lookup across TCP, Unix domain
/// sockets, and Linux `AF_VSOCK`.
pub(crate) trait ClientStream: Read + Write {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()>;
    fn peer_label(&self) -> Option<String>;
}

impl ClientStream for &TcpStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, dur)
    }

    fn peer_label(&self) -> Option<String> {
        self.peer_addr().ok().map(|addr| addr.to_string())
    }
}

impl ClientStream for &UnixStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, dur)
    }

    fn peer_label(&self) -> Option<String> {
        self.peer_addr()
            .ok()
            .and_then(|addr| addr.as_pathname().map(|p| p.display().to_string()))
    }
}

impl ClientStream for &VsockStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        VsockStream::set_read_timeout(self, dur)
    }

    fn peer_label(&self) -> Option<String> {
        self.peer_addr().ok().map(|addr| addr.to_string())
    }
}

/// Buffered reader over a [`ClientStream`] that detects the protocol without
/// `peek()` and retains any trailing bytes read past the request so they can
/// be handed to `wire::Connection::prepend`.
pub(crate) struct Buffered<S> {
    stream: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S: ClientStream> Buffered<S> {
    pub(crate) fn new(stream: S) -> Buffered<S> {
        Buffered {
            stream,
            buf: Vec::new(),
            pos: 0,
        }
    }

    /// Reads at least one byte before `deadline` without consuming it, and
    /// returns the first byte.
    fn peek_first(&mut self, deadline: Instant) -> Option<u8> {
        if let Some(&first) = self.buf.get(self.pos) {
            return Some(first);
        }
        let mut chunk = [0u8; 1024];
        let count = self.read_some(&mut chunk, deadline)?;
        self.buf.extend_from_slice(&chunk[..count]);
        self.buf.get(self.pos).copied()
    }

    /// Reads an HTTP request head ending in `\r\n\r\n` of at most `max_len`
    /// bytes before `deadline`. Bytes read past `\r\n\r\n` remain buffered.
    pub(crate) fn read_http_head(&mut self, max_len: usize, deadline: Instant) -> Option<Vec<u8>> {
        let mut searched = self.pos;
        let mut chunk = [0u8; 1024];
        loop {
            let buffered = self.buf.len() - self.pos;
            let limit = self.pos + buffered.min(max_len);
            if let Some(at) = self.buf[searched..limit]
                .windows(END.len())
                .position(|window| window == END)
            {
                let end = searched + at + END.len();
                let head = self.buf[self.pos..end].to_vec();
                self.pos = end;
                self.clear_read_timeout().ok()?;
                return Some(head);
            }
            if buffered >= max_len {
                return None;
            }
            // The end marker may span the boundary between the previous data
            // and the next chunk.
            searched = self.buf.len().saturating_sub(END.len() - 1).max(self.pos);
            let room = (max_len - buffered).min(chunk.len());
            let count = self.read_some(&mut chunk[..room], deadline)?;
            self.buf.extend_from_slice(&chunk[..count]);
        }
    }

    /// Reads exactly `out.len()` bytes before `deadline`, taking buffered
    /// bytes first and reading any remainder directly from the stream.
    pub(crate) fn take_exact(&mut self, out: &mut [u8], deadline: Instant) -> Option<()> {
        let mut taken = 0;
        let available = self.buf.len() - self.pos;
        if available > 0 {
            let from_buf = available.min(out.len());
            out[..from_buf].copy_from_slice(&self.buf[self.pos..self.pos + from_buf]);
            self.pos += from_buf;
            taken = from_buf;
        }
        while taken < out.len() {
            let count = self.read_some(&mut out[taken..], deadline)?;
            taken += count;
        }
        Some(())
    }

    /// Reads at least one byte into `dst` before `deadline`, retrying `EINTR`.
    fn read_some(&mut self, dst: &mut [u8], deadline: Instant) -> Option<usize> {
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())?;
            self.stream.set_read_timeout(Some(left)).ok()?;
            match self.stream.read(dst) {
                Ok(0) => return None,
                Ok(count) => return Some(count),
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
    }

    pub(crate) fn clear_read_timeout(&self) -> io::Result<()> {
        self.stream.set_read_timeout(None)
    }

    pub(crate) fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes)
    }

    /// Returns any unread trailing bytes already read past the request.
    fn into_leftover(self) -> Vec<u8> {
        if self.pos < self.buf.len() {
            self.buf[self.pos..].to_vec()
        } else {
            Vec::new()
        }
    }
}

/// A dialed connection, any trailing client bytes already buffered past the
/// proxy request, the resolved IP when known, and any per-connection overrides.
pub(crate) struct Connected {
    pub stream: TcpStream,
    pub leftover: Vec<u8>,
    pub resolved: Option<IpAddr>,
    pub overrides: Overrides,
}

/// Outcome of reading one client's proxy request and attempting to reach its
/// destination.
pub(crate) struct Opened {
    pub peer: Option<String>,
    pub protocol: Option<Protocol>,
    pub destination: Option<Destination>,
    pub outcome: Result<Connected, Refusal>,
}

/// Opens the destination that `client` asks for. Returns metadata and either
/// the dialed connection (plus buffered trailing bytes and overrides) or the
/// refusal reason. The client has been answered either way, or its destination
/// is about to answer it.
pub(crate) fn open<S: ClientStream>(
    number: u64,
    rules: &RuleSet,
    settings: &Settings,
    policy: Option<&PolicyFn>,
    stopping: &AtomicBool,
    client: S,
) -> Opened {
    let peer = client.peer_label();
    let deadline = Instant::now() + settings.request_limit;
    let mut client = Buffered::new(client);
    let (speech, saw_byte) = Speech::of(&mut client, deadline);
    let asked = match speech.read(&mut client, deadline) {
        Ok(asked) => asked,
        Err((refusal, answered)) => {
            if !answered {
                speech.answer(&mut client, Some(&refusal));
            }
            let protocol = match (speech, saw_byte) {
                (Speech::Socks, _) => Some(Protocol::Socks5),
                (Speech::Http, true) => Some(Protocol::Http),
                (Speech::Http, false) => None,
            };
            return Opened {
                peer,
                protocol,
                destination: None,
                outcome: Err(refusal),
            };
        }
    };
    let protocol = match (&speech, asked.page.is_some()) {
        (Speech::Socks, _) => Protocol::Socks5,
        (Speech::Http, true) => Protocol::Http,
        (Speech::Http, false) => Protocol::HttpConnect,
    };

    let decision = match policy {
        Some(decide) => decide(Request {
            connection: number,
            peer: peer.as_deref(),
            protocol,
            destination: &asked.destination,
        }),
        None => Decision::Defer,
    };

    let (policy_allowed, overrides) = match decision {
        Decision::Allow => (true, Overrides::default()),
        Decision::AllowWith(overrides) => (true, overrides),
        Decision::Defer => (false, Overrides::default()),
        Decision::Refuse(refusal) => {
            speech.answer(&mut client, Some(&refusal));
            return Opened {
                peer,
                protocol: Some(protocol),
                destination: Some(asked.destination),
                outcome: Err(refusal),
            };
        }
    };

    let reached =
        reach(rules, settings, stopping, &asked, policy_allowed).and_then(|(stream, resolved)| {
            // A request for a page goes on to its destination (origin form
            // directly or via SOCKS 5; proxy form with optional auth via HTTP
            // upstream). The proxy answers every other request, and this one
            // too when it cannot go on.
            if let Some(page) = asked.page.as_ref() {
                let bytes: &[u8];
                let owned: Vec<u8>;
                match &settings.through {
                    Some(upstream) if upstream.scheme == UpstreamScheme::Http => {
                        if let Some(creds) = &upstream.credentials {
                            owned = http::with_proxy_authorization(&page.for_a_proxy, creds);
                            bytes = &owned;
                        } else {
                            bytes = &page.for_a_proxy;
                        }
                    }
                    _ => {
                        bytes = &page.for_its_server;
                    }
                }
                if let Err(error) = (&stream).write_all(bytes) {
                    return Err(Refusal::Unreachable(error));
                }
            }
            Ok((stream, resolved))
        });

    if asked.page.is_none() || reached.is_err() {
        speech.answer(&mut client, reached.as_ref().err());
    }
    let leftover = client.into_leftover();
    Opened {
        peer,
        protocol: Some(protocol),
        destination: Some(asked.destination),
        outcome: reached.map(|(stream, resolved)| Connected {
            stream,
            leftover,
            resolved,
            overrides,
        }),
    }
}

/// What a client speaks to the proxy.
enum Speech {
    Http,
    Socks,
}

impl Speech {
    /// What a client speaks, which the first byte it sends tells. The byte
    /// stays in the buffer. Returns `(speech, saw_any_byte)`.
    fn of<S: ClientStream>(client: &mut Buffered<S>, deadline: Instant) -> (Speech, bool) {
        match client.peek_first(deadline) {
            Some(socks::VERSION) => (Speech::Socks, true),
            Some(_) => (Speech::Http, true),
            None => (Speech::Http, false),
        }
    }

    /// Reads the request that the client opens its connection with.
    /// Returns `(refusal, already_answered)` on error.
    fn read<S: ClientStream>(
        &self,
        client: &mut Buffered<S>,
        deadline: Instant,
    ) -> Result<Asked, (Refusal, bool)> {
        match self {
            Speech::Http => http::read(client, deadline).map_err(|refusal| (refusal, false)),
            Speech::Socks => socks::read(client, deadline)
                .map(|destination| Asked {
                    destination,
                    page: None,
                })
                .map_err(|err| (err.refusal, err.answered)),
        }
    }

    /// Answers the request of the client.
    fn answer<S: ClientStream>(&self, client: &mut Buffered<S>, refusal: Option<&Refusal>) {
        match self {
            Speech::Http => http::answer(client, refusal),
            Speech::Socks => socks::answer(client, refusal),
        }
    }
}

/// Connects to `address`, optionally binding the outbound socket to `source`.
fn dial(address: SocketAddr, source: Option<IpAddr>, limit: Duration) -> io::Result<TcpStream> {
    match source {
        Some(source) => tcp::connect_from(source, address, limit),
        None => TcpStream::connect_timeout(&address, limit),
    }
}

/// Connects to a destination that policy/rules allow: directly, or via an
/// upstream HTTP or SOCKS 5 proxy. Returns the stream and resolved IP (when
/// known locally).
fn reach(
    rules: &RuleSet,
    settings: &Settings,
    stopping: &AtomicBool,
    asked: &Asked,
    policy_allowed: bool,
) -> Result<(TcpStream, Option<IpAddr>), Refusal> {
    let Destination { host, port } = &asked.destination;
    if !policy_allowed {
        match rules.check(host, *port) {
            Verdict::Allowed => {}
            Verdict::NotListed => return Err(Refusal::NotListed),
            Verdict::Denied => return Err(Refusal::Denied),
        }
    }

    if let Some(upstream) = &settings.through {
        return match upstream.scheme {
            UpstreamScheme::Http => {
                let stream = through_http(upstream, asked, settings, stopping)
                    .map_err(Refusal::Unreachable)?;
                Ok((stream, None))
            }
            UpstreamScheme::Socks5h => {
                let stream = through_socks5(upstream, &asked.destination, None, settings, stopping)
                    .map_err(Refusal::Unreachable)?;
                Ok((stream, None))
            }
            UpstreamScheme::Socks5 => {
                let resolved = resolve_allowed(rules, &asked.destination, policy_allowed)?;
                let mut last_error = None;
                for addr in resolved {
                    if stopping.load(Ordering::Acquire) {
                        return Err(Refusal::Unreachable(io::Error::new(
                            ErrorKind::Interrupted,
                            "gate is stopping",
                        )));
                    }
                    match through_socks5(
                        upstream,
                        &asked.destination,
                        Some(addr.ip()),
                        settings,
                        stopping,
                    ) {
                        Ok(stream) => return Ok((stream, Some(addr.ip()))),
                        Err(err) => last_error = Some(err),
                    }
                }
                Err(Refusal::Unreachable(last_error.unwrap_or_else(|| {
                    io::Error::new(ErrorKind::NotFound, "destination has no address")
                })))
            }
        };
    }

    let allowed = resolve_allowed(rules, &asked.destination, policy_allowed)?;
    let mut last_error: Option<io::Error> = None;
    for address in allowed {
        if stopping.load(Ordering::Acquire) {
            return Err(Refusal::Unreachable(io::Error::new(
                ErrorKind::Interrupted,
                "gate is stopping",
            )));
        }
        // The connection goes to the address that was just checked, so the
        // name cannot lead somewhere else in between.
        match dial(address, settings.source, settings.connect_limit) {
            Ok(reached) => return Ok((reached, Some(address.ip()))),
            Err(error) => last_error = Some(error),
        }
    }
    Err(Refusal::Unreachable(last_error.unwrap_or_else(|| {
        io::Error::new(ErrorKind::NotFound, "destination has no address")
    })))
}

/// Resolves `destination` and filters out any resolved addresses forbidden by
/// `deny` rules or local-address safety checks.
fn resolve_allowed(
    rules: &RuleSet,
    destination: &Destination,
    policy_allowed: bool,
) -> Result<Vec<SocketAddr>, Refusal> {
    let Destination { host, port } = destination;
    let asked_ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    let addresses = (host.as_str(), *port)
        .to_socket_addrs()
        .map_err(Refusal::Unreachable)?;
    let mut allowed = Vec::new();
    let mut saw_denied = false;
    let mut saw_local = false;
    for address in addresses {
        let canonical = address.ip().to_canonical();
        if !policy_allowed && rules.denies_address(canonical, *port) {
            saw_denied = true;
            continue;
        }
        if allow::is_local(canonical) {
            let explicit_by_policy = policy_allowed && asked_ip == Some(canonical);
            if !explicit_by_policy && !rules.allows_local_address(canonical, *port) {
                saw_local = true;
                continue;
            }
        }
        allowed.push(address);
    }
    if !allowed.is_empty() {
        Ok(allowed)
    } else if saw_denied {
        Err(Refusal::Denied)
    } else if saw_local {
        Err(Refusal::Local)
    } else {
        Err(Refusal::Unreachable(io::Error::new(
            ErrorKind::NotFound,
            "destination has no address",
        )))
    }
}

/// Dials an upstream proxy TCP connection across its resolved addresses.
fn dial_upstream(
    upstream: &Upstream,
    settings: &Settings,
    stopping: &AtomicBool,
) -> io::Result<TcpStream> {
    let mut unreachable = io::Error::new(ErrorKind::NotFound, "the proxy has no address");
    for address in (
        upstream.destination.host.as_str(),
        upstream.destination.port,
    )
        .to_socket_addrs()?
    {
        if stopping.load(Ordering::Acquire) {
            return Err(io::Error::new(ErrorKind::Interrupted, "gate is stopping"));
        }
        match dial(address, settings.source, settings.connect_limit) {
            Ok(connected) => return Ok(connected),
            Err(error) => unreachable = error,
        }
    }
    Err(unreachable)
}

/// Connects through an upstream HTTP proxy (`CONNECT` or plain HTTP).
fn through_http(
    other: &Upstream,
    asked: &Asked,
    settings: &Settings,
    stopping: &AtomicBool,
) -> io::Result<TcpStream> {
    let reached = dial_upstream(other, settings, stopping)?;
    if asked.page.is_some() {
        return Ok(reached);
    }
    let destination = &asked.destination;
    let auth = other
        .credentials
        .as_ref()
        .map(http::proxy_authorization)
        .unwrap_or_default();
    let request = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n{auth}\r\n");
    (&reached).write_all(request.as_bytes())?;
    let silent = || {
        io::Error::new(
            ErrorKind::TimedOut,
            "the proxy it goes out through said nothing",
        )
    };
    let answer = http::read_upstream_head(&reached, Instant::now() + settings.connect_limit)
        .ok_or_else(silent)?;
    parse_connect_answer(&answer)?;
    Ok(reached)
}

/// Connects through an upstream SOCKS 5 proxy (`socks5h://` or `socks5://`).
fn through_socks5(
    other: &Upstream,
    destination: &Destination,
    resolved: Option<IpAddr>,
    settings: &Settings,
    stopping: &AtomicBool,
) -> io::Result<TcpStream> {
    let reached = dial_upstream(other, settings, stopping)?;
    let deadline = Instant::now() + settings.connect_limit;
    socks::connect_upstream(
        &reached,
        destination,
        resolved,
        other.credentials.as_ref(),
        deadline,
    )?;
    Ok(reached)
}

/// Checks that an upstream HTTP proxy's `CONNECT` response has an HTTP/1.0 or
/// HTTP/1.1 2xx status line.
fn parse_connect_answer(answer: &[u8]) -> io::Result<()> {
    let first_line = answer
        .split(|byte| *byte == b'\r' || *byte == b'\n')
        .next()
        .unwrap_or_default();
    let mut parts = first_line.splitn(3, |byte| *byte == b' ');
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    let valid_version = version == b"HTTP/1.0" || version == b"HTTP/1.1";
    let valid_status = status.len() == 3 && status.iter().all(u8::is_ascii_digit);
    if valid_version && valid_status && status[0] == b'2' {
        Ok(())
    } else {
        let shown = if status.is_empty() {
            String::from_utf8_lossy(first_line)
        } else {
            String::from_utf8_lossy(status)
        };
        Err(io::Error::other(format!(
            "the proxy it goes out through answered {shown}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_connect_status_lines() {
        assert!(parse_connect_answer(b"HTTP/1.1 200 Connection established\r\n\r\n").is_ok());
        assert!(parse_connect_answer(b"HTTP/1.0 200 OK\r\n\r\n").is_ok());
        assert!(parse_connect_answer(b"HTTP/1.1 200\r\n\r\n").is_ok());
        assert!(parse_connect_answer(b"HTTP/1.1 204 \r\n\r\n").is_ok());

        for bad in [
            b"HTTP/1.1 403 Forbidden\r\n\r\n".as_slice(),
            b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
            b"HTTP/1.1 2ab Weird\r\n\r\n",
            b"GARBAGE 200 OK\r\n\r\n",
            b"HTTP/1.1\r\n\r\n",
        ] {
            assert!(parse_connect_answer(bad).is_err(), "{bad:?}");
        }
    }
}
