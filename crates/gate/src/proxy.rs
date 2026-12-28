//! What a proxy does with one connection before any byte is copied: it reads
//! the connection's request, authenticates the client when configured,
//! evaluates policy and rules, dials directly or via an upstream proxy
//! (TCP, Unix, or `AF_VSOCK`), and answers.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use wire::Keepalive;
use wire::tcp;
#[cfg(target_os = "linux")]
use wire::vsock::VsockStream;

use crate::allow::{self, RuleSet, Verdict};
use crate::http::{Asked, END};
use crate::{
    Authenticator, Decision, Destination, DialContext, Dialed, Dialer, DirectDialer, Outbound,
    Overrides, Policy, Protocol, Refusal, Request, Upstream, UpstreamScheme, UpstreamTarget, http,
    socks,
};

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

/// A stream before handoff to `wire`: supports blocking reads with a timeout,
/// writes, and optional peer address lookup across TCP, Unix domain sockets,
/// and Linux `AF_VSOCK`.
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

#[cfg(target_os = "linux")]
impl ClientStream for &VsockStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        VsockStream::set_read_timeout(self, dur)
    }

    fn peer_label(&self) -> Option<String> {
        self.peer_addr().ok().map(|addr| addr.to_string())
    }
}

impl Read for &Outbound {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Outbound::Tcp(stream) => (&*stream).read(buf),
            Outbound::Unix(stream) => (&*stream).read(buf),
            #[cfg(target_os = "linux")]
            Outbound::Vsock(stream) => (&*stream).read(buf),
        }
    }
}

impl Write for &Outbound {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Outbound::Tcp(stream) => (&*stream).write(buf),
            Outbound::Unix(stream) => (&*stream).write(buf),
            #[cfg(target_os = "linux")]
            Outbound::Vsock(stream) => (&*stream).write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Outbound::Tcp(stream) => (&*stream).flush(),
            Outbound::Unix(stream) => (&*stream).flush(),
            #[cfg(target_os = "linux")]
            Outbound::Vsock(stream) => (&*stream).flush(),
        }
    }
}

impl ClientStream for &Outbound {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Outbound::Tcp(stream) => stream.set_read_timeout(dur),
            Outbound::Unix(stream) => stream.set_read_timeout(dur),
            #[cfg(target_os = "linux")]
            Outbound::Vsock(stream) => stream.set_read_timeout(dur),
        }
    }

    fn peer_label(&self) -> Option<String> {
        match self {
            Outbound::Tcp(stream) => stream.peer_label(),
            Outbound::Unix(stream) => stream.peer_label(),
            #[cfg(target_os = "linux")]
            Outbound::Vsock(stream) => stream.peer_label(),
        }
    }
}

/// Buffered reader over a [`ClientStream`] that detects protocols without
/// `peek()` and retains any trailing bytes read past a handshake so they can
/// be handed to `wire::Connection::prepend` or `prepend_to_client`.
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

    /// Reads an HTTP head ending in `\r\n\r\n` of at most `max_len` bytes
    /// before `deadline`. Bytes read past `\r\n\r\n` remain buffered.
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
                self.clear_read_timeout();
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

    /// Reads exactly `out.len()` bytes before `deadline`, preserving the I/O
    /// error kind for upstream proxy handshakes.
    pub(crate) fn take_exact_io(&mut self, out: &mut [u8], deadline: Instant) -> io::Result<()> {
        let mut taken = 0;
        let available = self.buf.len() - self.pos;
        if available > 0 {
            let from_buf = available.min(out.len());
            out[..from_buf].copy_from_slice(&self.buf[self.pos..self.pos + from_buf]);
            self.pos += from_buf;
            taken = from_buf;
        }
        while taken < out.len() {
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "the proxy it goes out through said nothing",
                ));
            };
            self.stream.set_read_timeout(Some(left))?;
            match self.stream.read(&mut out[taken..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "the proxy it goes out through closed the connection",
                    ));
                }
                Ok(count) => taken += count,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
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

    /// Best-effort cleanup of the handshake read timeout before handoff to
    /// `wire` (which switches the socket to non-blocking mode). Ignoring errors
    /// avoids discarding a complete handshake if a peer-closed Unix socket
    /// rejects `SO_RCVTIMEO` updates on macOS.
    pub(crate) fn clear_read_timeout(&self) {
        let _ = self.stream.set_read_timeout(None);
    }

    pub(crate) fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes)
    }

    /// Returns any unread trailing bytes already read past the handshake.
    pub(crate) fn into_leftover(self) -> Vec<u8> {
        if self.pos < self.buf.len() {
            self.buf[self.pos..].to_vec()
        } else {
            Vec::new()
        }
    }
}

/// A dialed connection, any trailing bytes already buffered in either
/// direction, the resolved IP when known, and any per-connection overrides.
pub(crate) struct Connected {
    pub stream: Outbound,
    pub leftover: Vec<u8>,
    pub prepend_to_client: Vec<u8>,
    pub resolved: Option<IpAddr>,
    pub overrides: Overrides,
}

/// Outcome of reading one client's proxy request and attempting to reach its
/// destination.
pub(crate) struct Opened {
    pub peer: Option<String>,
    pub identity: Option<String>,
    pub protocol: Option<Protocol>,
    pub destination: Option<Destination>,
    pub outcome: Result<Connected, Refusal>,
}

/// Opens the destination that `client` asks for. Returns metadata and either
/// the dialed connection (plus buffered trailing bytes and overrides) or the
/// refusal reason. The client has been answered either way, or its destination
/// is about to answer it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open<S: ClientStream>(
    number: u64,
    rules: &RuleSet,
    settings: &Settings,
    authenticator: Option<&dyn Authenticator>,
    policy: Option<&dyn Policy>,
    dialer: &dyn Dialer,
    stopping: &AtomicBool,
    client: S,
) -> Opened {
    let peer = client.peer_label();
    let deadline = Instant::now() + settings.request_limit;
    let mut client = Buffered::new(client);
    let (speech, saw_byte) = Speech::of(&mut client, deadline);
    let (asked, identity) = match speech.read(&mut client, authenticator, deadline) {
        Ok(pair) => pair,
        Err(ReadFailure {
            refusal,
            answered,
            identity,
        }) => {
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
                identity,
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

    // For HTTP, authenticate client Basic credentials when an authenticator is
    // installed (SOCKS 5 already authenticated during RFC 1929 handshake).
    let identity = match (&speech, authenticator) {
        (Speech::Http, Some(auth)) => {
            let verified = asked
                .basic_auth
                .as_ref()
                .and_then(|(user, pass)| auth.authenticate(user, pass));
            let Some(id) = verified else {
                let refusal = Refusal::AuthRequired;
                speech.answer(&mut client, Some(&refusal));
                return Opened {
                    peer,
                    identity: None,
                    protocol: Some(protocol),
                    destination: Some(asked.destination),
                    outcome: Err(refusal),
                };
            };
            Some(id)
        }
        _ => identity,
    };

    let request = Request {
        connection: number,
        peer: peer.as_deref(),
        identity: identity.as_deref(),
        protocol,
        destination: &asked.destination,
    };

    let decision = match policy {
        Some(policy) => policy.decide(&request),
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
                identity,
                protocol: Some(protocol),
                destination: Some(asked.destination),
                outcome: Err(refusal),
            };
        }
    };

    if !policy_allowed {
        let refusal = match rules.check(asked.destination.host(), asked.destination.port()) {
            Verdict::Allowed => None,
            Verdict::NotListed => Some(Refusal::NotListed),
            Verdict::Denied => Some(Refusal::Denied),
        };
        if let Some(refusal) = refusal {
            speech.answer(&mut client, Some(&refusal));
            return Opened {
                peer,
                identity,
                protocol: Some(protocol),
                destination: Some(asked.destination),
                outcome: Err(refusal),
            };
        }
    }

    let effective_through = match &overrides.through {
        Some(overridden) => overridden.as_ref(),
        None => settings.through.as_ref(),
    };
    let effective_source = match overrides.source {
        Some(overridden) => overridden,
        None => settings.source,
    };

    let dial_ctx = DialContext {
        request: &request,
        connect_limit: settings.connect_limit,
        source: effective_source,
        through: effective_through,
        plain_http: asked.page.is_some(),
        rules,
        policy,
        policy_allowed,
        stopping,
    };

    let reached = dialer.dial(&dial_ctx).and_then(|dialed| {
        // A request for a page goes on to its destination (origin form
        // directly or via SOCKS 5; proxy form with optional auth via HTTP
        // upstream). The proxy answers every other request, and this one
        // too when it cannot go on.
        if let Some(page) = asked.page.as_ref() {
            let bytes: &[u8];
            let owned: Vec<u8>;
            match effective_through {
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
            if let Err(error) = (&dialed.stream).write_all(bytes) {
                return Err(Refusal::Unreachable(error));
            }
        }
        Ok(dialed)
    });

    if asked.page.is_none() || reached.is_err() {
        speech.answer(&mut client, reached.as_ref().err());
    }
    let leftover = client.into_leftover();
    Opened {
        peer,
        identity,
        protocol: Some(protocol),
        destination: Some(asked.destination),
        outcome: reached.map(|dialed| Connected {
            stream: dialed.stream,
            leftover,
            prepend_to_client: dialed.prepend_to_client,
            resolved: dialed.resolved,
            overrides,
        }),
    }
}

/// Failure while reading a client's opening handshake/request.
struct ReadFailure {
    refusal: Refusal,
    answered: bool,
    identity: Option<String>,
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
    fn read<S: ClientStream>(
        &self,
        client: &mut Buffered<S>,
        authenticator: Option<&dyn Authenticator>,
        deadline: Instant,
    ) -> Result<(Asked, Option<String>), ReadFailure> {
        match self {
            Speech::Http => http::read(client, deadline)
                .map(|asked| (asked, None))
                .map_err(|refusal| ReadFailure {
                    refusal,
                    answered: false,
                    identity: None,
                }),
            Speech::Socks => socks::read(client, authenticator, deadline)
                .map(|(destination, identity)| {
                    (
                        Asked {
                            destination,
                            page: None,
                            basic_auth: None,
                        },
                        identity,
                    )
                })
                .map_err(|err| ReadFailure {
                    refusal: err.refusal,
                    answered: err.answered,
                    identity: err.identity,
                }),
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

impl DialContext<'_> {
    /// Checks a resolved IP address against any installed
    /// [`Policy::check_resolved`], `deny` rules, and local-address safety
    /// protections. Custom [`Dialer`] implementations that resolve hostnames
    /// should call this on each candidate IP before dialing it.
    pub fn check_address(&self, ip: IpAddr) -> Result<(), Refusal> {
        let canonical = ip.to_canonical();
        let port = self.request.destination.port;
        if let Some(policy) = self.policy
            && let Some(allowed) = policy.check_resolved(self.request, canonical)
        {
            return if allowed {
                Ok(())
            } else {
                Err(Refusal::Denied)
            };
        }
        if !self.policy_allowed && self.rules.denies_address(canonical, port) {
            return Err(Refusal::Denied);
        }
        if allow::is_local(canonical) {
            let asked_ip = self
                .request
                .destination
                .host
                .parse::<IpAddr>()
                .ok()
                .map(|addr| addr.to_canonical());
            let explicit_by_policy = self.policy_allowed && asked_ip == Some(canonical);
            if !explicit_by_policy && !self.rules.allows_local_address(canonical, port) {
                return Err(Refusal::Local);
            }
        }
        Ok(())
    }

    /// Whether the [`Gate`](crate::Gate) is stopping, so multi-address dial
    /// loops can abort early without attempting further addresses.
    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }
}

impl Dialer for DirectDialer {
    fn dial(&self, context: &DialContext<'_>) -> Result<Dialed, Refusal> {
        if let Some(upstream) = context.through {
            return match upstream.scheme {
                UpstreamScheme::Http => {
                    through_http(upstream, context).map_err(Refusal::Unreachable)
                }
                UpstreamScheme::Socks5h => {
                    through_socks5(upstream, None, context).map_err(Refusal::Unreachable)
                }
                UpstreamScheme::Socks5 => {
                    let resolved = resolve_allowed(context)?;
                    let mut last_error = None;
                    for addr in resolved {
                        if context.is_stopping() {
                            return Err(Refusal::Unreachable(io::Error::new(
                                ErrorKind::Interrupted,
                                "gate is stopping",
                            )));
                        }
                        match through_socks5(upstream, Some(addr.ip()), context) {
                            Ok(dialed) => return Ok(dialed.resolved(addr.ip())),
                            Err(err) => last_error = Some(err),
                        }
                    }
                    Err(Refusal::Unreachable(last_error.unwrap_or_else(|| {
                        io::Error::new(ErrorKind::NotFound, "destination has no address")
                    })))
                }
            };
        }

        let allowed = resolve_allowed(context)?;
        let mut last_error: Option<io::Error> = None;
        for address in allowed {
            if context.is_stopping() {
                return Err(Refusal::Unreachable(io::Error::new(
                    ErrorKind::Interrupted,
                    "gate is stopping",
                )));
            }
            // The connection goes to the address that was just checked, so the
            // name cannot lead somewhere else in between.
            match dial_tcp(address, context.source, context.connect_limit) {
                Ok(reached) => return Ok(Dialed::new(reached).resolved(address.ip())),
                Err(error) => last_error = Some(error),
            }
        }
        Err(Refusal::Unreachable(last_error.unwrap_or_else(|| {
            io::Error::new(ErrorKind::NotFound, "destination has no address")
        })))
    }
}

/// Connects to `address`, optionally binding the outbound TCP socket to `source`.
fn dial_tcp(address: SocketAddr, source: Option<IpAddr>, limit: Duration) -> io::Result<TcpStream> {
    match source {
        Some(source) => tcp::connect_from(source, address, limit),
        None => TcpStream::connect_timeout(&address, limit),
    }
}

/// Resolves `context.request.destination` and filters candidate addresses
/// through [`DialContext::check_address`].
fn resolve_allowed(context: &DialContext<'_>) -> Result<Vec<SocketAddr>, Refusal> {
    let Destination { host, port } = context.request.destination;
    let addresses = (host.as_str(), *port)
        .to_socket_addrs()
        .map_err(Refusal::Unreachable)?;
    let mut allowed = Vec::new();
    let mut saw_denied = false;
    let mut saw_local = false;
    for address in addresses {
        match context.check_address(address.ip()) {
            Ok(()) => allowed.push(address),
            Err(Refusal::Denied) => saw_denied = true,
            Err(Refusal::Local) => saw_local = true,
            Err(other) => return Err(other),
        }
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

/// Dials an upstream proxy over TCP, Unix domain socket, or Linux `AF_VSOCK`.
fn dial_upstream(upstream: &Upstream, context: &DialContext<'_>) -> io::Result<Outbound> {
    if context.is_stopping() {
        return Err(io::Error::new(ErrorKind::Interrupted, "gate is stopping"));
    }
    match &upstream.target {
        UpstreamTarget::Tcp(dst) => {
            let mut unreachable = io::Error::new(ErrorKind::NotFound, "the proxy has no address");
            for address in (dst.host(), dst.port()).to_socket_addrs()? {
                if context.is_stopping() {
                    return Err(io::Error::new(ErrorKind::Interrupted, "gate is stopping"));
                }
                match dial_tcp(address, context.source, context.connect_limit) {
                    Ok(connected) => return Ok(Outbound::Tcp(connected)),
                    Err(error) => unreachable = error,
                }
            }
            Err(unreachable)
        }
        UpstreamTarget::Unix(path) => UnixStream::connect(path).map(Outbound::Unix),
        #[cfg(target_os = "linux")]
        UpstreamTarget::Vsock(addr) => {
            VsockStream::connect_timeout(*addr, context.connect_limit).map(Outbound::Vsock)
        }
    }
}

/// Connects through an upstream HTTP proxy (`CONNECT` or plain HTTP) over
/// TCP, Unix, or Linux `AF_VSOCK`.
fn through_http(other: &Upstream, context: &DialContext<'_>) -> io::Result<Dialed> {
    let reached = dial_upstream(other, context)?;
    if context.plain_http {
        return Ok(Dialed::new(reached));
    }
    let destination = context.request.destination;
    let auth = other
        .credentials
        .as_ref()
        .map(http::proxy_authorization)
        .unwrap_or_default();
    let request = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n{auth}\r\n");
    let leftover = {
        let mut upstream = Buffered::new(&reached);
        upstream.write_all(request.as_bytes())?;
        let silent = || {
            io::Error::new(
                ErrorKind::TimedOut,
                "the proxy it goes out through said nothing",
            )
        };
        let answer = upstream
            .read_http_head(http::LONGEST, Instant::now() + context.connect_limit)
            .ok_or_else(silent)?;
        parse_connect_answer(&answer)?;
        upstream.into_leftover()
    };
    Ok(Dialed::new(reached).prepend_to_client(leftover))
}

/// Connects through an upstream SOCKS 5 proxy (`socks5h://` or `socks5://`)
/// over TCP, Unix, or Linux `AF_VSOCK`.
fn through_socks5(
    other: &Upstream,
    resolved: Option<IpAddr>,
    context: &DialContext<'_>,
) -> io::Result<Dialed> {
    let reached = dial_upstream(other, context)?;
    let deadline = Instant::now() + context.connect_limit;
    let leftover = socks::connect_upstream(
        &reached,
        context.request.destination,
        resolved,
        other.credentials.as_ref(),
        deadline,
    )?;
    Ok(Dialed::new(reached).prepend_to_client(leftover))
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
