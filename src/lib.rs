#![doc = include_str!("../README.md")]

mod allow;
mod http;
mod proxy;
#[cfg(feature = "serde")]
mod read;
mod socks;
mod text;
#[cfg(feature = "serde")]
mod write;

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::os::unix::net::UnixListener;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use wire::Serving;
use wire::vsock::VsockListener;

pub use text::{InvalidCredentials, NotADestination, NotARule, NotAnUpstream};
pub use wire::EndReason;
pub use wire::Keepalive;
pub use wire::Stats;
pub use wire::vsock;

/// Default time limit for a client to send its complete proxy request.
pub(crate) const DEFAULT_REQUEST_LIMIT: Duration = Duration::from_secs(10);

/// Default per-address timeout when dialing a destination or upstream proxy.
pub(crate) const DEFAULT_CONNECT_LIMIT: Duration = Duration::from_secs(10);

/// Default maximum number of concurrent connections served at the same time.
pub(crate) const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// A concrete destination: a validated host (domain name or canonical IP
/// address) and a non-zero port (`1..=65535`).
///
/// As text it is `host:port`, with an IPv6 address in brackets
/// (`[2001:db8::7]:443`). Wildcards and port `0` are rejected; use [`Rule`]
/// for allow/deny patterns.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(try_from = "String", into = "String"))]
pub struct Destination {
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Destination {
    /// Creates a validated concrete destination from a host (domain name,
    /// IPv4 address, or unbracketed IPv6 address) and a non-zero port
    /// (`1..=65535`).
    pub fn new(host: &str, port: u16) -> Result<Destination, NotADestination> {
        let bad = || NotADestination(format!("{host}:{port}"));
        if port == 0 {
            return Err(bad());
        }
        let host = if let Ok(address) = host.parse::<Ipv6Addr>() {
            address.to_string()
        } else {
            text::name(host).ok_or_else(bad)?
        };
        Ok(Destination { host, port })
    }

    /// The normalized host (lower-case domain name without trailing dot,
    /// canonical IPv4, or unbracketed canonical IPv6 address).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The concrete non-zero port (`1..=65535`).
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// The port of a [`Rule`] that stands for every port (`*` as text). No
/// connection is ever asked for with it.
pub const EVERY_PORT: u16 = 0;

/// What host, IP, CIDR subnet, or wildcard a [`Rule`] matches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Target {
    /// `*`: every domain name, and every non-local IP address (in `deny`,
    /// matches every host including local addresses).
    Any,
    /// An exact lower-case domain name without trailing dot, e.g. `example.com`.
    Name(String),
    /// Every name strictly under a lower-case domain, e.g. `*.example.com`
    /// stores `"example.com"`.
    Subdomain(String),
    /// A single canonical IP address, e.g. `192.0.2.7` or `2001:db8::7`.
    Ip(IpAddr),
    /// An IPv4 or IPv6 CIDR subnet, e.g. `10.0.0.0/8` or `fc00::/7`.
    Cidr { network: IpAddr, prefix: u8 },
}

/// A validated entry in a [`Proxy`]'s `allow` or `deny` list.
///
/// As text: `example.com:443`, `*.example.com:*`, `192.0.2.7:80`,
/// `[2001:db8::7]:443`, `10.0.0.0/8:443`, `[fc00::/7]:*`, `*:443`, or `*:*`.
/// Malformed patterns are rejected at parse or construction time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(try_from = "String", into = "String"))]
pub struct Rule {
    pub(crate) target: Target,
    /// Specific port (`1..=65535`), or [`EVERY_PORT`] (`0`, written `*`).
    pub(crate) port: u16,
}

impl Rule {
    /// Matches every domain name and every non-local IP address (`*:port` or
    /// `*:*` when `port == EVERY_PORT`). In `deny`, matches every host
    /// including local addresses.
    pub fn any(port: u16) -> Rule {
        Rule {
            target: Target::Any,
            port,
        }
    }

    /// Matches an exact domain name (case-insensitive, trailing dot stripped)
    /// on `port` (or every port when `port == EVERY_PORT`). Rejects IP
    /// addresses and malformed names; use [`Rule::ip`] for IP addresses.
    pub fn name(host: &str, port: u16) -> Result<Rule, NotARule> {
        let bad = || NotARule(format!("{host}:{port}"));
        let cleaned = text::name(host).ok_or_else(bad)?;
        if cleaned.parse::<Ipv4Addr>().is_ok() {
            return Err(bad());
        }
        Ok(Rule {
            target: Target::Name(cleaned),
            port,
        })
    }

    /// Matches every domain name strictly under `domain` (`*.domain:port`,
    /// where `domain` is written without the leading `*.`).
    pub fn subdomain(domain: &str, port: u16) -> Result<Rule, NotARule> {
        let bad = || NotARule(format!("*.{domain}:{port}"));
        let cleaned = text::name(domain).ok_or_else(bad)?;
        if cleaned.parse::<Ipv4Addr>().is_ok() {
            return Err(bad());
        }
        Ok(Rule {
            target: Target::Subdomain(cleaned),
            port,
        })
    }

    /// Matches a single canonical IP address (including IPv4-mapped IPv6
    /// canonicalization) on `port` (or every port when `port == EVERY_PORT`).
    pub fn ip(ip: IpAddr, port: u16) -> Rule {
        Rule {
            target: Target::Ip(ip.to_canonical()),
            port,
        }
    }

    /// Matches an IPv4 (`prefix <= 32`) or IPv6 (`prefix <= 128`) CIDR subnet
    /// on `port` (or every port when `port == EVERY_PORT`). Host bits beyond
    /// `prefix` are masked to zero and IPv4-mapped IPv6 CIDRs canonicalize to
    /// IPv4.
    pub fn cidr(network: IpAddr, prefix: u8, port: u16) -> Result<Rule, NotARule> {
        let (network, prefix) = text::mask_cidr(network, prefix)
            .ok_or_else(|| NotARule(format!("{network}/{prefix}:{port}")))?;
        Ok(Rule {
            target: Target::Cidr { network, prefix },
            port,
        })
    }

    /// The host, IP, CIDR subnet, or wildcard target matched by this rule.
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// The port matched by this rule (`1..=65535`), or [`EVERY_PORT`] (`0`) for
    /// every port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl From<Destination> for Rule {
    fn from(destination: Destination) -> Rule {
        let target = match destination.host.parse::<IpAddr>() {
            Ok(ip) => Target::Ip(ip.to_canonical()),
            Err(_) => Target::Name(
                destination
                    .host
                    .strip_suffix('.')
                    .unwrap_or(&destination.host)
                    .to_ascii_lowercase(),
            ),
        };
        Rule {
            target,
            port: destination.port,
        }
    }
}

/// Protocol spoken with an upstream proxy in [`Upstream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum UpstreamScheme {
    /// Upstream HTTP proxy (`http://` or bare `host:port`).
    Http,
    /// Upstream SOCKS 5 proxy with local DNS resolution (`socks5://`).
    Socks5,
    /// Upstream SOCKS 5 proxy with remote DNS resolution (`socks5h://`).
    Socks5h,
}

/// Validated username and password credentials for an [`Upstream`] proxy.
///
/// The password is redacted in [`fmt::Debug`] output.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Credentials {
    pub(crate) username: String,
    pub(crate) password: String,
}

impl Credentials {
    /// Creates validated credentials.
    ///
    /// Rejects an empty username, a username containing `:`, CR, or LF, or a
    /// password containing CR or LF.
    pub fn new(
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Credentials, InvalidCredentials> {
        let username = username.into();
        let password = password.into();
        if username.is_empty() {
            return Err(InvalidCredentials("username must not be empty".into()));
        }
        if username.contains([':', '\r', '\n']) {
            return Err(InvalidCredentials(
                "username must not contain `:`, CR, or LF".into(),
            ));
        }
        if password.contains(['\r', '\n']) {
            return Err(InvalidCredentials(
                "password must not contain CR or LF".into(),
            ));
        }
        Ok(Credentials { username, password })
    }

    /// The credential username.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The credential password.
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Another proxy that a [`Gate`] forwards allowed connections through.
///
/// As text: `host:port`, `http://[user:pass@]host:port`,
/// `socks5h://[user:pass@]host:port`, or `socks5://[user:pass@]host:port`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(try_from = "String", into = "String"))]
pub struct Upstream {
    pub(crate) scheme: UpstreamScheme,
    pub(crate) destination: Destination,
    pub(crate) credentials: Option<Credentials>,
}

impl Upstream {
    /// Creates an upstream HTTP proxy (`http://host:port`).
    pub fn http(destination: Destination) -> Upstream {
        Upstream {
            scheme: UpstreamScheme::Http,
            destination,
            credentials: None,
        }
    }

    /// Creates an upstream SOCKS 5 proxy with local DNS resolution
    /// (`socks5://host:port`).
    pub fn socks5(destination: Destination) -> Upstream {
        Upstream {
            scheme: UpstreamScheme::Socks5,
            destination,
            credentials: None,
        }
    }

    /// Creates an upstream SOCKS 5 proxy with remote DNS resolution
    /// (`socks5h://host:port`).
    pub fn socks5h(destination: Destination) -> Upstream {
        Upstream {
            scheme: UpstreamScheme::Socks5h,
            destination,
            credentials: None,
        }
    }

    /// Attaches username/password credentials (HTTP Basic or SOCKS 5 RFC 1929)
    /// to this upstream proxy.
    pub fn with_credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// The protocol spoken with this upstream proxy.
    pub fn scheme(&self) -> UpstreamScheme {
        self.scheme
    }

    /// The concrete host and port of this upstream proxy.
    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    /// Optional credentials sent to this upstream proxy.
    pub fn credentials(&self) -> Option<&Credentials> {
        self.credentials.as_ref()
    }
}

/// Protocol spoken by a client connecting to a [`Gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum Protocol {
    /// HTTP `CONNECT host:port` tunnel request.
    HttpConnect,
    /// Plain HTTP forward-proxy page request (`GET http://...`).
    Http,
    /// SOCKS 5 `CONNECT` request (RFC 1928).
    Socks5,
}

impl fmt::Display for Protocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::HttpConnect => formatter.write_str("connect"),
            Protocol::Http => formatter.write_str("http"),
            Protocol::Socks5 => formatter.write_str("socks5"),
        }
    }
}

/// Parsed client proxy request passed to a caller's custom policy hook in
/// [`Server::decide`] or [`serve_with`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Request<'a> {
    /// Monotonic connection number assigned on accept (starting at 1).
    pub connection: u64,
    /// Client peer address when available (e.g. TCP or vsock address).
    pub peer: Option<&'a str>,
    /// Proxy protocol spoken by the client.
    pub protocol: Protocol,
    /// Concrete destination the client asked to reach.
    pub destination: &'a Destination,
}

/// Optional per-connection transport overrides returned by [`Decision::AllowWith`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Overrides {
    /// `Some(idle)` overrides `Proxy::idle_limit` for this connection (`Some(None)` disables it).
    pub idle_limit: Option<Option<Duration>>,
    /// Overrides `Proxy::max_duration` for this connection.
    pub max_duration: Option<Duration>,
    /// Overrides `Proxy::max_bytes` for this connection.
    pub max_bytes: Option<u64>,
    /// Overrides `Proxy::keepalive` for this connection.
    pub keepalive: Option<Keepalive>,
}

impl Overrides {
    /// Creates an empty set of per-connection overrides (every field falls
    /// back to the [`Proxy`]'s defaults).
    pub fn new() -> Overrides {
        Overrides::default()
    }

    /// Overrides [`Proxy::idle_limit`] for this connection (`None` disables
    /// the idle timeout even if the proxy has one configured).
    pub fn idle_limit(mut self, limit: Option<Duration>) -> Self {
        self.idle_limit = Some(limit);
        self
    }

    /// Overrides [`Proxy::max_duration`] for this connection.
    pub fn max_duration(mut self, limit: Duration) -> Self {
        self.max_duration = Some(limit);
        self
    }

    /// Overrides [`Proxy::max_bytes`] for this connection.
    pub fn max_bytes(mut self, limit: u64) -> Self {
        self.max_bytes = Some(limit);
        self
    }

    /// Overrides [`Proxy::keepalive`] for this connection.
    pub fn keepalive(mut self, keepalive: Keepalive) -> Self {
        self.keepalive = Some(keepalive);
        self
    }
}

/// Decision returned by a caller's policy callback in [`Server::decide`] or
/// [`serve_with`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Decision {
    /// Allow the destination using the proxy's default transport limits.
    Allow,
    /// Allow the destination with per-connection transport overrides.
    AllowWith(Overrides),
    /// Refuse the connection immediately with this reason.
    Refuse(Refusal),
    /// Fall through to the built-in `allow` and `deny` rule lists on the [`Gate`].
    Defer,
}

/// An HTTP and SOCKS 5 proxy that lets connections through when permitted by
/// its rules (or custom policy), and refuses the rest.
///
/// A client asks to connect to a destination with `CONNECT host:port` (as when
/// `HTTPS_PROXY` names the proxy), asks for a page over plain HTTP by the
/// address of the page (as when `HTTP_PROXY` names the proxy), or speaks
/// SOCKS 5 on the same socket. Once let through, bytes are copied both ways as
/// they are.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct Proxy {
    /// Rules specifying destinations allowed through.
    ///
    /// A name is looked up on the gate's side. An address on this machine or
    /// on a private network is reached only when an explicit IP or CIDR rule
    /// in `allow` matches it, never via `*`.
    pub allow: Vec<Rule>,
    /// Rules specifying destinations explicitly denied. Any matching `deny`
    /// rule overrides `allow`, both on the requested host and on resolved IPs.
    #[cfg_attr(feature = "serde", serde(default))]
    pub deny: Vec<Rule>,
    /// How long a client may take to send its request.
    #[cfg_attr(feature = "serde", serde(with = "humantime_serde"))]
    #[cfg_attr(feature = "serde", serde(default = "read::request_limit"))]
    pub request_limit: Duration,
    /// How long each address of a destination may take to accept the
    /// connection.
    #[cfg_attr(feature = "serde", serde(with = "humantime_serde"))]
    #[cfg_attr(feature = "serde", serde(default = "read::connect_limit"))]
    pub connect_limit: Duration,
    /// How many connections it serves at the same time. A client that comes
    /// while that many are open waits until one of them has ended.
    #[cfg_attr(feature = "serde", serde(default = "read::max_connections"))]
    pub max_connections: usize,
    /// How long a connection that was let through may be quiet, both ways
    /// together, before it ends. `None` lets it be quiet for as long as it
    /// likes.
    #[cfg_attr(feature = "serde", serde(default, with = "humantime_serde"))]
    pub idle_limit: Option<Duration>,
    /// Hard lifetime limit for a joined connection even while bytes continue
    /// to flow. `None` sets no lifetime ceiling.
    #[cfg_attr(feature = "serde", serde(default, with = "humantime_serde"))]
    pub max_duration: Option<Duration>,
    /// Maximum cumulative bytes carried across both directions for a single
    /// joined connection. `None` sets no byte cap.
    #[cfg_attr(feature = "serde", serde(default))]
    pub max_bytes: Option<u64>,
    /// TCP keepalive parameters applied to joined TCP sockets. `None` leaves
    /// keepalive off.
    #[cfg_attr(
        feature = "serde",
        serde(
            default,
            deserialize_with = "read::keepalive",
            serialize_with = "write::keepalive"
        )
    )]
    pub keepalive: Option<Keepalive>,
    /// Optional local IP address to bind outbound TCP connections to.
    #[cfg_attr(feature = "serde", serde(default))]
    pub source: Option<IpAddr>,
    /// Another HTTP or SOCKS 5 proxy to go out through, for a gate that
    /// reaches nothing by itself. `None` connects to destinations directly.
    #[cfg_attr(feature = "serde", serde(default))]
    pub through: Option<Upstream>,
}

impl Default for Proxy {
    fn default() -> Proxy {
        Proxy::new()
    }
}

impl Proxy {
    /// Creates a proxy with default limits (`request_limit = 10s`,
    /// `connect_limit = 10s`, `max_connections = 64`), empty `allow` and
    /// `deny` lists, and no transport ceilings or upstream proxy.
    pub fn new() -> Proxy {
        Proxy {
            allow: Vec::new(),
            deny: Vec::new(),
            request_limit: DEFAULT_REQUEST_LIMIT,
            connect_limit: DEFAULT_CONNECT_LIMIT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            idle_limit: None,
            max_duration: None,
            max_bytes: None,
            keepalive: None,
            source: None,
            through: None,
        }
    }

    /// Sets the `allow` rules.
    pub fn allow(mut self, allow: impl IntoIterator<Item = Rule>) -> Self {
        self.allow = allow.into_iter().collect();
        self
    }

    /// Sets the `deny` rules (always overriding `allow`).
    pub fn deny(mut self, deny: impl IntoIterator<Item = Rule>) -> Self {
        self.deny = deny.into_iter().collect();
        self
    }

    /// Sets the whole-request timeout for reading a client's proxy request.
    pub fn request_limit(mut self, limit: Duration) -> Self {
        self.request_limit = limit;
        self
    }

    /// Sets the per-address timeout when dialing destinations or an upstream
    /// proxy.
    pub fn connect_limit(mut self, limit: Duration) -> Self {
        self.connect_limit = limit;
        self
    }

    /// Sets the maximum number of concurrent connections served at once.
    pub fn max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    /// Sets the quiet timeout across both directions for joined connections.
    pub fn idle_limit(mut self, limit: Duration) -> Self {
        self.idle_limit = Some(limit);
        self
    }

    /// Sets the hard lifetime ceiling for joined connections.
    pub fn max_duration(mut self, limit: Duration) -> Self {
        self.max_duration = Some(limit);
        self
    }

    /// Sets the cumulative byte cap across both directions per connection.
    pub fn max_bytes(mut self, limit: u64) -> Self {
        self.max_bytes = Some(limit);
        self
    }

    /// Enables TCP keepalive probing on joined TCP sockets.
    pub fn keepalive(mut self, keepalive: Keepalive) -> Self {
        self.keepalive = Some(keepalive);
        self
    }

    /// Binds outbound TCP connections to `source`.
    pub fn source(mut self, source: IpAddr) -> Self {
        self.source = Some(source);
        self
    }

    /// Forwards allowed connections through an upstream HTTP or SOCKS 5 proxy.
    pub fn through(mut self, upstream: Upstream) -> Self {
        self.through = Some(upstream);
        self
    }
}

/// Something that happened to one connection.
#[derive(Debug)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Report {
    /// The number of the connection. The gate numbers them from 1, in the
    /// order it accepted them.
    pub connection: u64,
    /// Client peer address when available (e.g. TCP or vsock address).
    #[cfg_attr(feature = "serde", serde(default))]
    pub peer: Option<String>,
    /// Proxy protocol spoken by the client, when determined.
    #[cfg_attr(feature = "serde", serde(default))]
    pub protocol: Option<Protocol>,
    /// The destination the connection asked for, or `None` when its request
    /// could not be read.
    pub destination: Option<Destination>,
    pub event: Event,
}

/// What happened to a connection.
#[derive(Debug)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum Event {
    /// It was let through to its destination. An [`Event::Ended`] follows.
    #[non_exhaustive]
    Allowed {
        /// The resolved IP address dialed when known locally (`None` when
        /// delegated to an upstream proxy with remote name resolution).
        #[cfg_attr(feature = "serde", serde(default))]
        resolved: Option<IpAddr>,
    },
    /// It was not let through, and was closed.
    Refused(Refusal),
    /// It has ended, after carrying this many bytes.
    #[non_exhaustive]
    Ended {
        /// From the client to the destination.
        sent: u64,
        /// From the destination to the client.
        received: u64,
        /// Elapsed time from when the connection was allowed until it ended.
        #[cfg_attr(feature = "serde", serde(with = "humantime_serde"))]
        duration: Duration,
        /// Why the connection ended.
        #[cfg_attr(
            feature = "serde",
            serde(
                serialize_with = "write::end_reason",
                deserialize_with = "read::end_reason"
            )
        )]
        reason: EndReason,
    },
}

/// Why a connection was not let through.
#[derive(Debug)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum Refusal {
    /// Its request could not be read: it was malformed HTTP or SOCKS 5, it was
    /// too long, or it did not come in time.
    Unreadable,
    /// It named no destination: it asked neither to connect to one, nor
    /// for a page over plain HTTP by the address of the page.
    NotATunnel,
    /// Its destination is not on the allow list.
    NotListed,
    /// Its destination was explicitly denied by a `deny` rule or custom policy.
    Denied,
    /// Its destination is on the list, but every address it leads to is on
    /// this machine or on a private network, and is not explicitly allowed.
    Local,
    /// Its destination could not be reached. As data, the error is what it
    /// says: one that is read back says the same, and has no kind.
    Unreachable(
        #[cfg_attr(feature = "serde", serde(serialize_with = "write::error"))]
        #[cfg_attr(feature = "serde", serde(deserialize_with = "read::error"))]
        io::Error,
    ),
}

/// Non-fatal operational event emitted to [`Server::on_server_event`].
#[derive(Debug)]
#[non_exhaustive]
pub enum ServerEvent {
    /// Transient error accepting a client connection. The serving loop pauses
    /// briefly before retrying.
    AcceptError(io::Error),
    /// The operating system refused to spawn a worker thread for a new
    /// connection.
    WorkerSpawnFailed(io::Error),
    /// A caller-supplied decision hook panicked while handling `connection`.
    /// The client socket was closed and its slot was recovered cleanly.
    #[non_exhaustive]
    DecisionPanicked {
        /// Connection number assigned before the panic.
        connection: u64,
    },
}

/// One line: the number of the connection, what happened to it, the
/// destination it asked for, or `-` when its request could not be read,
/// and, for a refusal, why, or, for an end, the bytes it carried each way.
impl fmt::Display for Report {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Report { connection, .. } = self;
        let asked = self.destination.as_ref().map(Destination::to_string);
        let asked = asked.as_deref().unwrap_or("-");
        match &self.event {
            Event::Allowed { .. } => write!(formatter, "{connection} allowed {asked}"),
            Event::Refused(why) => write!(formatter, "{connection} refused {asked} {why}"),
            Event::Ended { sent, received, .. } => write!(
                formatter,
                "{connection} ended {asked} sent {sent} received {received}"
            ),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Unreadable => formatter.write_str("unreadable request"),
            Refusal::NotATunnel => formatter.write_str("not a request for a destination"),
            Refusal::NotListed => formatter.write_str("not listed"),
            Refusal::Denied => formatter.write_str("denied"),
            Refusal::Local => formatter.write_str("local address not listed"),
            Refusal::Unreachable(error) => write!(formatter, "unreachable: {error}"),
        }
    }
}

/// Callback invoked for each connection lifecycle [`Report`].
type ReportHook = Arc<dyn Fn(Report) + Send + Sync>;

/// Optional callback invoked on non-fatal operational [`ServerEvent`]s.
type ServerEventHook = Arc<dyn Fn(ServerEvent) + Send + Sync>;

/// Invokes a caller's report callback, swallowing any panic so a buggy
/// reporter cannot abort connection handoff or terminate the `epoll` loop.
fn emit_report(report: Option<&ReportHook>, value: Report) {
    if let Some(tell) = report {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| tell(value)));
    }
}

/// Builder for configuring and starting a [`Gate`] on a [`Listener`].
pub struct Server {
    proxy: Proxy,
    decide: Option<Arc<proxy::PolicyFn>>,
    report: Option<ReportHook>,
    on_server_event: Option<ServerEventHook>,
}

impl fmt::Debug for Server {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Server")
            .field("proxy", &self.proxy)
            .field("has_decide", &self.decide.is_some())
            .field("has_report", &self.report.is_some())
            .field("has_server_event", &self.on_server_event.is_some())
            .finish_non_exhaustive()
    }
}

impl Server {
    /// Creates a new server builder for `proxy`.
    pub fn new(proxy: Proxy) -> Server {
        Server {
            proxy,
            decide: None,
            report: None,
            on_server_event: None,
        }
    }

    /// Registers a custom decision callback invoked for each parsed client
    /// request before falling back to the built-in `allow`/`deny` rules (when
    /// [`Decision::Defer`] is returned).
    pub fn decide(
        mut self,
        decide: impl Fn(Request<'_>) -> Decision + Send + Sync + 'static,
    ) -> Self {
        self.decide = Some(Arc::new(decide));
        self
    }

    /// Registers a callback notified of each connection lifecycle [`Report`].
    ///
    /// Called from the gate's worker threads (`Allowed`, `Refused`) and `epoll`
    /// loop thread (`Ended`), so it should stay brief and non-blocking.
    pub fn on_report(mut self, report: impl Fn(Report) + Send + Sync + 'static) -> Self {
        self.report = Some(Arc::new(report));
        self
    }

    /// Registers an optional hook notified of non-fatal operational
    /// [`ServerEvent`]s (transient accept errors, worker spawn failures, and
    /// decision-callback panics).
    pub fn on_server_event(mut self, hook: impl Fn(ServerEvent) + Send + Sync + 'static) -> Self {
        self.on_server_event = Some(Arc::new(hook));
        self
    }

    /// Starts serving `listener` (TCP, Unix domain socket, or Linux
    /// `AF_VSOCK`) on `wire`'s `epoll` + `splice(2)` loop.
    pub fn serve<L: Listener>(self, listener: L) -> io::Result<Gate> {
        listener.start(self)
    }
}

/// A listening stream socket that [`Server::serve`], [`serve`], and
/// [`serve_with`] can accept proxy clients from: [`TcpListener`],
/// [`UnixListener`], or [`vsock::VsockListener`].
pub trait Listener: sealed::Listen {}

impl Listener for TcpListener {}
impl Listener for UnixListener {}
impl Listener for VsockListener {}

mod sealed {
    use super::*;

    pub trait Listen: Sized {
        fn start(self, server: Server) -> io::Result<Gate>;
    }

    impl Listen for TcpListener {
        fn start(self, server: Server) -> io::Result<Gate> {
            start_gate(server, |config, each| wire::tcp::serve(self, config, each))
        }
    }

    impl Listen for UnixListener {
        fn start(self, server: Server) -> io::Result<Gate> {
            start_gate(server, |config, each| wire::unix::serve(self, config, each))
        }
    }

    impl Listen for VsockListener {
        fn start(self, server: Server) -> io::Result<Gate> {
            start_gate(server, |config, each| {
                wire::vsock::serve(self, config, each)
            })
        }
    }
}

/// Clonable, thread-safe handle to a running or draining [`Gate`].
///
/// Allows reading live counters, inspecting or replacing `allow`/`deny` rules,
/// evicting individual connections, or escalating an in-progress
/// [`Gate::drain`] to an immediate stop from another thread.
#[derive(Debug, Clone)]
pub struct Handle {
    rules: Arc<RwLock<Arc<allow::RuleSet>>>,
    stopping: Arc<AtomicBool>,
    wire: wire::Handle,
}

impl Handle {
    /// Replaces the `allow` list while keeping the existing `deny` list.
    /// Existing open connections continue uninterrupted.
    pub fn allow(&self, allow: Vec<Rule>) {
        let mut guard = self.rules.write().unwrap_or_else(PoisonError::into_inner);
        let deny = guard.raw_deny().to_vec();
        *guard = Arc::new(allow::RuleSet::compile(allow, deny));
    }

    /// Replaces the `deny` list while keeping the existing `allow` list.
    /// Existing open connections continue uninterrupted.
    pub fn deny(&self, deny: Vec<Rule>) {
        let mut guard = self.rules.write().unwrap_or_else(PoisonError::into_inner);
        let allow = guard.raw_allow().to_vec();
        *guard = Arc::new(allow::RuleSet::compile(allow, deny));
    }

    /// Atomically replaces both the `allow` and `deny` lists.
    /// Existing open connections continue uninterrupted.
    pub fn rules(&self, allow: Vec<Rule>, deny: Vec<Rule>) {
        let compiled = Arc::new(allow::RuleSet::compile(allow, deny));
        *self.rules.write().unwrap_or_else(PoisonError::into_inner) = compiled;
    }

    /// Returns a snapshot of the currently active `(allow, deny)` rules.
    pub fn current_rules(&self) -> (Vec<Rule>, Vec<Rule>) {
        let guard = self.rules.read().unwrap_or_else(PoisonError::into_inner);
        (guard.raw_allow().to_vec(), guard.raw_deny().to_vec())
    }

    /// Returns a live snapshot of connection and byte counters.
    pub fn stats(&self) -> Stats {
        self.wire.stats()
    }

    /// Requests immediate closure of active connection `connection` (pre-join
    /// or joined), reporting [`EndReason::Closed`] if joined. Non-blocking and
    /// a no-op if `connection` has already ended.
    pub fn close(&self, connection: u64) {
        self.wire.close(connection);
    }

    /// Requests immediate shutdown without blocking.
    ///
    /// Stops a running gate or escalates an in-progress [`Gate::drain`] so its
    /// draining thread finishes closing remaining connections, flushes all
    /// final reports, and returns final [`Stats`].
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        self.wire.stop();
    }
}

/// A gate that is serving a listening socket.
///
/// Dropping it stops it immediately: the listening socket closes, every
/// connection ends, and the last reports are made before the drop returns.
/// Use [`drain`](Self::drain) to stop accepting new connections while letting
/// active ones finish first.
#[derive(Debug)]
pub struct Gate {
    handle: Handle,
    /// The serving of the socket, stopped on `Drop` or drained via `drain`.
    serving: Option<Serving>,
}

impl Gate {
    /// Returns a clonable handle to observe counters, update rules, evict
    /// individual connections, or escalate an in-progress
    /// [`drain`](Self::drain) to an immediate stop from another thread.
    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }

    /// Replaces the `allow` list while keeping the existing `deny` list.
    /// Existing open connections continue uninterrupted.
    pub fn allow(&self, allow: Vec<Rule>) {
        self.handle.allow(allow);
    }

    /// Replaces the `deny` list while keeping the existing `allow` list.
    /// Existing open connections continue uninterrupted.
    pub fn deny(&self, deny: Vec<Rule>) {
        self.handle.deny(deny);
    }

    /// Atomically replaces both the `allow` and `deny` lists.
    /// Existing open connections continue uninterrupted.
    pub fn rules(&self, allow: Vec<Rule>, deny: Vec<Rule>) {
        self.handle.rules(allow, deny);
    }

    /// Returns a snapshot of the currently active `(allow, deny)` rules.
    pub fn current_rules(&self) -> (Vec<Rule>, Vec<Rule>) {
        self.handle.current_rules()
    }

    /// Returns a live snapshot of connection and byte counters.
    pub fn stats(&self) -> Stats {
        self.handle.stats()
    }

    /// Requests immediate closure of active connection `connection` (pre-join
    /// or joined), reporting [`EndReason::Closed`] if joined. Non-blocking and
    /// a no-op if `connection` has already ended.
    pub fn close(&self, connection: u64) {
        self.handle.close(connection);
    }

    /// Stops accepting new connections immediately, lets active connections
    /// finish up to `timeout` (or indefinitely when `None`), force-closes any
    /// stragglers once `timeout` elapses, flushes all final reports, and
    /// returns the final [`Stats`].
    pub fn drain(mut self, timeout: Option<Duration>) -> Stats {
        if let Some(serving) = self.serving.take() {
            serving.drain(timeout)
        } else {
            self.handle.stats()
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        if let Some(serving) = self.serving.take() {
            self.handle.stopping.store(true, Ordering::Release);
            drop(serving);
        }
    }
}

/// Serves `listener` (TCP, Unix domain socket, or Linux `AF_VSOCK`) as `proxy`,
/// on `wire`'s `epoll` + `splice(2)` loop, and tells `report` what happens to
/// each connection.
///
/// The listening socket may be in any network. `report` is called from the
/// gate's threads (for `Allowed` and `Refused` on worker threads, and for
/// `Ended` on the `epoll` loop thread, so it should remain brief and
/// non-blocking).
pub fn serve<L: Listener>(
    listener: L,
    proxy: Proxy,
    report: impl Fn(Report) + Send + Sync + 'static,
) -> io::Result<Gate> {
    Server::new(proxy).on_report(report).serve(listener)
}

/// Like [`serve`], but invokes `decide` for each parsed client request before
/// falling back to the built-in `allow`/`deny` rules (when [`Decision::Defer`]
/// is returned).
pub fn serve_with<L: Listener>(
    listener: L,
    proxy: Proxy,
    decide: impl Fn(Request<'_>) -> Decision + Send + Sync + 'static,
    report: impl Fn(Report) + Send + Sync + 'static,
) -> io::Result<Gate> {
    Server::new(proxy)
        .decide(decide)
        .on_report(report)
        .serve(listener)
}

fn start_gate<C>(
    server: Server,
    bind: impl FnOnce(
        wire::Config,
        Box<dyn Fn(wire::Connection<C>) + Send + Sync>,
    ) -> io::Result<Serving>,
) -> io::Result<Gate>
where
    C: wire::Stream,
    for<'a> &'a C: proxy::ClientStream,
{
    let Server {
        proxy,
        decide: policy,
        report,
        on_server_event,
    } = server;
    let Proxy {
        allow,
        deny,
        request_limit,
        connect_limit,
        max_connections,
        idle_limit,
        max_duration,
        max_bytes,
        keepalive,
        source,
        through,
    } = proxy;
    let rules = Arc::new(RwLock::new(Arc::new(allow::RuleSet::compile(allow, deny))));
    let rule_ref = Arc::clone(&rules);
    let stopping = Arc::new(AtomicBool::new(false));
    let worker_stopping = Arc::clone(&stopping);
    let settings = Arc::new(proxy::Settings {
        request_limit,
        connect_limit,
        max_duration,
        max_bytes,
        keepalive,
        source,
        through,
    });
    let each: Box<dyn Fn(wire::Connection<C>) + Send + Sync> = Box::new(move |connection| {
        // Snapshot the compiled rule set via atomic refcount so live reloads
        // never block or mutate in-flight handshakes.
        let rules = Arc::clone(&rule_ref.read().unwrap_or_else(PoisonError::into_inner));
        carry(
            &rules,
            &settings,
            policy.as_deref(),
            &worker_stopping,
            report.as_ref().map(Arc::clone),
            connection,
        );
    });
    let mut config = wire::Config::new().max_connections(max_connections);
    if let Some(idle) = idle_limit {
        config = config.idle(idle);
    }
    if let Some(hook) = on_server_event {
        config = config.on_event(move |event| {
            let translated = match event {
                wire::Event::AcceptError(err) => ServerEvent::AcceptError(err),
                wire::Event::WorkerSpawnFailed(err) => ServerEvent::WorkerSpawnFailed(err),
                wire::Event::DecisionPanicked { connection } => {
                    ServerEvent::DecisionPanicked { connection }
                }
                _ => return,
            };
            hook(translated);
        });
    }
    let serving = bind(config, each)?;
    let handle = Handle {
        rules,
        stopping,
        wire: serving.handle(),
    };
    Ok(Gate {
        handle,
        serving: Some(serving),
    })
}

/// Serves one connection from its request to handoff on the `epoll` loop.
fn carry<C>(
    rules: &allow::RuleSet,
    settings: &proxy::Settings,
    policy: Option<&proxy::PolicyFn>,
    stopping: &AtomicBool,
    report: Option<ReportHook>,
    mut connection: wire::Connection<C>,
) where
    C: wire::Stream,
    for<'a> &'a C: proxy::ClientStream,
{
    let number = connection.number();
    let proxy::Opened {
        peer,
        protocol,
        destination,
        outcome,
    } = proxy::open(
        number,
        rules,
        settings,
        policy,
        stopping,
        connection.client(),
    );
    match outcome {
        Ok(proxy::Connected {
            stream,
            leftover,
            resolved,
            overrides,
        }) => {
            emit_report(
                report.as_ref(),
                Report {
                    connection: number,
                    peer: peer.clone(),
                    protocol,
                    destination: destination.clone(),
                    event: Event::Allowed { resolved },
                },
            );
            if !leftover.is_empty() {
                connection = connection.prepend(leftover);
            }
            if let Some(idle) = overrides.idle_limit {
                connection = connection.idle(idle);
            }
            if let Some(limit) = overrides.max_duration.or(settings.max_duration) {
                connection = connection.max_duration(limit);
            }
            if let Some(limit) = overrides.max_bytes.or(settings.max_bytes) {
                connection = connection.max_bytes(limit);
            }
            if let Some(keepalive) = overrides.keepalive.or(settings.keepalive) {
                connection = connection.keepalive(keepalive);
            }
            if report.is_some() {
                connection = connection.on_end(move |ended| {
                    emit_report(
                        report.as_ref(),
                        Report {
                            connection: number,
                            peer,
                            protocol,
                            destination,
                            event: Event::Ended {
                                sent: ended.sent,
                                received: ended.received,
                                duration: ended.duration,
                                reason: ended.reason,
                            },
                        },
                    );
                });
            }
            connection.join(stream);
        }
        Err(refusal) => emit_report(
            report.as_ref(),
            Report {
                connection: number,
                peer,
                protocol,
                destination,
                event: Event::Refused(refusal),
            },
        ),
    }
}
