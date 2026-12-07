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
use std::net::{IpAddr, TcpListener};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use wire::Serving;
use wire::vsock::VsockListener;

pub use text::NotADestination;
pub use wire::Stats;
pub use wire::tcp::Keepalive;
pub use wire::vsock;

/// Default time limit for a client to send its complete proxy request.
pub(crate) const DEFAULT_REQUEST_LIMIT: Duration = Duration::from_secs(10);

/// Default per-address timeout when dialing a destination or upstream proxy.
pub(crate) const DEFAULT_CONNECT_LIMIT: Duration = Duration::from_secs(10);

/// Default maximum number of concurrent connections served at the same time.
pub(crate) const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// A host and a port.
///
/// In the list of a [`Proxy`], the host is one of:
///
/// - a name, such as `example.com`, which stands for itself only;
/// - `*.` and a name, such as `*.example.com`, which stands for every name
///   under that one, and not for the name itself;
/// - an address, such as `192.0.2.7` or `2001:db8::7`;
/// - `*` alone, which stands for every name, and for every address but the
///   ones that are on this machine or on a private network. Those are on
///   a list as themselves only.
///
/// Names are compared without regard to case.
///
/// As text it is the host, a colon and the port, such as `example.com:443`,
/// with an IPv6 address between brackets, such as `[2001:db8::7]:443`.
///
/// In a list, an entry may stand for more than one destination. A host of
/// `*` alone stands for every host, and a port of [`EVERY_PORT`], which is
/// written `*`, for every port: `example.com:*`, `*:443`, `*:*`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(try_from = "String", into = "String"))]
pub struct Destination {
    pub host: String,
    pub port: u16,
}

/// The port of an entry of a list that stands for every port. No
/// connection is ever asked for with it.
pub const EVERY_PORT: u16 = 0;

/// An HTTP and SOCKS 5 proxy that lets connections through to the destinations
/// on its list, and refuses the rest.
///
/// A client asks to connect to a destination with `CONNECT host:port` (as when
/// `HTTPS_PROXY` names the proxy), asks for a page over plain HTTP by the
/// address of the page (as when `HTTP_PROXY` names the proxy), or speaks
/// SOCKS 5 on the same socket. Once let through, bytes are copied both ways as
/// they are.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct Proxy {
    /// The destinations it lets connections through to.
    ///
    /// A name is looked up on the gate's side. An address on this machine or
    /// on a private network is reached only when the list holds that address
    /// itself, whether the client asked for it by address or by a name that
    /// leads to it. A listed name can then not be pointed at a service that
    /// only this machine or its network should reach.
    ///
    /// Those addresses are, over IPv4, the loopback, the private, shared and
    /// link-local ranges, `0.0.0.0/8`, multicast and broadcast, and over
    /// IPv6, the loopback, the unspecified address, and the unique local,
    /// link-local and multicast ranges.
    pub allow: Vec<Destination>,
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
    /// Another HTTP proxy to go out through, for a gate that reaches
    /// nothing by itself. Each destination that is let through is asked of
    /// that proxy, which looks its name up and connects to it. `None`
    /// connects to the destinations themselves.
    ///
    /// The other proxy is reached wherever it is, on the list or not. The
    /// gate then cannot see which address a name leads to, so a name on
    /// the list is let through whatever it leads to.
    #[cfg_attr(feature = "serde", serde(default))]
    pub through: Option<Destination>,
}

impl Default for Proxy {
    fn default() -> Proxy {
        Proxy {
            allow: Vec::new(),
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
}

/// Something that happened to one connection.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Report {
    /// The number of the connection. The gate numbers them from 1, in the
    /// order it accepted them.
    pub connection: u64,
    /// The destination the connection asked for, or `None` when its request
    /// could not be read.
    pub destination: Option<Destination>,
    pub event: Event,
}

/// What happened to a connection.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum Event {
    /// It was let through to its destination. An [`Event::Ended`] follows.
    Allowed,
    /// It was not let through, and was closed.
    Refused(Refusal),
    /// It has ended, after carrying this many bytes.
    Ended {
        /// From the client to the destination.
        sent: u64,
        /// From the destination to the client.
        received: u64,
    },
}

/// Why a connection was not let through.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum Refusal {
    /// Its request could not be read: it was malformed HTTP or SOCKS 5, it was
    /// too long, or it did not come in time.
    Unreadable,
    /// It named no destination: it asked neither to connect to one, nor
    /// for a page over plain HTTP by the address of the page.
    NotATunnel,
    /// Its destination is not on the list.
    NotListed,
    /// Its destination is on the list, but every address it leads to is on
    /// this machine or on a private network, and is not on the list itself.
    Local,
    /// Its destination could not be reached. As data, the error is what it
    /// says: one that is read back says the same, and has no kind.
    Unreachable(
        #[cfg_attr(feature = "serde", serde(serialize_with = "write::error"))]
        #[cfg_attr(feature = "serde", serde(deserialize_with = "read::error"))]
        io::Error,
    ),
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
            Event::Allowed => write!(formatter, "{connection} allowed {asked}"),
            Event::Refused(why) => write!(formatter, "{connection} refused {asked} {why}"),
            Event::Ended { sent, received } => write!(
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
            Refusal::Local => formatter.write_str("local address not listed"),
            Refusal::Unreachable(error) => write!(formatter, "unreachable: {error}"),
        }
    }
}

/// A listening stream socket that [`serve`] can accept proxy clients from:
/// [`TcpListener`], [`UnixListener`], or [`vsock::VsockListener`].
pub trait Listener: sealed::Listen {}

impl Listener for TcpListener {}
impl Listener for UnixListener {}
impl Listener for VsockListener {}

mod sealed {
    use super::*;

    pub trait Listen: Sized {
        fn start(self, proxy: Proxy, report: Arc<dyn Fn(Report) + Send + Sync>)
        -> io::Result<Gate>;
    }

    impl Listen for TcpListener {
        fn start(
            self,
            proxy: Proxy,
            report: Arc<dyn Fn(Report) + Send + Sync>,
        ) -> io::Result<Gate> {
            start_gate(proxy, report, |max, idle, each| {
                wire::tcp::serve(self, max, idle, each)
            })
        }
    }

    impl Listen for UnixListener {
        fn start(
            self,
            proxy: Proxy,
            report: Arc<dyn Fn(Report) + Send + Sync>,
        ) -> io::Result<Gate> {
            start_gate(proxy, report, |max, idle, each| {
                wire::unix::serve(self, max, idle, each)
            })
        }
    }

    impl Listen for VsockListener {
        fn start(
            self,
            proxy: Proxy,
            report: Arc<dyn Fn(Report) + Send + Sync>,
        ) -> io::Result<Gate> {
            start_gate(proxy, report, |max, idle, each| {
                wire::vsock::serve(self, max, idle, each)
            })
        }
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
    /// The compiled list that a connection is judged by when it asks.
    allow: Arc<RwLock<Arc<allow::AllowList>>>,
    /// Signals workers currently dialing destinations to abort further attempts.
    stopping: Arc<AtomicBool>,
    /// The serving of the socket, stopped on `Drop` or drained via `drain`.
    serving: Option<Serving>,
}

impl Gate {
    /// Replaces the list. A connection that asks from now on is judged by
    /// the new one. A connection that was let through goes on, whatever the
    /// new list says of its destination.
    pub fn allow(&self, allow: Vec<Destination>) {
        let compiled = Arc::new(allow::AllowList::compile(&allow));
        *self.allow.write().unwrap_or_else(PoisonError::into_inner) = compiled;
    }

    /// Returns a live snapshot of connection and byte counters.
    pub fn stats(&self) -> Stats {
        self.serving
            .as_ref()
            .map(Serving::stats)
            .unwrap_or_default()
    }

    /// Stops accepting new connections immediately, lets active connections
    /// finish up to `timeout` (or indefinitely when `None`), force-closes any
    /// stragglers once `timeout` elapses, flushes all final reports, and
    /// returns the final [`Stats`].
    pub fn drain(mut self, timeout: Option<Duration>) -> Stats {
        if let Some(serving) = self.serving.take() {
            serving.drain(timeout)
        } else {
            Stats::default()
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        drop(self.serving.take());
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
    listener.start(proxy, Arc::new(report))
}

fn start_gate<C>(
    proxy: Proxy,
    report: Arc<dyn Fn(Report) + Send + Sync>,
    bind: impl FnOnce(
        usize,
        Option<Duration>,
        Box<dyn Fn(wire::Connection<C>) + Send + Sync>,
    ) -> io::Result<Serving>,
) -> io::Result<Gate>
where
    C: wire::Stream,
    for<'a> &'a C: proxy::ClientStream,
{
    let Proxy {
        allow,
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
    let allow = Arc::new(RwLock::new(Arc::new(allow::AllowList::compile(&allow))));
    let list = Arc::clone(&allow);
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
        // The compiled list as it is when the connection comes, shared by
        // atomic refcount so it can be replaced while this connection opens.
        let allow = Arc::clone(&list.read().unwrap_or_else(PoisonError::into_inner));
        carry(
            &allow,
            &settings,
            &worker_stopping,
            Arc::clone(&report),
            connection,
        );
    });
    let serving = bind(max_connections, idle_limit, each)?;
    Ok(Gate {
        allow,
        stopping,
        serving: Some(serving),
    })
}

/// Serves one connection from its request to handoff on the `epoll` loop.
fn carry<C>(
    allow: &allow::AllowList,
    settings: &proxy::Settings,
    stopping: &AtomicBool,
    report: Arc<dyn Fn(Report) + Send + Sync>,
    mut connection: wire::Connection<C>,
) where
    C: wire::Stream,
    for<'a> &'a C: proxy::ClientStream,
{
    let number = connection.number();
    let proxy::Opened {
        destination,
        outcome,
    } = proxy::open(allow, settings, stopping, connection.client());
    match outcome {
        Ok(proxy::Connected { stream, leftover }) => {
            report(Report {
                connection: number,
                destination: destination.clone(),
                event: Event::Allowed,
            });
            if !leftover.is_empty() {
                connection = connection.prepend(leftover);
            }
            if let Some(limit) = settings.max_duration {
                connection = connection.max_duration(limit);
            }
            if let Some(limit) = settings.max_bytes {
                connection = connection.max_bytes(limit);
            }
            if let Some(keepalive) = settings.keepalive {
                connection = connection.keepalive(keepalive);
            }
            connection
                .on_end(move |sent, received| {
                    report(Report {
                        connection: number,
                        destination,
                        event: Event::Ended { sent, received },
                    });
                })
                .join(stream);
        }
        Err(refusal) => report(Report {
            connection: number,
            destination,
            event: Event::Refused(refusal),
        }),
    }
}
