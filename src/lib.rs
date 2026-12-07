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
use std::net::TcpListener;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use wire::Serving;
use wire::tcp::{self, Connection};

pub use text::NotADestination;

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
    #[cfg_attr(feature = "serde", serde(default = "read::ten_seconds"))]
    pub request_limit: Duration,
    /// How long each address of a destination may take to accept the
    /// connection.
    #[cfg_attr(feature = "serde", serde(with = "humantime_serde"))]
    #[cfg_attr(feature = "serde", serde(default = "read::ten_seconds"))]
    pub connect_limit: Duration,
    /// How many connections it serves at the same time. A client that comes
    /// while that many are open waits until one of them has ended.
    #[cfg_attr(feature = "serde", serde(default = "read::sixty_four"))]
    pub max_connections: usize,
    /// How long a connection that was let through may be quiet, both ways
    /// together, before it ends. `None` lets it be quiet for as long as it
    /// likes.
    #[cfg_attr(feature = "serde", serde(default, with = "humantime_serde"))]
    pub idle_limit: Option<Duration>,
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

/// A gate that is serving a listening socket.
///
/// Dropping it stops it: the listening socket closes, every connection ends,
/// and the last reports are made before the drop returns. A connection that
/// is still being opened ends within the [`Proxy::connect_limit`].
#[derive(Debug)]
pub struct Gate {
    /// The compiled list that a connection is judged by when it asks.
    allow: Arc<RwLock<Arc<allow::AllowList>>>,
    /// The serving of the socket, which stops when this is dropped.
    _serving: Serving,
}

impl Gate {
    /// Replaces the list. A connection that asks from now on is judged by
    /// the new one. A connection that was let through goes on, whatever the
    /// new list says of its destination.
    pub fn allow(&self, allow: Vec<Destination>) {
        let compiled = Arc::new(allow::AllowList::compile(&allow));
        *self.allow.write().unwrap_or_else(PoisonError::into_inner) = compiled;
    }
}

/// Serves `listener` as `proxy`, on threads of its own, and tells `report`
/// what happens to each connection.
///
/// The listening socket may be in any network. `report` is called from the
/// gate's threads, and a connection waits while it runs.
pub fn serve(
    listener: TcpListener,
    proxy: Proxy,
    report: impl Fn(Report) + Send + Sync + 'static,
) -> io::Result<Gate> {
    let Proxy {
        allow,
        request_limit,
        connect_limit,
        max_connections,
        idle_limit,
        through,
    } = proxy;
    let allow = Arc::new(RwLock::new(Arc::new(allow::AllowList::compile(&allow))));
    let list = Arc::clone(&allow);
    let settings = proxy::Settings {
        request_limit,
        connect_limit,
        through,
    };
    let each = move |connection: Connection<'_>| {
        // The compiled list as it is when the connection comes, shared by
        // atomic refcount so it can be replaced while this connection opens.
        let allow = Arc::clone(&list.read().unwrap_or_else(PoisonError::into_inner));
        carry(&allow, &settings, &report, connection);
    };
    let serving = tcp::serve(listener, max_connections, idle_limit, each)?;
    Ok(Gate {
        allow,
        _serving: serving,
    })
}

/// Serves one connection from its request to its end.
fn carry(
    allow: &allow::AllowList,
    settings: &proxy::Settings,
    report: &dyn Fn(Report),
    connection: Connection<'_>,
) {
    let number = connection.number();
    let (destination, opened) = proxy::open(allow, settings, connection.client());
    let tell = |event| {
        report(Report {
            connection: number,
            destination: destination.clone(),
            event,
        });
    };
    match opened {
        Ok(reached) => {
            tell(Event::Allowed);
            let (sent, received) = connection.join(reached);
            tell(Event::Ended { sent, received });
        }
        Err(refusal) => tell(Event::Refused(refusal)),
    }
}
