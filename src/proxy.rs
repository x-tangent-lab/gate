//! What a proxy does with one connection before any byte is copied: it reads
//! the connection's request, decides whether its destination is allowed,
//! connects to it, and answers.

use std::io::{self, ErrorKind, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::http::Asked;
use crate::{Destination, Proxy, Refusal, allow, http, socks};

/// Opens the destination that `client` asks for. Returns that destination,
/// if the request could be read, and the connection to it or why there is
/// none. The client has been answered either way, or its destination is
/// about to answer it.
pub(crate) fn open(
    proxy: &Proxy,
    client: &TcpStream,
) -> (Option<Destination>, Result<TcpStream, Refusal>) {
    let deadline = Instant::now() + proxy.request_limit;
    let speech = Speech::of(client, deadline);
    let asked = match speech.read(client, deadline) {
        Ok(asked) => asked,
        Err(refusal) => {
            speech.answer(client, Some(&refusal));
            return (None, Err(refusal));
        }
    };
    let reached = reach(proxy, &asked).and_then(|reached| {
        // A request for a page goes on to its destination, which answers
        // it. The proxy answers every other request, and this one too when
        // it cannot go on.
        let page = asked.page.as_ref().map(|page| match proxy.through {
            Some(_) => &page.for_a_proxy,
            None => &page.for_its_server,
        });
        match page.map(|page| (&reached).write_all(page)) {
            Some(Err(error)) => Err(Refusal::Unreachable(error)),
            _ => Ok(reached),
        }
    });
    if asked.page.is_none() || reached.is_err() {
        speech.answer(client, reached.as_ref().err());
    }
    (Some(asked.destination), reached)
}

/// What a client speaks to the proxy.
enum Speech {
    Http,
    Socks,
}

impl Speech {
    /// What a client speaks, which the first byte it sends tells. The byte
    /// stays in the connection. A client that sends none in time is
    /// answered as one of HTTP, which is the proxy's first speech.
    fn of(client: &TcpStream, deadline: Instant) -> Speech {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut first = [0];
        let came =
            client.set_read_timeout(Some(left)).is_ok() && matches!(client.peek(&mut first), Ok(1));
        if came && first[0] == socks::VERSION {
            Speech::Socks
        } else {
            Speech::Http
        }
    }

    /// Reads the request that the client opens its connection with.
    fn read(&self, client: &TcpStream, deadline: Instant) -> Result<Asked, Refusal> {
        match self {
            Speech::Http => http::read(client, deadline),
            Speech::Socks => socks::read(client, deadline).map(|destination| Asked {
                destination,
                page: None,
            }),
        }
    }

    /// Answers the request of the client.
    fn answer(&self, client: &TcpStream, refusal: Option<&Refusal>) {
        match self {
            Speech::Http => http::answer(client, refusal),
            Speech::Socks => socks::answer(client, refusal),
        }
    }
}

/// Connects to a destination that the list allows: to the destination
/// itself, or to the proxy that this one goes out through.
fn reach(proxy: &Proxy, asked: &Asked) -> Result<TcpStream, Refusal> {
    let Destination { host, port } = &asked.destination;
    if !allow::lists(&proxy.allow, host, *port) {
        return Err(Refusal::NotListed);
    }
    if let Some(other) = &proxy.through {
        return through(other, asked, proxy.connect_limit).map_err(Refusal::Unreachable);
    }
    let addresses = (host.as_str(), *port)
        .to_socket_addrs()
        .map_err(Refusal::Unreachable)?;
    let mut refusal = Refusal::Local;
    for address in addresses {
        let local = allow::is_local(address.ip());
        if local && !allow::lists_address(&proxy.allow, address.ip(), *port) {
            continue;
        }
        // The connection goes to the address that was just checked, so the
        // name cannot lead somewhere else in between.
        match TcpStream::connect_timeout(&address, proxy.connect_limit) {
            Ok(reached) => return Ok(reached),
            Err(error) => refusal = Refusal::Unreachable(error),
        }
    }
    Err(refusal)
}

/// Connects to another proxy. For a request to connect, asks it for the
/// destination, and returns once it has opened the way there. A request
/// for a page is not asked for: it goes on to that proxy as it is.
fn through(other: &Destination, asked: &Asked, limit: Duration) -> io::Result<TcpStream> {
    let mut unreachable = io::Error::new(ErrorKind::NotFound, "the proxy has no address");
    let mut reached = None;
    for address in (other.host.as_str(), other.port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, limit) {
            Ok(connected) => {
                reached = Some(connected);
                break;
            }
            Err(error) => unreachable = error,
        }
    }
    let reached = reached.ok_or(unreachable)?;
    if asked.page.is_some() {
        return Ok(reached);
    }
    let destination = &asked.destination;
    let request = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n");
    (&reached).write_all(request.as_bytes())?;
    let silent = || {
        io::Error::new(
            ErrorKind::TimedOut,
            "the proxy it goes out through said nothing",
        )
    };
    let answer = http::read_request(&reached, Instant::now() + limit).ok_or_else(silent)?;
    // The answer starts as `HTTP/1.1 200 Connection established` does.
    let status = answer
        .split(|byte| *byte == b' ')
        .nth(1)
        .unwrap_or_default();
    if status.first() == Some(&b'2') && status.len() == 3 {
        Ok(reached)
    } else {
        let status = String::from_utf8_lossy(status);
        Err(io::Error::other(format!(
            "the proxy it goes out through answered {status}"
        )))
    }
}
