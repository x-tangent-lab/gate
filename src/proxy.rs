//! What a proxy does with one connection before any byte is copied: it reads
//! the connection's request, decides whether its destination is allowed,
//! connects to it, and answers.

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Instant;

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
    let reached = reach(proxy, &asked.destination).and_then(|reached| {
        // A request for a page goes on to its destination, which answers
        // it. The proxy answers every other request, and this one too when
        // it cannot go on.
        match &asked.page {
            Some(page) => match (&reached).write_all(page) {
                Ok(()) => Ok(reached),
                Err(error) => Err(Refusal::Unreachable(error)),
            },
            None => Ok(reached),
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

/// Connects to a destination that the list allows.
fn reach(proxy: &Proxy, destination: &Destination) -> Result<TcpStream, Refusal> {
    let Destination { host, port } = destination;
    if !allow::lists(&proxy.allow, host, *port) {
        return Err(Refusal::NotListed);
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
