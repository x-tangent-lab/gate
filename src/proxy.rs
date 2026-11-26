//! What a proxy does with one connection before any byte is copied: it reads
//! the connection's request, decides whether its destination is allowed,
//! connects to it, and answers.

use std::net::{TcpStream, ToSocketAddrs};

use crate::{Destination, Proxy, Refusal, allow, http};

/// Opens the destination that `client` asks for. Returns that destination,
/// if the request could be read, and the connection to it or why there is
/// none. The client has been answered either way.
pub(crate) fn open(
    proxy: &Proxy,
    client: &TcpStream,
) -> (Option<Destination>, Result<TcpStream, Refusal>) {
    let destination = match http::read(client, proxy.request_limit) {
        Ok(destination) => destination,
        Err(refusal) => {
            http::answer(client, Some(&refusal));
            return (None, Err(refusal));
        }
    };
    let reached = reach(proxy, &destination);
    http::answer(client, reached.as_ref().err());
    (Some(destination), reached)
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
