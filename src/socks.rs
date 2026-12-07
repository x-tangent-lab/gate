//! The SOCKS that a proxy speaks with its client, in its version 5 (RFC
//! 1928): reading the request to connect to a destination, and answering
//! it.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use crate::proxy::{Buffered, ClientStream};
use crate::text::name;
use crate::{Destination, Refusal};

/// The first byte of everything that either side writes, which is also
/// what tells a connection of SOCKS from one of HTTP.
pub(crate) const VERSION: u8 = 5;

/// The way to say who the client is that asks for nothing: the one way
/// that this proxy takes.
const NOBODY: u8 = 0;

/// The answer to a client that offers no way this proxy takes.
const NO_WAY: u8 = 0xff;

/// What a client asks for, of which a proxy does the first only: to
/// connect.
const CONNECT: u8 = 1;

/// Failure while reading a SOCKS 5 handshake or request.
pub(crate) struct ReadError {
    pub refusal: Refusal,
    /// `true` when the client has already been answered (for example with
    /// `[5, 0xff]` for no acceptable authentication method) and must be closed
    /// without sending a second reply.
    pub answered: bool,
}

/// Reads what a client opens its connection with, up to `deadline`: the
/// ways it offers to say who it is, then its request. Returns the
/// destination it asks to connect to.
///
/// Any trailing bytes already read stay inside `client` so they can be
/// prepended when joining the connection.
pub(crate) fn read<S: ClientStream>(
    client: &mut Buffered<S>,
    deadline: Instant,
) -> Result<Destination, ReadError> {
    let unreadable = || ReadError {
        refusal: Refusal::Unreadable,
        answered: false,
    };

    let [version, offered] = array(client, deadline)?;
    let mut ways = vec![0; offered.into()];
    client
        .take_exact(&mut ways, deadline)
        .ok_or_else(unreadable)?;
    let way = if version == VERSION && ways.contains(&NOBODY) {
        NOBODY
    } else {
        NO_WAY
    };
    client
        .write_all(&[VERSION, way])
        .map_err(|_| unreadable())?;
    if version != VERSION || way == NO_WAY {
        return Err(ReadError {
            refusal: Refusal::Unreadable,
            answered: true,
        });
    }

    let [version, asked, _reserved, kind] = array(client, deadline)?;
    let host = match kind {
        1 => Ipv4Addr::from(array::<4, _>(client, deadline)?).to_string(),
        4 => Ipv6Addr::from(array::<16, _>(client, deadline)?).to_string(),
        3 => {
            let [length] = array(client, deadline)?;
            let mut written = vec![0; length.into()];
            client
                .take_exact(&mut written, deadline)
                .ok_or_else(unreadable)?;
            let written = String::from_utf8(written).map_err(|_| unreadable())?;
            name(&written).ok_or_else(unreadable)?
        }
        _ => return Err(unreadable()),
    };
    let port = u16::from_be_bytes(array(client, deadline)?);
    // The limit was for the request only.
    client.clear_read_timeout().map_err(|_| unreadable())?;
    if version != VERSION || port == 0 {
        return Err(unreadable());
    }
    if asked != CONNECT {
        return Err(ReadError {
            refusal: Refusal::NotATunnel,
            answered: false,
        });
    }
    Ok(Destination { host, port })
}

/// Answers a request: the way to its destination is open, or why it is not.
pub(crate) fn answer<S: ClientStream>(client: &mut Buffered<S>, refusal: Option<&Refusal>) {
    let reply = match refusal {
        None => 0,
        // A failure that the protocol has no word for.
        Some(Refusal::Unreadable) => 1,
        // Not allowed by the rules.
        Some(Refusal::NotListed | Refusal::Local) => 2,
        // The host cannot be reached.
        Some(Refusal::Unreachable(_)) => 4,
        // What was asked for is not supported.
        Some(Refusal::NotATunnel) => 7,
    };
    // The address that follows is the one the proxy connected from, which
    // no client needs: it is left empty, as an IPv4 address.
    let answer = [VERSION, reply, 0, 1, 0, 0, 0, 0, 0, 0];
    // A client that has left needs no answer.
    let _ = client.write_all(&answer);
}

/// Reads exactly as many bytes as an array holds.
fn array<const N: usize, S: ClientStream>(
    client: &mut Buffered<S>,
    deadline: Instant,
) -> Result<[u8; N], ReadError> {
    let mut bytes = [0; N];
    client.take_exact(&mut bytes, deadline).ok_or(ReadError {
        refusal: Refusal::Unreadable,
        answered: false,
    })?;
    Ok(bytes)
}
