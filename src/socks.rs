//! The SOCKS that a proxy speaks with its client, in its version 5 (RFC
//! 1928): reading the request to connect to a destination, and answering
//! it.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpStream};
use std::time::Instant;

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
/// Nothing after the request is taken from the connection, so whatever the
/// client sends next goes to the destination.
pub(crate) fn read(client: &TcpStream, deadline: Instant) -> Result<Destination, ReadError> {
    let unreadable = || ReadError {
        refusal: Refusal::Unreadable,
        answered: false,
    };
    let mut take = |bytes: &mut [u8]| take(client, bytes, deadline).ok_or_else(unreadable);

    let [version, offered] = array(&mut take)?;
    let mut ways = vec![0; offered.into()];
    take(&mut ways)?;
    let way = if version == VERSION && ways.contains(&NOBODY) {
        NOBODY
    } else {
        NO_WAY
    };
    (&*client)
        .write_all(&[VERSION, way])
        .map_err(|_| unreadable())?;
    if version != VERSION || way == NO_WAY {
        return Err(ReadError {
            refusal: Refusal::Unreadable,
            answered: true,
        });
    }

    let [version, asked, _reserved, kind] = array(&mut take)?;
    let host = match kind {
        1 => Ipv4Addr::from(array::<4>(&mut take)?).to_string(),
        4 => Ipv6Addr::from(array::<16>(&mut take)?).to_string(),
        3 => {
            let [length] = array(&mut take)?;
            let mut written = vec![0; length.into()];
            take(&mut written)?;
            let written = String::from_utf8(written).map_err(|_| unreadable())?;
            name(&written).ok_or_else(unreadable)?
        }
        _ => return Err(unreadable()),
    };
    let port = u16::from_be_bytes(array(&mut take)?);
    // The limit was for the request only.
    client.set_read_timeout(None).map_err(|_| unreadable())?;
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
pub(crate) fn answer(mut client: &TcpStream, refusal: Option<&Refusal>) {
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
fn array<const N: usize>(
    take: &mut impl FnMut(&mut [u8]) -> Result<(), ReadError>,
) -> Result<[u8; N], ReadError> {
    let mut bytes = [0; N];
    take(&mut bytes)?;
    Ok(bytes)
}

/// Reads exactly these bytes, or `None` when they do not all come before
/// the deadline.
fn take(mut client: &TcpStream, bytes: &mut [u8], deadline: Instant) -> Option<()> {
    let mut taken = 0;
    while taken < bytes.len() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())?;
        client.set_read_timeout(Some(left)).ok()?;
        match client.read(bytes.get_mut(taken..)?) {
            Ok(0) => return None,
            Ok(count) => taken += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(())
}
