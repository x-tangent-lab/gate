//! The SOCKS that a proxy speaks with its client, in its version 5 (RFC
//! 1928): reading the request to connect to a destination, and answering
//! it.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream};
use std::time::Instant;

use crate::proxy::{Buffered, ClientStream};
use crate::text::name;
use crate::{Credentials, Destination, Refusal};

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
        Some(Refusal::NotListed | Refusal::Denied | Refusal::Local) => 2,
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

/// Performs a SOCKS 5 client handshake (RFC 1928, plus optional RFC 1929
/// username/password authentication) over `upstream` to connect to `target`.
///
/// When `resolved` is `Some(ip)`, connects to that IP (`socks5://`); when
/// `None`, sends domain names to the upstream proxy for remote resolution
/// (`socks5h://`).
pub(crate) fn connect_upstream(
    mut upstream: &TcpStream,
    target: &Destination,
    resolved: Option<IpAddr>,
    credentials: Option<&Credentials>,
    deadline: Instant,
) -> io::Result<()> {
    const USERPASS: u8 = 2;

    if let Some(creds) = credentials {
        if creds.username.len() > 255 || creds.password.len() > 255 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "SOCKS 5 username and password must each be at most 255 bytes",
            ));
        }
        upstream.write_all(&[VERSION, 2, NOBODY, USERPASS])?;
    } else {
        upstream.write_all(&[VERSION, 1, NOBODY])?;
    }

    let mut chosen = [0u8; 2];
    read_exact_deadline(upstream, &mut chosen, deadline)?;
    if chosen[0] != VERSION {
        return Err(io::Error::other(
            "the proxy it goes out through did not speak SOCKS 5",
        ));
    }
    match chosen[1] {
        NOBODY => {}
        USERPASS => {
            let Some(creds) = credentials else {
                return Err(io::Error::other(
                    "the proxy it goes out through required authentication",
                ));
            };
            let mut auth = Vec::with_capacity(3 + creds.username.len() + creds.password.len());
            auth.push(1); // RFC 1929 subnegotiation version
            auth.push(creds.username.len() as u8);
            auth.extend_from_slice(creds.username.as_bytes());
            auth.push(creds.password.len() as u8);
            auth.extend_from_slice(creds.password.as_bytes());
            upstream.write_all(&auth)?;
            let mut status = [0u8; 2];
            read_exact_deadline(upstream, &mut status, deadline)?;
            if status[1] != 0 {
                return Err(io::Error::other(
                    "the proxy it goes out through refused authentication",
                ));
            }
        }
        _ => {
            return Err(io::Error::other(
                "the proxy it goes out through accepted no authentication method",
            ));
        }
    }

    let mut req = Vec::with_capacity(7 + target.host.len());
    req.extend_from_slice(&[VERSION, CONNECT, 0]);
    let ip = resolved.or_else(|| target.host.parse::<IpAddr>().ok());
    match ip {
        Some(IpAddr::V4(v4)) => {
            req.push(1);
            req.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            req.push(4);
            req.extend_from_slice(&v6.octets());
        }
        None => {
            if target.host.len() > 255 {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "destination host name exceeds SOCKS 5 limit",
                ));
            }
            req.push(3);
            req.push(target.host.len() as u8);
            req.extend_from_slice(target.host.as_bytes());
        }
    }
    req.extend_from_slice(&target.port.to_be_bytes());
    upstream.write_all(&req)?;

    let mut head = [0u8; 4];
    read_exact_deadline(upstream, &mut head, deadline)?;
    if head[0] != VERSION {
        return Err(io::Error::other(
            "the proxy it goes out through sent an invalid SOCKS 5 reply",
        ));
    }
    if head[1] != 0 {
        return Err(io::Error::other(format!(
            "the proxy it goes out through replied {}",
            head[1]
        )));
    }
    match head[3] {
        1 => {
            let mut skip = [0u8; 6];
            read_exact_deadline(upstream, &mut skip, deadline)?;
        }
        4 => {
            let mut skip = [0u8; 18];
            read_exact_deadline(upstream, &mut skip, deadline)?;
        }
        3 => {
            let mut len = [0u8; 1];
            read_exact_deadline(upstream, &mut len, deadline)?;
            let mut skip = vec![0u8; usize::from(len[0]) + 2];
            read_exact_deadline(upstream, &mut skip, deadline)?;
        }
        _ => {
            return Err(io::Error::other(
                "the proxy it goes out through sent an unknown address type",
            ));
        }
    }
    upstream.set_read_timeout(None)?;
    Ok(())
}

fn read_exact_deadline(
    mut stream: &TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut read = 0;
    while read < buf.len() {
        let Some(left) = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
        else {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "the proxy it goes out through said nothing",
            ));
        };
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut buf[read..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "the proxy it goes out through closed the connection",
                ));
            }
            Ok(n) => read += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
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
