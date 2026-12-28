//! The SOCKS that a proxy speaks with its client (RFC 1928, plus optional
//! RFC 1929 username/password authentication) and with an upstream SOCKS 5
//! proxy over any stream transport (TCP, Unix domain socket, or Linux
//! `AF_VSOCK`).

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use crate::proxy::{Buffered, ClientStream};
use crate::text::name;
use crate::{Authenticator, Credentials, Destination, Refusal};

/// The first byte of everything that either side writes, which is also
/// what tells a connection of SOCKS from one of HTTP.
pub(crate) const VERSION: u8 = 5;

/// No authentication required (RFC 1928 §3).
const NOBODY: u8 = 0;

/// Username/password authentication (RFC 1929).
const USERPASS: u8 = 2;

/// RFC 1929 subnegotiation version.
const USERPASS_VERSION: u8 = 1;

/// The answer to a client that offers no way this proxy takes.
const NO_WAY: u8 = 0xff;

/// What a client asks for, of which a proxy does the first only: to
/// connect.
const CONNECT: u8 = 1;

/// Failure while reading a SOCKS 5 handshake or request.
pub(crate) struct ReadError {
    pub refusal: Refusal,
    /// `true` when the client has already been answered (for example with
    /// `[5, 0xff]` or `[1, 1]`) and must be closed without sending a second
    /// reply.
    pub answered: bool,
    /// Authenticated identity if RFC 1929 succeeded before a later failure.
    pub identity: Option<String>,
}

/// Reads what a client opens its connection with, up to `deadline`: method
/// negotiation, optional RFC 1929 username/password authentication, and its
/// `CONNECT` request. Returns `(destination, identity)`.
///
/// Any trailing bytes already read stay inside `client` so they can be
/// prepended when joining the connection.
pub(crate) fn read<S: ClientStream>(
    client: &mut Buffered<S>,
    authenticator: Option<&dyn Authenticator>,
    deadline: Instant,
) -> Result<(Destination, Option<String>), ReadError> {
    let unreadable = |identity: Option<String>| ReadError {
        refusal: Refusal::Unreadable,
        answered: false,
        identity,
    };

    let [version, offered] = array(client, deadline, None)?;
    let mut ways = vec![0; offered.into()];
    client
        .take_exact(&mut ways, deadline)
        .ok_or_else(|| unreadable(None))?;

    let required = if authenticator.is_some() {
        USERPASS
    } else {
        NOBODY
    };
    let way = if version == VERSION && ways.contains(&required) {
        required
    } else {
        NO_WAY
    };
    client
        .write_all(&[VERSION, way])
        .map_err(|_| unreadable(None))?;
    if version != VERSION {
        return Err(ReadError {
            refusal: Refusal::Unreadable,
            answered: true,
            identity: None,
        });
    }
    if way == NO_WAY {
        let refusal = if authenticator.is_some() {
            Refusal::AuthRequired
        } else {
            Refusal::Unreadable
        };
        return Err(ReadError {
            refusal,
            answered: true,
            identity: None,
        });
    }

    let identity = if let Some(auth) = authenticator {
        Some(authenticate_client(client, auth, deadline)?)
    } else {
        None
    };

    let [version, asked, _reserved, kind] = array(client, deadline, identity.clone())?;
    let host = match kind {
        1 => Ipv4Addr::from(array::<4, _>(client, deadline, identity.clone())?).to_string(),
        4 => Ipv6Addr::from(array::<16, _>(client, deadline, identity.clone())?).to_string(),
        3 => {
            let [length] = array(client, deadline, identity.clone())?;
            let mut written = vec![0; length.into()];
            client
                .take_exact(&mut written, deadline)
                .ok_or_else(|| unreadable(identity.clone()))?;
            let written = String::from_utf8(written).map_err(|_| unreadable(identity.clone()))?;
            name(&written).ok_or_else(|| unreadable(identity.clone()))?
        }
        _ => return Err(unreadable(identity)),
    };
    let port = u16::from_be_bytes(array(client, deadline, identity.clone())?);
    // The limit was for the request only.
    client
        .clear_read_timeout()
        .map_err(|_| unreadable(identity.clone()))?;
    if version != VERSION || port == 0 {
        return Err(unreadable(identity));
    }
    if asked != CONNECT {
        return Err(ReadError {
            refusal: Refusal::NotATunnel,
            answered: false,
            identity,
        });
    }
    Ok((Destination { host, port }, identity))
}

/// Runs RFC 1929 username/password subnegotiation with a SOCKS 5 client.
fn authenticate_client<S: ClientStream>(
    client: &mut Buffered<S>,
    authenticator: &dyn Authenticator,
    deadline: Instant,
) -> Result<String, ReadError> {
    let unreadable = || ReadError {
        refusal: Refusal::Unreadable,
        answered: true,
        identity: None,
    };
    let [ver, ulen] = array(client, deadline, None).map_err(|_| unreadable())?;
    if ver != USERPASS_VERSION {
        let _ = client.write_all(&[USERPASS_VERSION, 1]);
        return Err(unreadable());
    }
    let mut user = vec![0u8; usize::from(ulen)];
    client
        .take_exact(&mut user, deadline)
        .ok_or_else(unreadable)?;
    let [plen] = array(client, deadline, None).map_err(|_| unreadable())?;
    let mut pass = vec![0u8; usize::from(plen)];
    client
        .take_exact(&mut pass, deadline)
        .ok_or_else(unreadable)?;
    let (Ok(username), Ok(password)) = (String::from_utf8(user), String::from_utf8(pass)) else {
        let _ = client.write_all(&[USERPASS_VERSION, 1]);
        return Err(unreadable());
    };
    match authenticator.authenticate(&username, &password) {
        Some(identity) => {
            client
                .write_all(&[USERPASS_VERSION, 0])
                .map_err(|_| unreadable())?;
            Ok(identity)
        }
        None => {
            let _ = client.write_all(&[USERPASS_VERSION, 1]);
            Err(ReadError {
                refusal: Refusal::AuthRequired,
                answered: true,
                identity: None,
            })
        }
    }
}

/// Answers a request: the way to its destination is open, or why it is not.
pub(crate) fn answer<S: ClientStream>(client: &mut Buffered<S>, refusal: Option<&Refusal>) {
    let reply = match refusal {
        None => 0,
        // A failure that the protocol has no word for.
        Some(Refusal::Unreadable) => 1,
        // Not allowed by the rules.
        Some(Refusal::AuthRequired | Refusal::NotListed | Refusal::Denied | Refusal::Local) => 2,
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
/// (`socks5h://`). Returns any trailing bytes already read past the upstream
/// reply (such as a server-first banner).
pub(crate) fn connect_upstream<S: ClientStream>(
    upstream: S,
    target: &Destination,
    resolved: Option<IpAddr>,
    credentials: Option<&Credentials>,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let mut upstream = Buffered::new(upstream);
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
    upstream.take_exact_io(&mut chosen, deadline)?;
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
            auth.push(USERPASS_VERSION);
            auth.push(creds.username.len() as u8);
            auth.extend_from_slice(creds.username.as_bytes());
            auth.push(creds.password.len() as u8);
            auth.extend_from_slice(creds.password.as_bytes());
            upstream.write_all(&auth)?;
            let mut status = [0u8; 2];
            upstream.take_exact_io(&mut status, deadline)?;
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
    upstream.take_exact_io(&mut head, deadline)?;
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
            upstream.take_exact_io(&mut skip, deadline)?;
        }
        4 => {
            let mut skip = [0u8; 18];
            upstream.take_exact_io(&mut skip, deadline)?;
        }
        3 => {
            let mut len = [0u8; 1];
            upstream.take_exact_io(&mut len, deadline)?;
            let mut skip = vec![0u8; usize::from(len[0]) + 2];
            upstream.take_exact_io(&mut skip, deadline)?;
        }
        _ => {
            return Err(io::Error::other(
                "the proxy it goes out through sent an unknown address type",
            ));
        }
    }
    upstream.clear_read_timeout()?;
    Ok(upstream.into_leftover())
}

/// Reads exactly as many bytes as an array holds.
fn array<const N: usize, S: ClientStream>(
    client: &mut Buffered<S>,
    deadline: Instant,
    identity: Option<String>,
) -> Result<[u8; N], ReadError> {
    let mut bytes = [0; N];
    client.take_exact(&mut bytes, deadline).ok_or(ReadError {
        refusal: Refusal::Unreadable,
        answered: false,
        identity,
    })?;
    Ok(bytes)
}
