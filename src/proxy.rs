//! What a proxy does with one connection before any byte is copied: it reads
//! the connection's request, decides whether its destination is allowed,
//! connects to it, and answers.

use std::io::{self, ErrorKind, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::allow::{self, AllowList};
use crate::http::Asked;
use crate::{Destination, Refusal, http, socks};

/// Per-proxy immutable dialing settings shared across connections.
pub(crate) struct Settings {
    pub request_limit: Duration,
    pub connect_limit: Duration,
    pub through: Option<Destination>,
}

/// Opens the destination that `client` asks for. Returns that destination,
/// if the request could be read, and the connection to it or why there is
/// none. The client has been answered either way, or its destination is
/// about to answer it.
pub(crate) fn open(
    allow: &AllowList,
    settings: &Settings,
    client: &TcpStream,
) -> (Option<Destination>, Result<TcpStream, Refusal>) {
    let deadline = Instant::now() + settings.request_limit;
    let speech = Speech::of(client, deadline);
    let asked = match speech.read(client, deadline) {
        Ok(asked) => asked,
        Err((refusal, answered)) => {
            if !answered {
                speech.answer(client, Some(&refusal));
            }
            return (None, Err(refusal));
        }
    };
    let reached = reach(allow, settings, &asked).and_then(|reached| {
        // A request for a page goes on to its destination, which answers
        // it. The proxy answers every other request, and this one too when
        // it cannot go on.
        let page = asked.page.as_ref().map(|page| match settings.through {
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
        let mut first = [0];
        loop {
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                return Speech::Http;
            };
            if client.set_read_timeout(Some(left)).is_err() {
                return Speech::Http;
            }
            match client.peek(&mut first) {
                Ok(1) if first[0] == socks::VERSION => return Speech::Socks,
                Ok(_) => return Speech::Http,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Speech::Http,
            }
        }
    }

    /// Reads the request that the client opens its connection with.
    /// Returns `(refusal, already_answered)` on error.
    fn read(&self, client: &TcpStream, deadline: Instant) -> Result<Asked, (Refusal, bool)> {
        match self {
            Speech::Http => http::read(client, deadline).map_err(|refusal| (refusal, false)),
            Speech::Socks => socks::read(client, deadline)
                .map(|destination| Asked {
                    destination,
                    page: None,
                })
                .map_err(|err| (err.refusal, err.answered)),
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
fn reach(allow: &AllowList, settings: &Settings, asked: &Asked) -> Result<TcpStream, Refusal> {
    let Destination { host, port } = &asked.destination;
    if !allow.lists(host, *port) {
        return Err(Refusal::NotListed);
    }
    if let Some(other) = &settings.through {
        return through(other, asked, settings.connect_limit).map_err(Refusal::Unreachable);
    }
    let addresses = (host.as_str(), *port)
        .to_socket_addrs()
        .map_err(Refusal::Unreachable)?;
    let mut saw_local = false;
    let mut last_error: Option<io::Error> = None;
    for address in addresses {
        let local = allow::is_local(address.ip());
        if local && !allow.lists_address(address.ip(), *port) {
            saw_local = true;
            continue;
        }
        // The connection goes to the address that was just checked, so the
        // name cannot lead somewhere else in between.
        match TcpStream::connect_timeout(&address, settings.connect_limit) {
            Ok(reached) => return Ok(reached),
            Err(error) => last_error = Some(error),
        }
    }
    if let Some(error) = last_error {
        Err(Refusal::Unreachable(error))
    } else if saw_local {
        Err(Refusal::Local)
    } else {
        Err(Refusal::Unreachable(io::Error::new(
            ErrorKind::NotFound,
            "destination has no address",
        )))
    }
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
    parse_connect_answer(&answer)?;
    Ok(reached)
}

/// Checks that an upstream HTTP proxy's `CONNECT` response has an HTTP/1.0 or
/// HTTP/1.1 2xx status line.
fn parse_connect_answer(answer: &[u8]) -> io::Result<()> {
    let first_line = answer
        .split(|byte| *byte == b'\r' || *byte == b'\n')
        .next()
        .unwrap_or_default();
    let mut parts = first_line.splitn(3, |byte| *byte == b' ');
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    let valid_version = version == b"HTTP/1.0" || version == b"HTTP/1.1";
    let valid_status = status.len() == 3 && status.iter().all(u8::is_ascii_digit);
    if valid_version && valid_status && status[0] == b'2' {
        Ok(())
    } else {
        let shown = if status.is_empty() {
            String::from_utf8_lossy(first_line)
        } else {
            String::from_utf8_lossy(status)
        };
        Err(io::Error::other(format!(
            "the proxy it goes out through answered {shown}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_connect_status_lines() {
        assert!(parse_connect_answer(b"HTTP/1.1 200 Connection established\r\n\r\n").is_ok());
        assert!(parse_connect_answer(b"HTTP/1.0 200 OK\r\n\r\n").is_ok());
        assert!(parse_connect_answer(b"HTTP/1.1 200\r\n\r\n").is_ok());
        assert!(parse_connect_answer(b"HTTP/1.1 204 \r\n\r\n").is_ok());

        for bad in [
            b"HTTP/1.1 403 Forbidden\r\n\r\n".as_slice(),
            b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
            b"HTTP/1.1 2ab Weird\r\n\r\n",
            b"GARBAGE 200 OK\r\n\r\n",
            b"HTTP/1.1\r\n\r\n",
        ] {
            assert!(parse_connect_answer(bad).is_err(), "{bad:?}");
        }
    }
}
