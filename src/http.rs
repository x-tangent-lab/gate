//! The HTTP that a proxy speaks with its client: reading the request for a
//! destination, and answering it.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::text::{Host, host_and_port};
use crate::{Destination, Refusal};

/// A request is given up once more than this many bytes have come without
/// its end.
const LONGEST: usize = 8192;

/// What ends a request: the empty line after its last header.
const END: &[u8] = b"\r\n\r\n";

/// Reads the request that a client opens its connection with, and returns
/// the destination it asks for.
///
/// Nothing after the request is taken from the connection, so whatever the
/// client sends next goes to the destination.
pub(crate) fn read(client: &TcpStream, limit: Duration) -> Result<Destination, Refusal> {
    let request = read_request(client, limit).ok_or(Refusal::Unreadable)?;
    parse(&request)
}

/// Answers a request: the way to its destination is open, or why it is not.
pub(crate) fn answer(mut client: &TcpStream, refusal: Option<&Refusal>) {
    let answer: &[u8] = match refusal {
        None => b"HTTP/1.1 200 Connection established\r\n\r\n",
        Some(Refusal::Unreadable) => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        Some(Refusal::NotATunnel) => {
            b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\n\r\n"
        }
        Some(Refusal::NotListed | Refusal::Local) => {
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
        }
        Some(Refusal::Unreachable(_)) => b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
    };
    // A client that has left needs no answer.
    let _ = client.write_all(answer);
}

/// Reads up to the end of the request and no further, or `None` when no
/// whole request comes within the limit.
fn read_request(mut client: &TcpStream, limit: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + limit;
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while request.len() <= LONGEST {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())?;
        client.set_read_timeout(Some(left)).ok()?;
        // Looks at what has arrived without taking it, since some of it may
        // come after the request.
        let arrived = match client.peek(&mut chunk) {
            Ok(0) => return None,
            Ok(arrived) => arrived,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        let before = request.len();
        request.extend_from_slice(chunk.get(..arrived)?);
        // The end may have started in what was read before.
        let searched = before.saturating_sub(END.len() - 1);
        let end = request
            .get(searched..)?
            .windows(END.len())
            .position(|window| window == END)
            .map(|at| searched + at + END.len());
        let taken = end.map_or(arrived, |end| end - before);
        client.read_exact(chunk.get_mut(..taken)?).ok()?;
        if let Some(end) = end {
            request.truncate(end);
            // The limit was for the request only.
            client.set_read_timeout(None).ok()?;
            return Some(request);
        }
    }
    None
}

/// Reads the first line of a request, such as
/// `CONNECT example.com:443 HTTP/1.1`. The headers that follow change
/// nothing.
fn parse(request: &[u8]) -> Result<Destination, Refusal> {
    let request = str::from_utf8(request).map_err(|_| Refusal::Unreadable)?;
    let mut words = request.lines().next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some("HTTP/1.0" | "HTTP/1.1"), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(Refusal::Unreadable);
    };
    if method != "CONNECT" {
        return Err(Refusal::NotATunnel);
    }
    let (host, port) = host_and_port(target).ok_or(Refusal::Unreadable)?;
    let host = match host {
        Host::Address(address) => Some(address.to_string()),
        Host::Written(host) => name(host),
    };
    let host = host.ok_or(Refusal::Unreadable)?;
    Ok(Destination { host, port })
}

/// A name or an IPv4 address in lower case and without a final dot, or
/// `None` when `host` holds anything that neither is written with.
fn name(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_');
    let named = !host.is_empty() && host.len() <= 253 && host.bytes().all(plain);
    named.then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(first_line: &str) -> Result<(String, u16), Refusal> {
        let request = format!("{first_line}\r\nHost: ignored\r\n\r\n");
        parse(request.as_bytes()).map(|destination| (destination.host, destination.port))
    }

    #[test]
    fn reads_addresses() {
        let ipv4 = asked("CONNECT 192.0.2.7:80 HTTP/1.1").unwrap();
        assert_eq!(ipv4, ("192.0.2.7".into(), 80));
        let ipv6 = asked("CONNECT [2001:DB8:0:0::7]:80 HTTP/1.1").unwrap();
        assert_eq!(ipv6, ("2001:db8::7".into(), 80));
    }

    #[test]
    fn another_method_is_not_a_tunnel() {
        for line in ["GET http://example.com/ HTTP/1.1", "POST / HTTP/1.0"] {
            assert!(matches!(asked(line), Err(Refusal::NotATunnel)), "{line}");
        }
    }

    #[test]
    fn anything_else_is_unreadable() {
        let lines = [
            "",
            "CONNECT",
            "CONNECT example.com:443",
            "CONNECT example.com:443 HTTP/2",
            "CONNECT example.com:443 HTTP/1.1 more",
            "CONNECT  example.com:443 HTTP/1.1",
            "connect example.com:443 SMTP",
            "CONNECT example.com HTTP/1.1",
            "CONNECT example.com:0 HTTP/1.1",
            "CONNECT example.com:+443 HTTP/1.1",
            "CONNECT example.com:65536 HTTP/1.1",
            "CONNECT example.com: HTTP/1.1",
            "CONNECT :443 HTTP/1.1",
            "CONNECT exa/mple.com:443 HTTP/1.1",
            "CONNECT user@example.com:443 HTTP/1.1",
            "CONNECT [::1:443 HTTP/1.1",
            "CONNECT [example.com]:443 HTTP/1.1",
            "CONNECT ::1:443 HTTP/1.1",
        ];
        for line in lines {
            assert!(matches!(asked(line), Err(Refusal::Unreadable)), "{line}");
        }
    }

    #[test]
    fn bytes_that_are_not_text_are_unreadable() {
        let request = b"CONNECT \xff:443 HTTP/1.1\r\n\r\n";
        assert!(matches!(parse(request), Err(Refusal::Unreadable)));
    }
}
