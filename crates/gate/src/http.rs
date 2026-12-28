//! The HTTP that a proxy speaks with its client: reading the request for a
//! destination, which asks to connect to it or for a page of it, and
//! answering it.

use std::time::Instant;

use crate::proxy::{Buffered, ClientStream};
use crate::text::{Host, base64_decode, base64_encode, host_and_port, name};
use crate::{Credentials, Destination, Refusal};

/// A request is given up once more than this many bytes have come without
/// its end.
pub(crate) const LONGEST: usize = 8192;

/// What ends a request: the empty line after its last header.
pub(crate) const END: &[u8] = b"\r\n\r\n";

/// What a client asks for with the request that it opens its connection
/// with.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    pub destination: Destination,
    /// For a request for a page, that request, which goes on before
    /// anything else. Whoever it goes on to then answers the client. It is
    /// `None` for a request to connect, which the proxy answers.
    pub page: Option<Page>,
    /// Validated `(username, password)` decoded from a single
    /// `Proxy-Authorization: Basic ...` header, if present and well-formed.
    pub basic_auth: Option<(String, String)>,
}

/// A request for a page, in the two forms it goes on in.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Page {
    /// As the server of the page takes it: with the path of the page.
    pub for_its_server: Vec<u8>,
    /// As another proxy takes it: with the address of the page.
    pub for_a_proxy: Vec<u8>,
}

/// Reads the request that a client opens its connection with, and returns
/// what it asks for.
///
/// Any bytes already read past the request stay inside `client` so they can
/// be prepended when joining the connection.
pub(crate) fn read<S: ClientStream>(
    client: &mut Buffered<S>,
    deadline: Instant,
) -> Result<Asked, Refusal> {
    let request = client
        .read_http_head(LONGEST, deadline)
        .ok_or(Refusal::Unreadable)?;
    parse(&request)
}

/// Answers a request: the way to its destination is open, or why it is not.
pub(crate) fn answer<S: ClientStream>(client: &mut Buffered<S>, refusal: Option<&Refusal>) {
    let answer: &[u8] = match refusal {
        None => b"HTTP/1.1 200 Connection established\r\n\r\n",
        Some(Refusal::Unreadable) => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        Some(Refusal::NotATunnel) => {
            b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\n\r\n"
        }
        Some(Refusal::AuthRequired) => {
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"gate\"\r\nContent-Length: 0\r\n\r\n"
        }
        Some(Refusal::NotListed | Refusal::Denied | Refusal::Local) => {
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
        }
        Some(Refusal::Unreachable(_)) => b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
    };
    // A client that has left needs no answer.
    let _ = client.write_all(answer);
}

/// Builds a `Proxy-Authorization: Basic ...` header line (including trailing
/// `\r\n`) for an upstream HTTP proxy.
pub(crate) fn proxy_authorization(creds: &Credentials) -> String {
    let raw = format!("{}:{}", creds.username, creds.password);
    let encoded = base64_encode(raw.as_bytes());
    format!("Proxy-Authorization: Basic {encoded}\r\n")
}

/// Inserts `Proxy-Authorization: Basic ...` into an already-formatted
/// proxy-form HTTP request head (ending in `\r\n\r\n`).
pub(crate) fn with_proxy_authorization(page: &[u8], creds: &Credentials) -> Vec<u8> {
    let header = proxy_authorization(creds);
    let mut out = Vec::with_capacity(page.len() + header.len());
    if let Some(prefix) = page.strip_suffix(b"\r\n") {
        out.extend_from_slice(prefix);
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(b"\r\n");
    } else {
        out.extend_from_slice(page);
    }
    out
}

/// Extracts `(username, password)` from a single unambiguous
/// `Proxy-Authorization: Basic <base64>` header. Returns `None` if absent,
/// duplicated, folded, non-Basic, or malformed.
fn extract_basic_auth(headers: &str) -> Option<(String, String)> {
    if headers.is_empty() {
        return None;
    }
    let mut found: Option<&str> = None;
    let mut in_auth = false;
    for line in headers.split("\r\n") {
        if line.starts_with([' ', '\t']) {
            if in_auth {
                return None;
            }
            continue;
        }
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("proxy-authorization") {
            if found.is_some() {
                return None;
            }
            found = Some(value);
            in_auth = true;
        } else {
            in_auth = false;
        }
    }
    let value = found?.trim_ascii();
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64_decode(token.trim_ascii_start())?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

/// Reads a request by its first line, such as
/// `CONNECT example.com:443 HTTP/1.1` or `GET http://example.com/ HTTP/1.1`.
/// The headers of a request to connect change nothing. Those of a request
/// for a page go on to the destination.
fn parse(request: &[u8]) -> Result<Asked, Refusal> {
    let request = str::from_utf8(request).map_err(|_| Refusal::Unreadable)?;
    let head = request
        .strip_suffix("\r\n\r\n")
        .ok_or(Refusal::Unreadable)?;
    let (first, headers) = match head.split_once("\r\n") {
        Some((first, headers)) => (first, headers),
        None => (head, ""),
    };
    if first.bytes().any(|b| b == b'\r' || b == b'\n') {
        return Err(Refusal::Unreadable);
    }
    validate_headers(headers)?;
    let mut words = first.split(' ');
    let (Some(method), Some(target), Some(version @ ("HTTP/1.0" | "HTTP/1.1")), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(Refusal::Unreadable);
    };
    if !is_token(method) {
        return Err(Refusal::Unreadable);
    }
    let basic_auth = extract_basic_auth(headers);
    if method == "CONNECT" {
        let destination = destination(target).ok_or(Refusal::Unreadable)?;
        return Ok(Asked {
            destination,
            page: None,
            basic_auth,
        });
    }
    // Any other request is for a page, which names its destination with
    // the address of the page. It is not for this proxy otherwise.
    let scheme = target.get(..PLAIN.len()).unwrap_or_default();
    if !scheme.eq_ignore_ascii_case(PLAIN) {
        return Err(Refusal::NotATunnel);
    }
    let address = &target[PLAIN.len()..];
    let (host, path) = match address.find(['/', '?']) {
        Some(at) => address.split_at(at),
        None => (address, ""),
    };
    if path.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err(Refusal::Unreadable);
    }
    // A page with no port is on the one of plain HTTP.
    let with_port = format!("{host}:80");
    let destination = destination(host)
        .or_else(|| destination(&with_port))
        .ok_or(Refusal::Unreadable)?;
    let slash = if path.starts_with('/') { "" } else { "/" };
    let passed_on = |target: String| passed_on(method, &target, version, host, headers);
    let page = Page {
        for_its_server: passed_on(format!("{slash}{path}")),
        for_a_proxy: passed_on(format!("{PLAIN}{host}{slash}{path}")),
    };
    Ok(Asked {
        destination,
        page: Some(page),
        basic_auth,
    })
}

/// Validates header lines: rejects bare `\r` or `\n`, leading continuation
/// lines with no preceding header, empty lines, and invalid header field names.
fn validate_headers(headers: &str) -> Result<(), Refusal> {
    if headers.is_empty() {
        return Ok(());
    }
    let mut saw_header = false;
    for line in headers.split("\r\n") {
        if line.is_empty() || line.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(Refusal::Unreadable);
        }
        if line.starts_with([' ', '\t']) {
            if !saw_header {
                return Err(Refusal::Unreadable);
            }
            continue;
        }
        let Some((name, _)) = line.split_once(':') else {
            return Err(Refusal::Unreadable);
        };
        if !is_token(name) {
            return Err(Refusal::Unreadable);
        }
        saw_header = true;
    }
    Ok(())
}

/// Whether `text` is a non-empty HTTP token (RFC 9110 §5.6.2).
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// What the address of a page starts with, when the page is over plain
/// HTTP.
const PLAIN: &str = "http://";

/// The headers of a request that are for the proxy, or that the proxy
/// writes itself: the destination gets none of them from the client.
const NOT_PASSED_ON: [&str; 5] = [
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
];

/// A request for a page as it goes on, for this target: the host that the
/// address of the page names, whatever the client wrote for one, the
/// client's headers but the ones that were for the proxy (including any
/// hop-by-hop headers nominated by `Connection`), and the order to close the
/// connection after the answer, so that one connection carries one request
/// to one destination.
fn passed_on(method: &str, target: &str, version: &str, host: &str, headers: &str) -> Vec<u8> {
    let mut hop_by_hop: Vec<String> = Vec::new();
    let mut in_connection = false;
    if !headers.is_empty() {
        for line in headers.split("\r\n") {
            let value = if line.starts_with([' ', '\t']) {
                in_connection.then_some(line)
            } else {
                let (name, rest) = line.split_once(':').unwrap_or((line, ""));
                in_connection = name.eq_ignore_ascii_case("connection");
                in_connection.then_some(rest)
            };
            if let Some(value) = value {
                for token in value.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                    hop_by_hop.push(token.to_ascii_lowercase());
                }
            }
        }
    }

    let mut request = format!("{method} {target} {version}\r\nHost: {host}\r\n");
    let mut kept = false;
    if !headers.is_empty() {
        for line in headers.split("\r\n") {
            // A line that starts with a blank goes on with the header before.
            if !line.starts_with([' ', '\t']) {
                let name = line.split(':').next().unwrap_or_default();
                let static_drop = NOT_PASSED_ON.iter().any(|d| name.eq_ignore_ascii_case(d));
                let dynamic_drop = hop_by_hop.iter().any(|d| name.eq_ignore_ascii_case(d));
                kept = !static_drop && !dynamic_drop;
            }
            if kept {
                request.push_str(line);
                request.push_str("\r\n");
            }
        }
    }
    request.push_str("Connection: close\r\n\r\n");
    request.into_bytes()
}

/// The destination that a host and a port name, as a request writes them.
fn destination(target: &str) -> Option<Destination> {
    let (host, port) = host_and_port(target)?;
    let host = match host {
        Host::Address(address) => address.to_string(),
        Host::Written(host) => name(host)?,
    };
    Some(Destination { host, port })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(first_line: &str) -> Result<(String, u16), Refusal> {
        let request = format!("{first_line}\r\nHost: ignored\r\n\r\n");
        let asked = parse(request.as_bytes())?;
        Ok((asked.destination.host, asked.destination.port))
    }

    /// The request for a page that goes on to its destination, as text,
    /// and that destination.
    fn page(request: &str) -> (String, String) {
        let asked = parse(request.as_bytes()).unwrap();
        let page = asked.page.expect("a page");
        // The form for a proxy differs by the address alone.
        let server = String::from_utf8(page.for_its_server).unwrap();
        let proxy = String::from_utf8(page.for_a_proxy).unwrap();
        let (first, rest) = server.split_once(' ').unwrap();
        let (_, after) = proxy.split_once(' ').unwrap();
        let host = rest
            .split("Host: ")
            .nth(1)
            .unwrap()
            .split('\r')
            .next()
            .unwrap();
        assert_eq!(after, format!("http://{host}{rest}"), "{first}");
        (asked.destination.to_string(), server)
    }

    #[test]
    fn reads_addresses() {
        let ipv4 = asked("CONNECT 192.0.2.7:80 HTTP/1.1").unwrap();
        assert_eq!(ipv4, ("192.0.2.7".into(), 80));
        let ipv6 = asked("CONNECT [2001:DB8:0:0::7]:80 HTTP/1.1").unwrap();
        assert_eq!(ipv6, ("2001:db8::7".into(), 80));
    }

    /// A request that names no destination is not for a proxy: one for a
    /// path alone, or for an address that is not over plain HTTP.
    #[test]
    fn a_request_that_names_no_destination_is_not_for_a_proxy() {
        for line in [
            "GET / HTTP/1.1",
            "POST / HTTP/1.0",
            "GET https://example.com/ HTTP/1.1",
            "GET ftp://example.com/ HTTP/1.1",
            "GET example.com:80 HTTP/1.1",
            "OPTIONS * HTTP/1.1",
        ] {
            assert!(matches!(asked(line), Err(Refusal::NotATunnel)), "{line}");
        }
    }

    /// A request for a page names its destination with the address of the
    /// page, on port 80 when the address has none. It goes on with the
    /// path in the place of the address, and a path of `/` when the address
    /// has none.
    #[test]
    fn a_request_for_a_page_goes_on_with_its_path() {
        for (address, destination, path, host) in [
            ("http://example.com/", "example.com:80", "/", "example.com"),
            ("http://example.com", "example.com:80", "/", "example.com"),
            (
                "HTTP://Example.COM:8080/a/b?c=d",
                "example.com:8080",
                "/a/b?c=d",
                "Example.COM:8080",
            ),
            (
                "http://example.com?c=d",
                "example.com:80",
                "/?c=d",
                "example.com",
            ),
            (
                "http://192.0.2.7:81/x",
                "192.0.2.7:81",
                "/x",
                "192.0.2.7:81",
            ),
            (
                "http://[2001:db8::7]/x",
                "[2001:db8::7]:80",
                "/x",
                "[2001:db8::7]",
            ),
        ] {
            let request = format!("GET {address} HTTP/1.1\r\n\r\n");
            let expected =
                format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            assert_eq!(page(&request), (destination.into(), expected), "{address}");
        }
        for unreadable in [
            "http://",
            "http://:80/",
            "http://user@example.com/",
            "http://exa mple/",
        ] {
            let request = format!("GET {unreadable} HTTP/1.1\r\n\r\n");
            assert!(parse(request.as_bytes()).is_err(), "{unreadable}");
        }
    }

    /// The destination gets the headers of the client, but the ones that
    /// are for the proxy. It gets the host that the address names, whatever
    /// the client wrote for one, so that a request cannot be for another
    /// site than the one that was allowed. And it is told to close the
    /// connection after its answer.
    #[test]
    fn a_request_for_a_page_goes_on_without_what_was_for_the_proxy() {
        let request = "POST http://example.com/form HTTP/1.0\r\n\
                       Host: elsewhere.test\r\n\
                       Accept: text/plain,\r\n\ttext/html\r\n\
                       Proxy-Connection: keep-alive\r\n\
                       proxy-authorization: Basic abc\r\n\
                       Connection: keep-alive,\r\n upgrade\r\n\
                       Upgrade: h2c\r\n\
                       Keep-Alive: timeout=5\r\n\
                       Content-Length: 4\r\n\r\n";
        let expected = "POST /form HTTP/1.0\r\n\
                        Host: example.com\r\n\
                        Accept: text/plain,\r\n\ttext/html\r\n\
                        Content-Length: 4\r\n\
                        Connection: close\r\n\r\n";
        assert_eq!(page(request), ("example.com:80".into(), expected.into()));
    }

    #[test]
    fn rejects_smuggling_and_malformed_headers() {
        let bad_requests = [
            // Bare LF in path
            "GET http://example.com/a\nHost:evil.com HTTP/1.1\r\n\r\n",
            // Bare CR in path
            "GET http://example.com/a\rHost:evil.com HTTP/1.1\r\n\r\n",
            // Bare LF in header value
            "GET http://example.com/ HTTP/1.1\r\nX-Test: a\nHost: evil.com\r\n\r\n",
            // Bare CR in header value
            "GET http://example.com/ HTTP/1.1\r\nX-Test: a\rHost: evil.com\r\n\r\n",
            // Leading whitespace on first header (would fold onto injected Host)
            "GET http://example.com/ HTTP/1.1\r\n Host: evil.com\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\n\tHost: evil.com\r\n\r\n",
            // Header without colon or with whitespace before colon
            "GET http://example.com/ HTTP/1.1\r\nNoColon\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost : evil.com\r\n\r\n",
            // Invalid method token
            "G/T http://example.com/ HTTP/1.1\r\n\r\n",
            "GET\thttp://example.com/ HTTP/1.1\r\n\r\n",
        ];
        for request in bad_requests {
            assert!(
                matches!(parse(request.as_bytes()), Err(Refusal::Unreadable)),
                "{request:?}"
            );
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

    #[test]
    fn extracts_basic_proxy_authorization_and_rejects_ambiguous_headers() {
        let valid = b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: basic YWxpY2U6c2VjcmV0\r\n\r\n";
        let asked = parse(valid).unwrap();
        assert_eq!(asked.basic_auth, Some(("alice".into(), "secret".into())));

        // Password containing colons and empty password both work.
        let colon_pw = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\n",
            base64_encode(b"alice:a:b:c")
        );
        assert_eq!(
            parse(colon_pw.as_bytes()).unwrap().basic_auth,
            Some(("alice".into(), "a:b:c".into()))
        );

        // Missing, non-Basic, invalid base64, no colon, duplicate, or folded -> None.
        for req in [
            "CONNECT example.com:443 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer tok\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic not-b64\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic YWxpY2U=\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic\r\n YWxpY2U6c2VjcmV0\r\n\r\n",
        ] {
            assert_eq!(parse(req.as_bytes()).unwrap().basic_auth, None, "{req:?}");
        }
    }
}
