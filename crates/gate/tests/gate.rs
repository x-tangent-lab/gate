//! Each test serves a real listening socket on the loopback as a proxy, and
//! talks to it as a client would. The destinations are servers on the
//! loopback too, so no test needs the internet.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use gate::{
    Credentials, Decision, Destination, DialContext, Dialed, Dialer, DirectDialer, EndReason,
    Event, Gate, Overrides, Policy, PortSpec, Protocol, Proxy, Refusal, Report, Request, Rule,
    Server, ServerEvent, Upstream, UpstreamScheme,
};

mod support;

/// Longer than anything here takes, so that a failure is not a hang.
const PATIENCE: Duration = Duration::from_secs(5);

/// The address that the proxies and the destinations of the tests use.
const LOOPBACK: &str = "127.0.0.1";

/// A proxy on a free port of the loopback, and what it reports.
struct Case {
    address: SocketAddr,
    /// Behind a lock, so that the clients of one test can share the case.
    reports: Mutex<Receiver<Report>>,
    gate: Gate,
}

impl Case {
    fn new(allow: &[(&str, u16)]) -> Self {
        Self::start(LOOPBACK, proxy(allow))
    }

    /// Serves a free port of this address.
    fn start(address: &str, proxy: Proxy) -> Self {
        let listener = TcpListener::bind((address, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, reports) = mpsc::channel();
        let report = move |report| {
            let _ = sender.send(report);
        };
        let gate = gate::serve(listener, proxy, report).unwrap();
        Self {
            address,
            reports: Mutex::new(reports),
            gate,
        }
    }

    /// Connects as a client and sends `request`. Returns the connection and
    /// the status of the answer.
    fn request(&self, request: &str) -> (TcpStream, u16) {
        let mut client = self.connect();
        client.write_all(request.as_bytes()).unwrap();
        let status = status(&mut client);
        (client, status)
    }

    /// Connects as a client that does not wait forever for an answer.
    fn connect(&self) -> TcpStream {
        let client = TcpStream::connect(self.address).unwrap();
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        client
    }

    /// Asks for a destination as a client does.
    fn ask(&self, host: &str, port: u16) -> (TcpStream, u16) {
        self.request(&format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
        ))
    }

    /// Opens a connection through to a destination on the loopback.
    fn open(&self, port: u16) -> TcpStream {
        let (client, status) = self.ask("127.0.0.1", port);
        assert_eq!(status, 200);
        client
    }

    fn report(&self) -> Report {
        let reports = self.reports.lock().unwrap();
        reports.recv_timeout(PATIENCE).unwrap()
    }
}

/// Parses a `(host, port)` pair (with `0` for `*`) into a [`Rule`].
fn rule(host: &str, port: u16) -> Rule {
    let port_text = if port == gate::EVERY_PORT {
        "*".to_string()
    } else {
        port.to_string()
    };
    let text = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port_text}")
    } else {
        format!("{host}:{port_text}")
    };
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

/// A proxy with this list, and limits that no test reaches by accident.
fn proxy(allow: &[(&str, u16)]) -> Proxy {
    Proxy::new()
        .allow(allow.iter().map(|(h, p)| rule(h, *p)))
        .request_limit(PATIENCE)
        .connect_limit(PATIENCE)
}

/// Reads an answer up to its empty line, and no further. Returns its status.
fn status(client: &mut TcpStream) -> u16 {
    let mut answer = Vec::new();
    let mut byte = [0u8];
    while !answer.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).unwrap();
        answer.push(byte[0]);
    }
    let answer = String::from_utf8(answer).unwrap();
    answer.split(' ').nth(1).unwrap().parse().unwrap()
}

/// A server on a free port of the loopback, which serves its first
/// connection with `serve`. Returns its port and what `serve` will return.
fn destination<T: Send + 'static>(
    serve: impl FnOnce(TcpStream) -> T + Send + 'static,
) -> (u16, Receiver<T>) {
    let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, outcome) = mpsc::channel();
    thread::spawn(move || {
        let (connection, _) = listener.accept().unwrap();
        let _ = sender.send(serve(connection));
    });
    (port, outcome)
}

/// A server on a free port of the loopback that nobody serves, and its port.
/// Whether a connection reached it can be asked with [`was_reached`].
fn idle_destination() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    (listener, port)
}

fn was_reached(destination: &TcpListener) -> bool {
    match destination.accept() {
        Ok(_) => true,
        Err(error) if error.kind() == ErrorKind::WouldBlock => false,
        Err(error) => panic!("{error}"),
    }
}

/// Sends back in upper case whatever arrives, until the other side has
/// finished sending.
fn shout(mut connection: TcpStream) {
    let mut buffer = [0u8; 64];
    loop {
        let count = connection.read(&mut buffer).unwrap();
        if count == 0 {
            return;
        }
        connection
            .write_all(&buffer[..count].to_ascii_uppercase())
            .unwrap();
    }
}

/// Reads until the other side has finished sending.
fn read_all(mut connection: &TcpStream) -> String {
    let mut all = String::new();
    connection.read_to_string(&mut all).unwrap();
    all
}

/// Reads until EOF or `ConnectionReset` (which BSD/macOS sends when the peer
/// force-closes a TCP socket that still has unread bytes in its receive buffer,
/// e.g. on `max_bytes` or `max_duration` termination).
fn read_until_close(mut connection: &TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match connection.read(&mut buf) {
            Ok(0) => return out,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == ErrorKind::ConnectionReset => return out,
            Err(err) => panic!("unexpected read error: {err}"),
        }
    }
}

/// Reads exactly as many bytes as `expected` has.
fn read_as_many(mut connection: &TcpStream, expected: &str) -> String {
    let mut bytes = vec![0u8; expected.len()];
    connection.read_exact(&mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn refuses_a_destination_that_is_not_listed() {
    let (listed, listed_port) = idle_destination();
    let (other, other_port) = idle_destination();
    let case = Case::new(&[("127.0.0.1", listed_port)]);
    let (client, status) = case.ask("127.0.0.1", other_port);
    assert_eq!(status, 403);
    // The connection is closed, and nothing was connected to.
    assert_eq!(read_all(&client), "");
    assert!(!was_reached(&other));
    assert!(!was_reached(&listed));
    let report = case.report();
    let asked = Destination::new("127.0.0.1", other_port).unwrap();
    assert_eq!(report.destination, Some(asked));
    assert!(matches!(report.event, Event::Refused(Refusal::NotListed)));
}

#[test]
fn refuses_a_listed_name_that_leads_to_this_machine_when_its_address_is_not_listed() {
    let (destination, port) = idle_destination();
    let case = Case::new(&[("localhost", port)]);
    let (_client, status) = case.ask("localhost", port);
    assert_eq!(status, 403);
    assert!(!was_reached(&destination));
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::Local)
    ));
}

/// The entry for everything opens nothing of this machine: a destination
/// here is refused, asked for by its address or by a name that leads to it,
/// and is reached once its address is on the list, with every port.
#[test]
fn the_entry_for_everything_does_not_stand_for_this_machine() {
    let (destination, port) = idle_destination();
    let case = Case::new(&[("*", gate::EVERY_PORT)]);
    for (host, refusal) in [
        ("127.0.0.1", Refusal::NotListed),
        ("localhost", Refusal::Local),
    ] {
        let (_client, status) = case.ask(host, port);
        assert_eq!(status, 403, "{host}");
        let Event::Refused(refused) = case.report().event else {
            panic!("{host} is refused");
        };
        assert_eq!(format!("{refused:?}"), format!("{refusal:?}"), "{host}");
    }
    assert!(!was_reached(&destination));

    let case = Case::new(&[("*", gate::EVERY_PORT), ("127.0.0.1", gate::EVERY_PORT)]);
    for host in ["127.0.0.1", "localhost"] {
        let (_client, status) = case.ask(host, port);
        assert_eq!(status, 200, "{host}");
    }
    assert!(was_reached(&destination));
}

/// The list can be replaced while the gate serves. What is asked for
/// afterwards is judged by the new list: what it added is let through, and
/// what it took away is refused. A connection that was let through before
/// goes on, and carries what is sent after the change.
#[test]
fn a_new_list_judges_what_is_asked_after_it_and_ends_nothing() {
    let (first, _) = destination(shout);
    let (second, _) = destination(shout);
    let case = Case::new(&[("127.0.0.1", first)]);
    let mut before = case.open(first);
    assert_eq!(case.ask("127.0.0.1", second).1, 403);

    case.gate.allow(vec![rule("127.0.0.1", second)]);
    assert_eq!(case.ask("127.0.0.1", first).1, 403);
    let mut after = case.open(second);
    for client in [&mut before, &mut after] {
        client.write_all(b"ping").unwrap();
        assert_eq!(read_as_many(client, "PING"), "PING");
    }
}

/// A connection that was let through ends once it has been quiet for as
/// long as the proxy allows, and what it carried is reported.
#[test]
fn a_connection_that_is_quiet_for_too_long_ends() {
    // A destination that keeps its connection open, and says nothing.
    let (port, _held) = destination(|connection| connection);
    let quiet = proxy(&[("127.0.0.1", port)]).idle_limit(Duration::from_millis(300));
    let case = Case::start(LOOPBACK, quiet);
    let client = case.open(port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
    let started = Instant::now();
    let ended = case.report().event;
    assert!(
        matches!(
            ended,
            Event::Ended {
                sent: 0,
                received: 0,
                reason: EndReason::Idle,
                ..
            }
        ),
        "{ended:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(read_all(&client), "");
}

/// A request for a page over plain HTTP goes on to the server of the page,
/// as that server takes it, with the body that follows it, and the server
/// answers the client itself. A page of a destination that is not on the
/// list is refused as any connection is.
#[test]
fn a_request_for_a_page_goes_on_to_its_server_which_answers_it() {
    // A server that reads a request and its body of four bytes, says what
    // it read, and closes.
    let (port, heard) = destination(|mut connection| {
        let mut request = Vec::new();
        let mut byte = [0u8];
        while !request.ends_with(b"\r\n\r\nbody") {
            connection.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        connection
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
        String::from_utf8(request).unwrap()
    });
    let case = Case::new(&[("127.0.0.1", port)]);
    let page = format!("http://127.0.0.1:{port}/page?of=it");
    let request = format!(
        "POST {page} HTTP/1.1\r\nHost: elsewhere.test\r\nProxy-Connection: keep-alive\r\n\
         Content-Length: 4\r\n\r\n"
    );
    let mut client = case.connect();
    client.write_all(request.as_bytes()).unwrap();
    // The body comes after, in a piece of its own.
    client.write_all(b"body").unwrap();
    assert_eq!(
        read_all(&client),
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    );
    assert_eq!(
        heard.recv_timeout(PATIENCE).unwrap(),
        format!(
            "POST /page?of=it HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 4\r\n\
             Connection: close\r\n\r\nbody"
        )
    );
    let report = case.report();
    assert!(matches!(report.event, Event::Allowed { .. }));
    assert_eq!(report.protocol, Some(Protocol::Http));
    assert_eq!(
        report.destination.unwrap().to_string(),
        format!("127.0.0.1:{port}")
    );

    let (_client, status) = case.request("GET http://127.0.0.1:1/ HTTP/1.1\r\n\r\n");
    assert_eq!(status, 403);
    let (_client, status) = case.request("GET / HTTP/1.1\r\n\r\n");
    assert_eq!(status, 405);
}

/// What a client of SOCKS 5 writes to ask for a destination, after it has
/// offered to say nothing of who it is: the destination as an address of
/// either family, or as a name.
fn socks_request(asked: u8, host: &str, port: u16) -> Vec<u8> {
    let mut request = vec![5, asked, 0];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(address)) => {
            request.push(1);
            request.extend(address.octets());
        }
        Ok(std::net::IpAddr::V6(address)) => {
            request.push(4);
            request.extend(address.octets());
        }
        Err(_) => {
            request.extend([3, host.len() as u8]);
            request.extend(host.as_bytes());
        }
    }
    request.extend(port.to_be_bytes());
    request
}

/// Speaks SOCKS 5 to the proxy: offers these ways to say who it is, and
/// when the proxy takes one, asks for this. Returns the connection and the
/// two answers of the proxy.
fn socks(case: &Case, ways: &[u8], request: &[u8]) -> (TcpStream, [u8; 2], Vec<u8>) {
    let mut client = case.connect();
    let mut greeting = vec![5, ways.len() as u8];
    greeting.extend(ways);
    client.write_all(&greeting).unwrap();
    let mut way = [0; 2];
    client.read_exact(&mut way).unwrap();
    client.write_all(request).unwrap();
    let mut answer = vec![0; 10];
    let read = client.read(&mut answer).unwrap_or(0);
    answer.truncate(read);
    (client, way, answer)
}

/// The same socket takes clients of SOCKS 5, which the first byte of a
/// connection tells from the others. A destination is judged by the same
/// list, given as an address of either family or as a name, and its
/// connection carries bytes both ways. The refusals have the answers of the
/// protocol: not allowed, not reachable, not what a proxy does.
#[test]
fn a_client_of_socks_is_served_on_the_same_socket_and_by_the_same_list() {
    const CONNECT: u8 = 1;
    let opened = |reply: u8| vec![5, reply, 0, 1, 0, 0, 0, 0, 0, 0];
    let (port, _) = destination(shout);
    let (other, other_port) = idle_destination();
    let case = Case::new(&[("127.0.0.1", port), ("localhost", port), ("127.0.0.1", 1)]);

    // Let through, and bytes go both ways. A client of HTTP is still
    // served beside it.
    let asked = socks_request(CONNECT, "127.0.0.1", port);
    let (mut client, way, answer) = socks(&case, &[2, 0], &asked);
    assert_eq!((way, answer), ([5, 0], opened(0)));
    client.write_all(b"ping").unwrap();
    assert_eq!(read_as_many(&client, "PING"), "PING");
    let report = case.report();
    assert!(matches!(report.event, Event::Allowed { .. }));
    assert_eq!(report.protocol, Some(Protocol::Socks5));
    assert_eq!(
        report.destination.unwrap().to_string(),
        format!("127.0.0.1:{port}")
    );
    assert_eq!(case.ask("example.org", 443).1, 403);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::NotListed)
    ));

    // Refused, by address of either family and by name, with what was
    // asked for in the report.
    for (host, written) in [
        ("127.0.0.1", "127.0.0.1"),
        ("::1", "[::1]"),
        ("Example.ORG", "example.org"),
    ] {
        let asked = socks_request(CONNECT, host, other_port);
        assert_eq!(socks(&case, &[0], &asked).2, opened(2), "{host}");
        let report = case.report();
        assert!(
            matches!(report.event, Event::Refused(Refusal::NotListed)),
            "{host}"
        );
        assert_eq!(
            report.destination.unwrap().to_string(),
            format!("{written}:{other_port}")
        );
    }
    assert!(!was_reached(&other));

    // Nothing listens there: not reachable.
    let asked = socks_request(CONNECT, "127.0.0.1", 1);
    assert_eq!(socks(&case, &[0], &asked).2, opened(4));
    // To listen for a connection is not what this proxy does.
    let asked = socks_request(2, "127.0.0.1", port);
    assert_eq!(socks(&case, &[0], &asked).2, opened(7));
    // A client that only offers a password is told that no way is taken, and
    // closed immediately without a trailing reply (RFC 1928 §3).
    let (_, way, answer) = socks(&case, &[2], &[]);
    assert_eq!(way, [5, 0xff]);
    assert!(answer.is_empty(), "{answer:?}");
}

/// A gate that goes out through another proxy asks that proxy for each
/// destination that its own list lets through, and passes a request for a
/// page on to it as a proxy takes one. What its own list does not hold
/// never reaches the other proxy, and what the other proxy refuses is not
/// reachable.
#[test]
fn a_gate_goes_out_through_another_proxy() {
    let (port, _) = destination(shout);
    // A server that says the first line of the request it gets.
    let (page_port, _) = destination(|mut connection| {
        let mut request = [0u8; 512];
        let count = connection.read(&mut request).unwrap();
        let line = request[..count]
            .split(|byte| *byte == b'\r')
            .next()
            .unwrap();
        connection.write_all(b"HTTP/1.0 200 OK\r\n\r\n").unwrap();
        connection.write_all(line).unwrap();
    });
    // The other proxy is a gate too, with a list of its own.
    let outer = Case::new(&[("127.0.0.1", port), ("127.0.0.1", page_port)]);
    let inner = proxy(&[
        ("127.0.0.1", port),
        ("127.0.0.1", page_port),
        ("127.0.0.1", 9),
    ])
    .through(Upstream::http(
        Destination::try_from(outer.address).unwrap(),
    ));
    let inner = Case::start(LOOPBACK, inner);
    let asked_of_outer = |outer: &Case| {
        let report = outer.report();
        assert!(matches!(
            report.event,
            Event::Allowed { .. } | Event::Refused(_)
        ));
        report.destination.unwrap().to_string()
    };

    // A connection goes through both, and carries bytes both ways.
    let mut client = inner.open(port);
    assert!(matches!(
        inner.report().event,
        Event::Allowed { resolved: None, .. }
    ));
    assert_eq!(asked_of_outer(&outer), format!("127.0.0.1:{port}"));
    client.write_all(b"ping").unwrap();
    assert_eq!(read_as_many(&client, "PING"), "PING");

    // What the inner list does not hold is refused there, and what the
    // other proxy refuses is not reachable.
    assert_eq!(inner.ask("127.0.0.1", 1).1, 403);
    assert!(matches!(
        inner.report().event,
        Event::Refused(Refusal::NotListed)
    ));
    assert_eq!(inner.ask("127.0.0.1", 9).1, 502);
    let Event::Refused(Refusal::Unreachable(why)) = inner.report().event else {
        panic!("the other proxy refuses it");
    };
    assert!(why.to_string().ends_with("answered 403"), "{why}");
    // The other proxy heard of the second, and never of the first.
    assert_eq!(asked_of_outer(&outer), "127.0.0.1:9");

    // A request for a page goes through both, and its server gets the path.
    let mut client = inner.connect();
    let request = format!("GET http://127.0.0.1:{page_port}/page HTTP/1.1\r\n\r\n");
    client.write_all(request.as_bytes()).unwrap();
    assert_eq!(
        read_all(&client),
        "HTTP/1.0 200 OK\r\n\r\nGET /page HTTP/1.1"
    );
    assert_eq!(asked_of_outer(&outer), format!("127.0.0.1:{page_port}"));
}

#[test]
fn refuses_a_request_that_does_not_end() {
    let case = Case::new(&[]);
    let (_client, status) = case.request(&"a".repeat(8193));
    assert_eq!(status, 400);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::Unreadable)
    ));

    // Exactly 8192 bytes including `\r\n\r\n` is read (and refused as not listed),
    // while 8193 bytes ending in `\r\n\r\n` exceeds the limit and gets 400.
    let prefix = "CONNECT example.com:443 HTTP/1.1\r\nX-Pad: ";
    let suffix = "\r\n\r\n";
    let exact = format!(
        "{prefix}{}{suffix}",
        "a".repeat(8192 - prefix.len() - suffix.len())
    );
    assert_eq!(exact.len(), 8192);
    assert_eq!(case.request(&exact).1, 403);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::NotListed)
    ));

    let over = format!(
        "{prefix}{}{suffix}",
        "a".repeat(8193 - prefix.len() - suffix.len())
    );
    assert_eq!(over.len(), 8193);
    assert_eq!(case.request(&over).1, 400);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::Unreadable)
    ));
}

#[test]
fn rejects_legacy_ipv4_notations_even_with_wildcard_list() {
    let case = Case::new(&[("*", gate::EVERY_PORT)]);
    for host in ["127.1", "0177.0.0.1", "0x7f000001", "2130706433"] {
        let (_client, status) = case.ask(host, 80);
        assert_eq!(status, 400, "{host}");
        assert!(matches!(
            case.report().event,
            Event::Refused(Refusal::Unreadable)
        ));
    }
}

#[test]
fn the_time_limit_is_for_the_whole_request() {
    let slow = proxy(&[]).request_limit(Duration::from_millis(200));
    let case = Case::start(LOOPBACK, slow);
    let mut client = case.connect();
    let mut slow = client.try_clone().unwrap();
    // One byte every 50 ms for 3 s: each byte comes in time, the request
    // does not.
    thread::spawn(move || {
        for _ in 0..60 {
            let _ = slow.write_all(b"C");
            thread::sleep(Duration::from_millis(50));
        }
    });
    let started = Instant::now();
    assert_eq!(status(&mut client), 400);
    assert!(started.elapsed() < Duration::from_millis(1500));
}

#[test]
fn what_the_client_sends_right_after_its_request_reaches_the_destination() {
    let (port, _) = destination(shout);
    let case = Case::new(&[("127.0.0.1", port)]);
    // The request and the first bytes for the destination, in one piece.
    let (client, status) = case.request(&format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\nping"));
    assert_eq!(status, 200);
    assert_eq!(read_as_many(&client, "PING"), "PING");
}

#[test]
fn reports_what_each_connection_asked_for_and_carried() {
    let (port, _) = destination(shout);
    let case = Case::new(&[("127.0.0.1", port)]);
    let asked = Some(Destination::new("127.0.0.1", port).unwrap());

    let (_refused, _) = case.ask("127.0.0.1", 1);
    let report = case.report();
    assert_eq!(report.connection, 1);
    assert!(matches!(report.event, Event::Refused(Refusal::NotListed)));

    let mut client = case.open(port);
    let report = case.report();
    assert_eq!((report.connection, &report.destination), (2, &asked));
    assert_eq!(report.protocol, Some(Protocol::HttpConnect));
    assert!(report.peer.is_some());
    assert!(matches!(
        report.event,
        Event::Allowed {
            resolved: Some(ip),
            ..
        } if ip == "127.0.0.1".parse::<IpAddr>().unwrap()
    ));

    client.write_all(b"ping!").unwrap();
    assert_eq!(read_as_many(&client, "PING!"), "PING!");
    client.write_all(b"ping").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&client), "PING");
    let report = case.report();
    assert_eq!((report.connection, &report.destination), (2, &asked));
    let Event::Ended {
        sent,
        received,
        duration,
        reason,
        ..
    } = report.event
    else {
        panic!("the connection has not ended");
    };
    assert_eq!((sent, received, reason), (9, 9, EndReason::Eof));
    assert!(duration < PATIENCE);
}

#[test]
fn dropping_it_makes_the_last_reports_before_it_returns() {
    // A destination that neither reads nor closes until it is told to.
    let (release, released) = mpsc::channel::<()>();
    let (port, _) = destination(move |_connection| released.recv());
    let case = Case::new(&[("127.0.0.1", port)]);
    let _client = case.open(port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));

    let Case { reports, gate, .. } = case;
    drop(gate);

    let last = reports.into_inner().unwrap().try_recv();
    let last = last.map(|report| report.event);
    assert!(
        matches!(
            last,
            Ok(Event::Ended {
                reason: EndReason::Stopped,
                ..
            })
        ),
        "{last:?}"
    );
    release.send(()).unwrap();
}

#[test]
fn dropping_it_does_not_wait_for_a_client_that_has_not_asked_yet() {
    let patient = proxy(&[]).request_limit(Duration::from_secs(60));
    let case = Case::start(LOOPBACK, patient);
    let mut client = case.connect();
    // The proxy has the connection once it has taken these bytes.
    client.write_all(b"CONNECT ").unwrap();
    let started = Instant::now();
    drop(case);
    assert!(started.elapsed() < PATIENCE);
    assert!(matches!(client.read(&mut [0u8; 8]), Ok(0) | Err(_)));
}

#[test]
fn serves_http_and_socks_over_a_unix_socket_listener() {
    let (http_port, _) = destination(shout);
    let (socks_port, _) = destination(shout);
    let dir = support::SocketDir::new("gate", "unix");
    let path = dir.join("listen.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (sender, reports) = mpsc::channel();
    let gate = gate::serve(
        listener,
        proxy(&[("127.0.0.1", http_port), ("127.0.0.1", socks_port)]),
        move |report| {
            let _ = sender.send(report);
        },
    )
    .unwrap();

    // HTTP CONNECT over Unix socket, including trailing payload in the same write.
    let mut client = UnixStream::connect(&path).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{http_port} HTTP/1.1\r\n\r\nhello"
    )
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    let mut reply = [0u8; 5];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"HELLO");
    drop(client);

    // SOCKS 5 over the same Unix socket.
    let mut client = UnixStream::connect(&path).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client.write_all(&[5, 1, 0]).unwrap();
    let mut way = [0u8; 2];
    client.read_exact(&mut way).unwrap();
    assert_eq!(way, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend(socks_port.to_be_bytes());
    client.write_all(&req).unwrap();
    let mut ans = [0u8; 10];
    client.read_exact(&mut ans).unwrap();
    assert_eq!(ans[..2], [5, 0]);
    client.write_all(b"ok").unwrap();
    let mut echoed = [0u8; 2];
    client.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"OK");
    drop(client);

    let stats = gate.drain(Some(PATIENCE));
    let _ = std::fs::remove_file(&path);
    assert_eq!(stats.accepted, 2);
    assert_eq!(stats.joined, 2);
    assert_eq!(stats.sent, 7);
    assert_eq!(stats.received, 7);
    assert!(matches!(
        reports.recv_timeout(PATIENCE).unwrap().event,
        Event::Allowed { .. }
    ));
}

#[test]
fn enforces_max_bytes_max_duration_source_and_reports_stats_on_drain() {
    // 1. max_bytes caps total cumulative bytes across both directions.
    let (port, _) = destination(shout);
    let capped = proxy(&[("127.0.0.1", port)])
        .max_bytes(8)
        .source("127.0.0.1".parse::<IpAddr>().unwrap());
    let case = Case::start(LOOPBACK, capped);
    let mut client = case.open(port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
    client.write_all(b"abcdefghij").unwrap();
    let got = read_until_close(&client);
    assert!(got.len() <= 8, "{got:?}");
    let Event::Ended {
        sent,
        received,
        reason,
        ..
    } = case.report().event
    else {
        panic!("expected Ended");
    };
    assert!(sent + received <= 8, "sent={sent} received={received}");
    assert_eq!(reason, EndReason::MaxBytes);

    // 2. max_duration ends an active connection even while traffic flows.
    let (port, _) = destination(shout);
    let timed = proxy(&[("127.0.0.1", port)]).max_duration(Duration::from_millis(200));
    let case = Case::start(LOOPBACK, timed);
    let client = case.open(port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
    let started = Instant::now();
    let mut writer = client.try_clone().unwrap();
    let ticker = thread::spawn(move || {
        for _ in 0..20 {
            if writer.write_all(b"a").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
    });
    let _ = read_until_close(&client);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        case.report().event,
        Event::Ended {
            reason: EndReason::MaxDuration,
            ..
        }
    ));
    let _ = ticker.join();

    // 3. drain waits for an open connection to finish and returns final stats.
    let (port, _) = destination(shout);
    let case = Case::new(&[("127.0.0.1", port)]);
    let mut client = case.open(port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
    assert_eq!(case.gate.stats().active, 1);

    let Case {
        address,
        reports,
        gate,
    } = case;
    let drainer = thread::spawn(move || gate.drain(Some(PATIENCE)));
    // Once draining begins, the listener closes; let the active connection finish.
    thread::sleep(Duration::from_millis(50));
    assert!(TcpStream::connect(address).is_err());
    client.write_all(b"bye").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&client), "BYE");

    let final_stats = drainer.join().unwrap();
    assert_eq!(final_stats.accepted, 1);
    assert_eq!(final_stats.joined, 1);
    assert_eq!(final_stats.active, 0);
    assert_eq!((final_stats.sent, final_stats.received), (3, 3));
    assert!(matches!(
        reports.into_inner().unwrap().try_recv().map(|r| r.event),
        Ok(Event::Ended {
            sent: 3,
            received: 3,
            ..
        })
    ));
}

#[test]
fn enforces_cidr_allow_and_deny_override_including_post_dns() {
    let (allowed_port, _) = destination(shout);
    let (denied_port, _) = destination(shout);
    let case = Case::start(
        LOOPBACK,
        Proxy::new()
            .allow([
                "127.0.0.0/8:*".parse().unwrap(),
                format!("localhost:{denied_port}").parse().unwrap(),
            ])
            .deny([format!("127.0.0.1:{denied_port}").parse().unwrap()])
            .request_limit(PATIENCE)
            .connect_limit(PATIENCE),
    );

    // Allowed by 127.0.0.0/8:* CIDR.
    let mut client = case.open(allowed_port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
    client.write_all(b"hi").unwrap();
    assert_eq!(read_as_many(&client, "HI"), "HI");
    drop(client);
    assert!(matches!(case.report().event, Event::Ended { .. }));

    // Explicitly denied by IP rule even though 127.0.0.0/8:* allows it.
    assert_eq!(case.ask("127.0.0.1", denied_port).1, 403);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::Denied)
    ));

    // Requested by allowed name `localhost`, but resolves to denied 127.0.0.1 -> Refusal::Denied.
    assert_eq!(case.ask("localhost", denied_port).1, 403);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::Denied)
    ));

    // Live deny update and rule inspection.
    case.gate.deny(vec![]);
    let (allow_now, deny_now) = case.gate.current_rules();
    assert_eq!(allow_now.len(), 2);
    assert!(deny_now.is_empty());
    let _ = case.open(denied_port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
}

#[test]
fn serve_with_custom_policy_hook_overrides_and_defers() {
    let (policy_port, _) = destination(shout);
    let (defer_port, _) = destination(shout);
    let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, reports) = mpsc::channel();
    let gate = gate::serve_with(
        listener,
        proxy(&[("127.0.0.1", defer_port)]),
        move |req| {
            assert!(req.peer.is_some());
            if req.destination.port() == policy_port {
                Decision::AllowWith(Overrides::new().max_bytes(4))
            } else if req.destination.port() == 9999 {
                Decision::Refuse(Refusal::Denied)
            } else {
                Decision::Defer
            }
        },
        move |report| {
            let _ = sender.send(report);
        },
    )
    .unwrap();

    let case = Case {
        address,
        reports: Mutex::new(reports),
        gate,
    };

    // Policy allows `policy_port` (even though not in `proxy.allow`) with a 4-byte cap.
    let mut client = case.open(policy_port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
    client.write_all(b"abcdef").unwrap();
    let _ = read_all(&client);
    let Event::Ended { sent, received, .. } = case.report().event else {
        panic!("expected Ended");
    };
    assert!(sent + received <= 4, "sent={sent} received={received}");

    // Policy refuses port 9999 with Refusal::Denied.
    assert_eq!(case.ask("127.0.0.1", 9999).1, 403);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::Denied)
    ));

    // Policy defers `defer_port` -> allowed by `proxy.allow`.
    let mut client = case.open(defer_port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
    client.write_all(b"ok").unwrap();
    assert_eq!(read_as_many(&client, "OK"), "OK");
}

#[test]
fn sends_basic_auth_to_upstream_http_proxy() {
    let expected_auth = "Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n";
    // Mock upstream HTTP proxy that requires Basic auth for CONNECT and plain HTTP.
    let upstream_listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let (auth_tx, auth_rx) = mpsc::channel();
    thread::spawn(move || {
        for stream in upstream_listener.incoming().flatten().take(2) {
            let mut stream = stream;
            let mut buf = Vec::new();
            let mut b = [0u8];
            while !buf.ends_with(b"\r\n\r\n") {
                if stream.read_exact(&mut b).is_err() {
                    break;
                }
                buf.push(b[0]);
            }
            let head = String::from_utf8_lossy(&buf).into_owned();
            let has_auth = head.contains(expected_auth);
            let _ = auth_tx.send(has_auth);
            if head.starts_with("CONNECT ") {
                let _ = stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\nhello");
            } else {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage");
            }
        }
    });

    let case = Case::start(
        LOOPBACK,
        Proxy::new()
            .allow(["example.com:*".parse().unwrap()])
            .through(
                Upstream::http(Destination::new("127.0.0.1", upstream_port).unwrap())
                    .with_credentials(Credentials::new("alice", "secret").unwrap()),
            )
            .request_limit(PATIENCE)
            .connect_limit(PATIENCE),
    );

    // 1. CONNECT request
    let (client, status) = case.ask("example.com", 443);
    assert_eq!(status, 200);
    assert_eq!(read_all(&client), "hello");
    assert!(auth_rx.recv_timeout(PATIENCE).unwrap());

    // 2. Plain HTTP page request
    let mut client = case.connect();
    client
        .write_all(b"GET http://example.com/index HTTP/1.1\r\n\r\n")
        .unwrap();
    assert!(read_all(&client).ends_with("page"));
    assert!(auth_rx.recv_timeout(PATIENCE).unwrap());
}

#[test]
fn connects_through_upstream_socks5_and_socks5h_proxies() {
    // 1. `socks5h://` through another gate (no auth, serves both CONNECT and plain HTTP).
    let (port, _) = destination(shout);
    let (page_port, _) = destination(|mut conn| {
        let mut req = [0u8; 512];
        let n = conn.read(&mut req).unwrap();
        let line = req[..n].split(|b| *b == b'\r').next().unwrap();
        conn.write_all(b"HTTP/1.0 200 OK\r\n\r\n").unwrap();
        conn.write_all(line).unwrap();
    });
    let outer = Case::new(&[("127.0.0.1", port), ("127.0.0.1", page_port)]);
    let inner = Case::start(
        LOOPBACK,
        proxy(&[("127.0.0.1", port), ("127.0.0.1", page_port)]).through(
            format!("socks5h://127.0.0.1:{}", outer.address.port())
                .parse()
                .unwrap(),
        ),
    );

    let mut client = inner.open(port);
    client.write_all(b"socks").unwrap();
    assert_eq!(read_as_many(&client, "SOCKS"), "SOCKS");
    drop(client);

    // Plain HTTP request tunneled through SOCKS 5 upstream reaches origin server with path form.
    let mut client = inner.connect();
    write!(
        client,
        "GET http://127.0.0.1:{page_port}/via-socks HTTP/1.1\r\n\r\n"
    )
    .unwrap();
    assert_eq!(
        read_all(&client),
        "HTTP/1.0 200 OK\r\n\r\nGET /via-socks HTTP/1.1"
    );

    // 2. `socks5://` with RFC 1929 username/password auth and local DNS resolution.
    let mock_socks = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let mock_port = mock_socks.local_addr().unwrap().port();
    let (target_port, _) = destination(shout);
    thread::spawn(move || {
        let (mut conn, _) = mock_socks.accept().unwrap();
        let mut greeting = [0u8; 4];
        conn.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 2, 0, 2]);
        // Pick username/password auth (method 2).
        conn.write_all(&[5, 2]).unwrap();
        let mut head = [0u8; 2];
        conn.read_exact(&mut head).unwrap();
        assert_eq!(head[0], 1);
        let mut user = vec![0u8; head[1].into()];
        conn.read_exact(&mut user).unwrap();
        let mut plen = [0u8; 1];
        conn.read_exact(&mut plen).unwrap();
        let mut pass = vec![0u8; plen[0].into()];
        conn.read_exact(&mut pass).unwrap();
        assert_eq!(
            (user.as_slice(), pass.as_slice()),
            (b"bob".as_slice(), b"pw".as_slice())
        );
        conn.write_all(&[1, 0]).unwrap();
        // Read CONNECT request with IPv4 ATYP=1 (since `socks5://` resolved `localhost` locally).
        let mut req = [0u8; 10];
        conn.read_exact(&mut req).unwrap();
        assert_eq!(&req[..8], &[5, 1, 0, 1, 127, 0, 0, 1]);
        let dst_port = u16::from_be_bytes([req[8], req[9]]);
        let mut target = TcpStream::connect((LOOPBACK, dst_port)).unwrap();
        conn.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        let mut c2 = conn.try_clone().unwrap();
        let mut t2 = target.try_clone().unwrap();
        thread::spawn(move || {
            let _ = std::io::copy(&mut c2, &mut t2);
            let _ = t2.shutdown(Shutdown::Write);
        });
        let _ = std::io::copy(&mut target, &mut conn);
    });

    let authed = Case::start(
        LOOPBACK,
        proxy(&[("localhost", target_port), ("127.0.0.1", target_port)]).through(
            format!("socks5://bob:pw@127.0.0.1:{mock_port}")
                .parse()
                .unwrap(),
        ),
    );
    let (mut client, status) = authed.ask("localhost", target_port);
    assert_eq!(status, 200);
    assert!(matches!(
        authed.report().event,
        Event::Allowed { resolved: Some(ip), .. } if ip == "127.0.0.1".parse::<IpAddr>().unwrap()
    ));
    client.write_all(b"auth").unwrap();
    assert_eq!(read_as_many(&client, "AUTH"), "AUTH");
}

#[test]
fn handle_closes_individual_connection_updates_rules_and_escalates_drain() {
    let (first_port, _hold_first) = destination(|conn| conn);
    let (second_port, _hold_second) = destination(|conn| conn);
    let case = Case::new(&[("127.0.0.1", first_port), ("127.0.0.1", second_port)]);
    let handle = case.gate.handle();

    let first_client = case.open(first_port);
    let first_allowed = case.report();
    assert_eq!(first_allowed.connection, 1);
    assert!(matches!(first_allowed.event, Event::Allowed { .. }));

    let second_client = case.open(second_port);
    let second_allowed = case.report();
    assert_eq!(second_allowed.connection, 2);
    assert!(matches!(second_allowed.event, Event::Allowed { .. }));
    assert_eq!(handle.stats().active, 2);

    // Close only connection 1 via Handle; connection 2 remains open.
    handle.close(1);
    assert_eq!(read_all(&first_client), "");
    let ended1 = case.report();
    assert_eq!(ended1.connection, 1);
    assert!(
        matches!(
            ended1.event,
            Event::Ended {
                reason: EndReason::Closed,
                ..
            }
        ),
        "{ended1:?}"
    );
    let deadline = Instant::now() + PATIENCE;
    while handle.stats().active != 1 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(handle.stats().active, 1);

    // Replace rules via Handle and inspect snapshot.
    handle.rules(vec![rule("example.com", 443)], vec![rule("*", 22)]);
    let (allow, deny) = handle.current_rules();
    assert_eq!(allow, vec![rule("example.com", 443)]);
    assert_eq!(deny, vec![rule("*", 22)]);

    // Start an unbounded drain on a background thread, then escalate via Handle::stop.
    let Case { reports, gate, .. } = case;
    let drainer = thread::spawn(move || gate.drain(None));
    thread::sleep(Duration::from_millis(50));
    handle.stop();

    let final_stats = drainer.join().unwrap();
    assert_eq!(final_stats.active, 0);
    assert_eq!(final_stats.joined, 2);
    assert_eq!(read_all(&second_client), "");
    let ended2 = reports.into_inner().unwrap().try_recv().unwrap();
    assert_eq!(ended2.connection, 2);
    assert!(
        matches!(
            ended2.event,
            Event::Ended {
                reason: EndReason::Stopped,
                ..
            }
        ),
        "{ended2:?}"
    );
}

#[test]
fn server_builder_isolates_panics_in_decide_and_report_callbacks() {
    support::silence_expected_panics();
    let (ok_port, _) = destination(shout);
    let (report_panic_port, _) = destination(shout);
    let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let address = listener.local_addr().unwrap();

    let (ev_tx, ev_rx) = mpsc::channel();
    let (rep_tx, rep_rx) = mpsc::channel();
    let gate = Server::new(proxy(&[
        ("127.0.0.1", ok_port),
        ("127.0.0.1", report_panic_port),
    ]))
    .decide(move |req| {
        if req.destination.port() == 6666 {
            panic!("{}boom in policy", support::EXPECTED_PANIC_PREFIX);
        }
        Decision::Defer
    })
    .on_report(move |report| {
        let should_panic = report
            .destination
            .as_ref()
            .is_some_and(|d| d.port() == report_panic_port);
        let _ = rep_tx.send(report);
        if should_panic {
            panic!("{}boom in report", support::EXPECTED_PANIC_PREFIX);
        }
    })
    .on_server_event(move |event| {
        let _ = ev_tx.send(event);
    })
    .serve(listener)
    .unwrap();

    let case = Case {
        address,
        reports: Mutex::new(rep_rx),
        gate,
    };

    // 1. A panic inside `decide` closes the client, frees the slot, and emits
    //    `ServerEvent::DecisionPanicked` without taking down the gate.
    let mut bad = case.connect();
    bad.write_all(b"CONNECT 127.0.0.1:6666 HTTP/1.1\r\n\r\n")
        .unwrap();
    assert!(matches!(bad.read(&mut [0u8; 8]), Ok(0) | Err(_)));
    let ev = ev_rx.recv_timeout(PATIENCE).unwrap();
    assert!(
        matches!(ev, ServerEvent::DecisionPanicked { connection: 1, .. }),
        "{ev:?}"
    );

    // 2. A panic inside `on_report` (for both Allowed and Ended) does not
    //    abort joining the connection or crash the epoll loop.
    let mut client = case.open(report_panic_port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
    client.write_all(b"live").unwrap();
    assert_eq!(read_as_many(&client, "LIVE"), "LIVE");
    drop(client);
    assert!(matches!(case.report().event, Event::Ended { .. }));

    // 3. Subsequent normal connections still work cleanly and counters reconcile.
    let mut ok = case.open(ok_port);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
    ok.write_all(b"ok").unwrap();
    assert_eq!(read_as_many(&ok, "OK"), "OK");
    drop(ok);
    assert!(matches!(case.report().event, Event::Ended { .. }));

    let stats = case.gate.drain(Some(PATIENCE));
    assert_eq!(stats.active, 0);
    assert_eq!(stats.accepted, 3);
    assert_eq!(stats.joined, 2);
}

#[test]
fn authenticates_http_and_socks5_clients_and_propagates_identity() {
    let (port, _) = destination(shout);
    let (page_port, page_heard) = destination(|mut conn| {
        let mut buf = Vec::new();
        let mut b = [0u8];
        while !buf.ends_with(b"\r\n\r\n") {
            conn.read_exact(&mut b).unwrap();
            buf.push(b[0]);
        }
        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        String::from_utf8(buf).unwrap()
    });
    let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let (rep_tx, rep_rx) = mpsc::channel();
    let gate = Server::new(proxy(&[("127.0.0.1", port), ("127.0.0.1", page_port)]))
        .authenticator_fn(|user, pass| match (user, pass) {
            ("alice", "secret") => Some("tenant:alice".into()),
            ("bob", "pw") => Some("tenant:bob".into()),
            _ => None,
        })
        .decide(move |req| {
            // Only `tenant:alice` may reach `port`; `tenant:bob` is denied.
            if req.destination.port() == port && req.identity != Some("tenant:alice") {
                Decision::Refuse(Refusal::Denied)
            } else {
                Decision::Defer
            }
        })
        .on_report(move |r| {
            let _ = rep_tx.send(r);
        })
        .serve(listener)
        .unwrap();

    let case = Case {
        address,
        reports: Mutex::new(rep_rx),
        gate,
    };

    // 1. HTTP CONNECT without credentials -> 407 with Proxy-Authenticate header.
    let mut client = case.connect();
    write!(client, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").unwrap();
    let head = read_all(&client);
    assert!(head.starts_with("HTTP/1.1 407 "), "{head}");
    assert!(
        head.contains("Proxy-Authenticate: Basic realm=\"gate\"\r\n"),
        "{head}"
    );
    let r = case.report();
    assert_eq!(r.identity, None);
    assert!(matches!(r.event, Event::Refused(Refusal::AuthRequired)));

    // 2. HTTP CONNECT with bad credentials -> 407.
    let (_c, st) = case.request(&format!(
        "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nProxy-Authorization: Basic YWxpY2U6d3Jvbmc=\r\n\r\n"
    ));
    assert_eq!(st, 407);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::AuthRequired)
    ));

    // 3. HTTP CONNECT as `bob` -> authenticated, then denied by per-identity policy -> 403.
    let (_c, st) = case.request(&format!(
        "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nProxy-Authorization: Basic Ym9iOnB3\r\n\r\n"
    ));
    assert_eq!(st, 403);
    let r = case.report();
    assert_eq!(r.identity.as_deref(), Some("tenant:bob"));
    assert!(matches!(r.event, Event::Refused(Refusal::Denied)));

    // 4. Plain HTTP as `alice` -> 200, Proxy-Authorization stripped before origin server!
    let mut client = case.connect();
    write!(
        client,
        "GET http://127.0.0.1:{page_port}/hi HTTP/1.1\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n"
    )
    .unwrap();
    assert!(read_all(&client).ends_with("\r\n\r\nok"));
    drop(client);
    let origin_req = page_heard.recv_timeout(PATIENCE).unwrap();
    assert!(!origin_req.to_ascii_lowercase().contains("authorization"));
    let allowed = case.report();
    assert_eq!(allowed.identity.as_deref(), Some("tenant:alice"));
    assert!(matches!(allowed.event, Event::Allowed { .. }));
    let ended = case.report();
    assert_eq!(ended.identity.as_deref(), Some("tenant:alice"));
    assert!(matches!(ended.event, Event::Ended { .. }));

    // 5. SOCKS 5 offering only no-auth (0x00) -> [5, 0xff] and AuthRequired.
    let (_c, way, rest) = socks(&case, &[0], &[]);
    assert_eq!(way, [5, 0xff]);
    assert!(rest.is_empty());
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::AuthRequired)
    ));

    // 6. SOCKS 5 RFC 1929 wrong password -> [5, 2], [1, 1], close.
    let mut client = case.connect();
    client.write_all(&[5, 1, 2]).unwrap();
    let mut chosen = [0u8; 2];
    client.read_exact(&mut chosen).unwrap();
    assert_eq!(chosen, [5, 2]);
    client
        .write_all(&[1, 5, b'a', b'l', b'i', b'c', b'e', 1, b'x'])
        .unwrap();
    let mut auth_ans = [0u8; 2];
    client.read_exact(&mut auth_ans).unwrap();
    assert_eq!(auth_ans, [1, 1]);
    assert_eq!(read_all(&client), "");
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::AuthRequired)
    ));

    // 7. SOCKS 5 RFC 1929 valid credentials -> tunnel + identity on reports.
    let mut client = case.connect();
    client.write_all(&[5, 2, 0, 2]).unwrap();
    client.read_exact(&mut chosen).unwrap();
    assert_eq!(chosen, [5, 2]);
    client
        .write_all(&[
            1, 5, b'a', b'l', b'i', b'c', b'e', 6, b's', b'e', b'c', b'r', b'e', b't',
        ])
        .unwrap();
    client.read_exact(&mut auth_ans).unwrap();
    assert_eq!(auth_ans, [1, 0]);
    client
        .write_all(&socks_request(1, "127.0.0.1", port))
        .unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[..2], [5, 0]);
    client.write_all(b"hi").unwrap();
    assert_eq!(read_as_many(&client, "HI"), "HI");
    drop(client);
    let allowed = case.report();
    assert_eq!(allowed.identity.as_deref(), Some("tenant:alice"));
    assert!(matches!(allowed.event, Event::Allowed { .. }));
    let ended = case.report();
    assert_eq!(ended.identity.as_deref(), Some("tenant:alice"));
    assert!(matches!(ended.event, Event::Ended { .. }));
}

#[test]
fn policy_trait_checks_resolved_ips_and_routes_per_connection() {
    let (via_upstream_port, _) = destination(shout);
    let (direct_port, _) = destination(shout);
    let (local_ok_port, _) = destination(shout);
    let (local_veto_port, _) = destination(shout);

    // Outer proxy only allows `via_upstream_port`.
    let outer = Case::new(&[("127.0.0.1", via_upstream_port)]);
    let outer_upstream = Upstream::http(Destination::try_from(outer.address).unwrap());

    struct RoutingPolicy {
        via_upstream_port: u16,
        direct_port: u16,
        local_ok_port: u16,
        local_veto_port: u16,
        upstream: Upstream,
    }

    impl Policy for RoutingPolicy {
        fn decide(&self, req: &Request<'_>) -> Decision {
            let port = req.destination.port();
            if port == self.via_upstream_port {
                Decision::AllowWith(Overrides::new().through(Some(self.upstream.clone())))
            } else if port == self.direct_port {
                // Force direct connection, bypassing Proxy::through!
                Decision::AllowWith(
                    Overrides::new()
                        .through(None)
                        .source(Some("127.0.0.1".parse().unwrap())),
                )
            } else {
                Decision::Defer
            }
        }

        fn check_resolved(&self, req: &Request<'_>, _ip: IpAddr) -> Option<bool> {
            let port = req.destination.port();
            if port == self.local_ok_port {
                Some(true)
            } else if port == self.local_veto_port {
                Some(false)
            } else {
                None
            }
        }
    }

    let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let (rep_tx, rep_rx) = mpsc::channel();
    // Default `through` points to a dead port to prove `Overrides::through(None)` bypasses it.
    let dead_upstream = Upstream::http(Destination::new("127.0.0.1", 1).unwrap());
    let gate = Server::new(
        Proxy::new()
            .allow([
                Rule::name("localhost", local_ok_port).unwrap(),
                Rule::name("localhost", local_veto_port).unwrap(),
                Rule::ip("127.0.0.1".parse().unwrap(), local_veto_port),
            ])
            .request_limit(PATIENCE)
            .connect_limit(PATIENCE),
    )
    .policy(RoutingPolicy {
        via_upstream_port,
        direct_port,
        local_ok_port,
        local_veto_port,
        upstream: outer_upstream,
    })
    .on_report(move |r| {
        let _ = rep_tx.send(r);
    })
    .serve(listener)
    .unwrap();
    let case = Case {
        address,
        reports: Mutex::new(rep_rx),
        gate,
    };

    // 1. Dynamic route via `Overrides::through(Some(outer))`.
    let mut c = case.open(via_upstream_port);
    c.write_all(b"up").unwrap();
    assert_eq!(read_as_many(&c, "UP"), "UP");
    assert!(matches!(outer.report().event, Event::Allowed { .. }));
    drop(c);
    assert!(matches!(
        case.report().event,
        Event::Allowed { resolved: None, .. }
    ));
    assert!(matches!(case.report().event, Event::Ended { .. }));

    // 2. `check_resolved` returns `Some(true)` -> allows `localhost` even without IP allow rule.
    let (mut c, st) = case.ask("localhost", local_ok_port);
    assert_eq!(st, 200);
    c.write_all(b"ok").unwrap();
    assert_eq!(read_as_many(&c, "OK"), "OK");
    drop(c);
    assert!(matches!(case.report().event, Event::Allowed { .. }));
    assert!(matches!(case.report().event, Event::Ended { .. }));

    // 3. `check_resolved` returns `Some(false)` -> vetoes resolved IP with `Refusal::Denied`.
    let (_c, st) = case.ask("localhost", local_veto_port);
    assert_eq!(st, 403);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::Denied)
    ));

    // 4. `Overrides::through(None)` bypasses a broken default `Proxy::through`.
    let listener2 = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let (tx2, rx2) = mpsc::channel();
    let gate2 = Server::new(proxy(&[]).through(dead_upstream))
        .decide(move |req| {
            if req.destination.port() == direct_port {
                Decision::AllowWith(Overrides::new().through(None))
            } else {
                Decision::Defer
            }
        })
        .on_report(move |r| {
            let _ = tx2.send(r);
        })
        .serve(listener2)
        .unwrap();
    let case2 = Case {
        address: addr2,
        reports: Mutex::new(rx2),
        gate: gate2,
    };
    let mut c = case2.open(direct_port);
    c.write_all(b"dir").unwrap();
    assert_eq!(read_as_many(&c, "DIR"), "DIR");
}

#[test]
fn custom_dialer_routes_destination_to_unix_stream_and_enforces_port_ranges() {
    let dir = support::SocketDir::new("gate", "dialer");
    let sock_path = dir.join("backend.sock");
    let unix_server = UnixListener::bind(&sock_path).unwrap();
    thread::spawn(move || {
        if let Ok((mut conn, _)) = unix_server.accept() {
            let mut buf = [0u8; 64];
            if let Ok(n) = conn.read(&mut buf) {
                let _ = conn.write_all(&buf[..n].to_ascii_uppercase());
            }
        }
    });

    struct HybridDialer {
        unix_path: std::path::PathBuf,
    }

    impl Dialer for HybridDialer {
        fn dial(&self, context: &DialContext<'_>) -> Result<Dialed, Refusal> {
            if context.request.destination.host() == "unix-svc.internal" {
                let stream = UnixStream::connect(&self.unix_path).map_err(Refusal::Unreachable)?;
                return Ok(Dialed::new(stream));
            }
            DirectDialer.dial(context)
        }
    }

    let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    let gate = Server::new(
        Proxy::new()
            .allow([Rule::name("unix-svc.internal", PortSpec::range(8000, 8010).unwrap()).unwrap()])
            .deny([Rule::name("unix-svc.internal", 8005).unwrap()])
            .request_limit(PATIENCE)
            .connect_limit(PATIENCE),
    )
    .dialer(HybridDialer {
        unix_path: sock_path.clone(),
    })
    .on_report(move |r| {
        let _ = tx.send(r);
    })
    .serve(listener)
    .unwrap();
    let case = Case {
        address,
        reports: Mutex::new(rx),
        gate,
    };

    // Out-of-range port refused as NotListed; denied port in range refused as Denied.
    assert_eq!(case.ask("unix-svc.internal", 7999).1, 403);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::NotListed)
    ));
    assert_eq!(case.ask("unix-svc.internal", 8005).1, 403);
    assert!(matches!(
        case.report().event,
        Event::Refused(Refusal::Denied)
    ));

    // Port inside range dialed via custom Dialer -> UnixStream!
    let (mut client, st) = case.ask("unix-svc.internal", 8003);
    assert_eq!(st, 200);
    client.write_all(b"unix").unwrap();
    assert_eq!(read_as_many(&client, "UNIX"), "UNIX");
    drop(client);
    assert!(matches!(
        case.report().event,
        Event::Allowed { resolved: None, .. }
    ));
    assert!(matches!(
        case.report().event,
        Event::Ended {
            sent: 4,
            received: 4,
            ..
        }
    ));
    let _ = std::fs::remove_file(&sock_path);
}

#[test]
fn forwards_through_unix_http_and_socks5h_upstreams_preserving_server_banner() {
    let dir = support::SocketDir::new("gate", "up");
    // 1. Mock Unix HTTP upstream sending `200` + server-first banner in one write
    //    (verifies `Buffered` + `wire::Connection::prepend_to_client` over Unix!).
    let mock_path = dir.join("http.sock");
    let mock_listener = UnixListener::bind(&mock_path).unwrap();
    thread::spawn(move || {
        if let Ok((mut conn, _)) = mock_listener.accept() {
            let mut req = Vec::new();
            let mut b = [0u8];
            while !req.ends_with(b"\r\n\r\n") {
                if conn.read_exact(&mut b).is_err() {
                    return;
                }
                req.push(b[0]);
            }
            let _ =
                conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\nSSH-2.0-banner\r\n");
        }
    });

    let inner_http = Case::start(
        LOOPBACK,
        Proxy::new()
            .allow(["example.com:22".parse().unwrap()])
            .through(Upstream::unix(UpstreamScheme::Http, &mock_path).unwrap())
            .request_limit(PATIENCE)
            .connect_limit(PATIENCE),
    );
    let (client, st) = inner_http.ask("example.com", 22);
    assert_eq!(st, 200, "unexpected refusal: {:?}", inner_http.report());
    assert_eq!(read_all(&client), "SSH-2.0-banner\r\n");
    drop(inner_http);
    let _ = std::fs::remove_file(&mock_path);

    // 2. Real outer `Gate` on a Unix socket, inner `Gate` forwarding via `socks5h+unix://`
    //    with RFC 1929 auth to the outer `Gate`!
    let (dst_port, _) = destination(shout);
    let outer_path = dir.join("socks.sock");
    let outer_listener = UnixListener::bind(&outer_path).unwrap();
    let _outer_gate = Server::new(proxy(&[("127.0.0.1", dst_port)]))
        .authenticator_fn(|u, p| (u == "relay" && p == "pass").then(|| u.to_owned()))
        .serve(outer_listener)
        .unwrap();

    let upstream: Upstream = format!("socks5h+unix://relay:pass@{}", outer_path.display())
        .parse()
        .unwrap();
    let inner_socks = Case::start(
        LOOPBACK,
        proxy(&[("127.0.0.1", dst_port)]).through(upstream),
    );
    let mut client = inner_socks.open(dst_port);
    client.write_all(b"via-unix-socks").unwrap();
    assert_eq!(read_as_many(&client, "VIA-UNIX-SOCKS"), "VIA-UNIX-SOCKS");
    drop(client);
    drop(inner_socks);
    drop(_outer_gate);
    let _ = std::fs::remove_file(&outer_path);
}
