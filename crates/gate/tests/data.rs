//! A proxy and the reports of a gate as data: what is written is read back
//! the same.

use std::io::Write;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use gate::{
    Credentials, Destination, EndReason, Event, Keepalive, Protocol, Proxy, Refusal, Report, Rule,
    Upstream,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// What reading gives of what writing gave.
fn again<T: Serialize + DeserializeOwned>(written: &T) -> T {
    let data = serde_json::to_string(written).unwrap();
    serde_json::from_str(&data).unwrap_or_else(|error| panic!("{data}: {error}"))
}

/// A proxy is read back as it was written, with each kind of rule in its
/// allow/deny lists, with its limits and without the ones it may leave out.
/// A report is read back as one that says the same, for each thing that can
/// happen to a connection: the error of a destination that could not be
/// reached keeps what it says, and every [`EndReason`] round-trips.
#[test]
fn what_is_written_as_data_is_read_back_the_same() {
    let rule = |text: &str| text.parse::<Rule>().unwrap();
    let allow = vec![
        rule("example.com:443"),
        rule("example.com:8000-8999"),
        rule("*.example.com:*"),
        rule("[2001:db8::7]:443"),
        rule("192.0.2.7:80"),
        rule("10.0.0.0/8:443"),
        rule("[fc00::/7]:*"),
        rule("*:*"),
    ];
    let deny = vec![rule("*:22"), rule("*.evil.example:*")];
    let upstream = Upstream::socks5h(Destination::new("proxy.example", 1080).unwrap())
        .with_credentials(Credentials::new("alice", "secret").unwrap());
    // Credentials redact passwords in Debug output.
    assert!(!format!("{upstream:?}").contains("secret"));

    // Unix and (on Linux) AF_VSOCK upstreams also round-trip via serde.
    for text in [
        "http+unix:///run/gate.sock",
        "socks5h+unix://alice:secret@/run/gate.sock",
        #[cfg(target_os = "linux")]
        "http+vsock://2:3128",
        #[cfg(target_os = "linux")]
        "socks5+vsock://bob:pw@1:1080",
    ] {
        let up: Upstream = text.parse().unwrap();
        assert_eq!(again(&up), up, "{text}");
    }

    let limited = Proxy::new()
        .allow(allow)
        .deny(deny)
        .request_limit(Duration::from_millis(2500))
        .connect_limit(Duration::from_secs(3))
        .max_connections(7)
        .idle_limit(Duration::from_secs(90))
        .max_duration(Duration::from_secs(300))
        .max_bytes(1_048_576)
        .keepalive(Keepalive::from_idle(Duration::from_secs(30)))
        .source("127.0.0.1".parse::<IpAddr>().unwrap())
        .through(upstream);
    let open = Proxy::new()
        .request_limit(Duration::from_millis(2500))
        .connect_limit(Duration::from_secs(3))
        .max_connections(7);
    for proxy in [limited, open] {
        assert_eq!(format!("{:?}", again(&proxy)), format!("{proxy:?}"));
    }

    // Duration shorthand for `keepalive` deserializes via `Keepalive::from_idle`.
    let shorthand: Proxy = serde_json::from_str(r#"{"allow":[],"keepalive":"30s"}"#).unwrap();
    assert_eq!(
        shorthand.keepalive,
        Some(Keepalive::from_idle(Duration::from_secs(30)))
    );

    // Every Event, Refusal, Protocol, and EndReason round-trips through JSON.
    let end_reasons = [
        ("eof", EndReason::Eof),
        ("idle", EndReason::Idle),
        ("max-duration", EndReason::MaxDuration),
        ("max-bytes", EndReason::MaxBytes),
        ("broken", EndReason::Broken),
        ("closed", EndReason::Closed),
        ("stopped", EndReason::Stopped),
    ];
    for (name, expected) in end_reasons {
        let json = format!(
            r#"{{"connection":3,"peer":"127.0.0.1:51234","protocol":"http-connect","destination":"example.org:443","event":{{"ended":{{"sent":4,"received":18446744073709551615,"duration":"250ms","reason":"{name}"}}}}}}"#
        );
        let parsed: Report = serde_json::from_str(&json).unwrap();
        let read = again(&parsed);
        assert_eq!(read.to_string(), parsed.to_string());
        assert_eq!(read.protocol, Some(Protocol::HttpConnect));
        assert!(matches!(
            read.event,
            Event::Ended {
                sent: 4,
                received: u64::MAX,
                reason,
                ..
            } if reason == expected
        ));
    }

    let fixtures = [
        r#"{"connection":1,"peer":"127.0.0.1:1234","identity":"alice","protocol":"http-connect","destination":"example.org:443","event":{"allowed":{"resolved":"192.0.2.7"}}}"#,
        r#"{"connection":2,"peer":null,"protocol":"http","destination":"example.org:80","event":{"allowed":{"resolved":null}}}"#,
        r#"{"connection":3,"peer":"127.0.0.1:1234","protocol":"socks5","destination":null,"event":{"refused":"unreadable"}}"#,
        r#"{"connection":4,"peer":null,"protocol":"http-connect","destination":"example.org:443","event":{"refused":"auth-required"}}"#,
        r#"{"connection":5,"peer":null,"protocol":"http","destination":null,"event":{"refused":"not-a-tunnel"}}"#,
        r#"{"connection":6,"peer":null,"protocol":"http-connect","destination":"example.org:443","event":{"refused":"not-listed"}}"#,
        r#"{"connection":7,"peer":null,"identity":"bob","protocol":"socks5","destination":"example.org:22","event":{"refused":"denied"}}"#,
        r#"{"connection":8,"peer":null,"protocol":"http-connect","destination":"localhost:443","event":{"refused":"local"}}"#,
        r#"{"connection":9,"peer":null,"protocol":"http-connect","destination":"example.org:443","event":{"refused":{"unreachable":"connection refused"}}}"#,
    ];
    for fixture in fixtures {
        let parsed: Report = serde_json::from_str(fixture).unwrap();
        let read = again(&parsed);
        assert_eq!(read.to_string(), parsed.to_string());
        assert_eq!(read.peer, parsed.peer);
        assert_eq!(read.identity, parsed.identity);
        assert_eq!(read.protocol, parsed.protocol);
        assert_eq!(read.destination, parsed.destination);
    }

    // Reject unknown EndReason variant cleanly.
    let bad_reason = r#"{"connection":1,"destination":"example.org:443","event":{"ended":{"sent":0,"received":0,"duration":"1s","reason":"bogus"}}}"#;
    assert!(serde_json::from_str::<Report>(bad_reason).is_err());

    // Live reports emitted by a running Gate round-trip identically.
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut conn, _)) = target.accept() {
            let _ = conn.write_all(b"hi");
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    let gate = gate::serve(
        listener,
        Proxy::new().allow([Rule::from(Destination::try_from(target_addr).unwrap())]),
        move |report| {
            let _ = tx.send(report);
        },
    )
    .unwrap();

    let mut refused_client = TcpStream::connect(proxy_addr).unwrap();
    let _ = write!(refused_client, "CONNECT example.org:443 HTTP/1.1\r\n\r\n");
    drop(refused_client);

    let mut ok_client = TcpStream::connect(proxy_addr).unwrap();
    write!(ok_client, "CONNECT {target_addr} HTTP/1.1\r\n\r\n").unwrap();
    let mut buf = Vec::new();
    let _ = std::io::Read::read_to_end(&mut ok_client, &mut buf);
    drop(ok_client);
    gate.drain(Some(Duration::from_secs(5)));

    let reports: Vec<Report> = rx.try_iter().collect();
    assert_eq!(reports.len(), 3);
    // Reports from separate connections can arrive in any order; verify each
    // expected event round-trips cleanly.
    let round_tripped: Vec<Report> = reports.iter().map(again).collect();
    assert!(
        round_tripped
            .iter()
            .any(|r| matches!(r.event, Event::Refused(Refusal::NotListed))),
        "{round_tripped:?}"
    );
    assert!(
        round_tripped.iter().any(|r| matches!(
            r.event,
            Event::Allowed {
                resolved: Some(_),
                ..
            }
        )),
        "{round_tripped:?}"
    );
    assert!(
        round_tripped.iter().any(|r| matches!(
            r.event,
            Event::Ended {
                received: 2,
                reason: EndReason::Eof,
                ..
            }
        )),
        "{round_tripped:?}"
    );
}
