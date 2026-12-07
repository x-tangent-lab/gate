//! A proxy and the reports of a gate as data: what is written is read back
//! the same.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use gate::{Destination, EVERY_PORT, Event, Keepalive, Proxy, Refusal, Report};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// What reading gives of what writing gave.
fn again<T: Serialize + DeserializeOwned>(written: &T) -> T {
    let data = serde_json::to_string(written).unwrap();
    serde_json::from_str(&data).unwrap_or_else(|error| panic!("{data}: {error}"))
}

/// A proxy is read back as it was written, with each kind of entry in its
/// list, with its limits and without the ones it may leave out. A report is
/// read back as one that says the same, for each thing that can happen to a
/// connection: the error of a destination that could not be reached keeps
/// what it says.
#[test]
fn what_is_written_as_data_is_read_back_the_same() {
    let destination = |host: &str, port| Destination {
        host: host.into(),
        port,
    };
    let allow = vec![
        destination("example.com", 443),
        destination("*.example.com", EVERY_PORT),
        destination("2001:db8::7", 443),
        destination("192.0.2.7", 80),
        destination("*", EVERY_PORT),
    ];
    let limited = Proxy {
        allow,
        request_limit: Duration::from_millis(2500),
        connect_limit: Duration::from_secs(3),
        max_connections: 7,
        idle_limit: Some(Duration::from_secs(90)),
        max_duration: Some(Duration::from_secs(300)),
        max_bytes: Some(1_048_576),
        keepalive: Some(Keepalive::from_idle(Duration::from_secs(30))),
        source: Some("127.0.0.1".parse::<IpAddr>().unwrap()),
        through: Some(destination("proxy.example", 3128)),
    };
    let open = Proxy {
        allow: Vec::new(),
        idle_limit: None,
        max_duration: None,
        max_bytes: None,
        keepalive: None,
        source: None,
        through: None,
        ..limited.clone()
    };
    for proxy in [limited, open] {
        assert_eq!(format!("{:?}", again(&proxy)), format!("{proxy:?}"));
    }

    // Duration shorthand for `keepalive` deserializes via `Keepalive::from_idle`.
    let shorthand: Proxy = serde_json::from_str(r#"{"allow":[],"keepalive":"30s"}"#).unwrap();
    assert_eq!(
        shorthand.keepalive,
        Some(Keepalive::from_idle(Duration::from_secs(30)))
    );

    let unreachable = io::Error::from_raw_os_error(111);
    let events = [
        Event::Allowed,
        Event::Ended {
            sent: 4,
            received: u64::MAX,
        },
        Event::Refused(Refusal::Unreadable),
        Event::Refused(Refusal::NotATunnel),
        Event::Refused(Refusal::NotListed),
        Event::Refused(Refusal::Local),
        Event::Refused(Refusal::Unreachable(unreachable)),
    ];
    for (event, asked) in events.into_iter().zip([true, false].into_iter().cycle()) {
        let report = Report {
            connection: 3,
            destination: asked.then(|| destination("example.org", 443)),
            event,
        };
        let read = again(&report);
        assert_eq!(read.to_string(), report.to_string());
        assert_eq!(read.destination, report.destination);
    }
}
