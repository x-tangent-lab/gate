//! A destination as text: a host, a colon and a port, as in
//! `example.com:443`. An IPv6 address is written between brackets, as in
//! `[2001:db8::7]:443`.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::{Destination, EVERY_PORT};

/// The host of a destination, as a text gives it.
pub(crate) enum Host<'a> {
    /// An IPv6 address, which was between brackets.
    Address(Ipv6Addr),
    /// Anything else, as it is written.
    Written(&'a str),
}

/// Splits a text into a host and a port from 1 to 65535, or `None` when it
/// is not made of the two.
pub(crate) fn host_and_port(text: &str) -> Option<(Host<'_>, u16)> {
    let (host, port) = text.rsplit_once(':')?;
    let port = Some(port)
        .filter(|port| port.bytes().all(|digit| digit.is_ascii_digit()))
        .and_then(|port| port.parse().ok())
        .filter(|port| *port != 0)?;
    let between = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    let host = match between {
        Some(address) => Host::Address(address.parse().ok()?),
        None => Host::Written(host),
    };
    Some((host, port))
}

/// A name or a canonical IPv4 address in lower case and without a final dot, or
/// `None` when `host` holds invalid characters, empty labels, or a non-canonical
/// numeric IPv4 notation (such as `127.1`, `0177.0.0.1`, `0x7f000001`, or
/// `2130706433`).
pub(crate) fn name(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_');
    let named = !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(plain)
        && host.split('.').all(|label| !label.is_empty());
    if !named {
        return None;
    }
    if host.parse::<Ipv4Addr>().is_err() && is_legacy_ipv4(host) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Whether `host` uses a legacy `inet_aton`-style IPv4 representation (1 to 4
/// dot-separated decimal, octal, or hexadecimal integer labels).
fn is_legacy_ipv4(host: &str) -> bool {
    let mut count = 0usize;
    for label in host.split('.') {
        count += 1;
        if count > 4 || !is_c_integer(label) {
            return false;
        }
    }
    count >= 1
}

/// Whether `label` is a C-style non-negative integer (decimal, leading-zero
/// numeric/octal, or `0x`/`0X`-prefixed hexadecimal).
fn is_c_integer(label: &str) -> bool {
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())
}

/// A text that is not a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotADestination(String);

impl fmt::Display for NotADestination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = &self.0;
        write!(
            formatter,
            "`{text}` is not a host, a colon and a port, which is from 1 to 65535, or `*` in a list"
        )
    }
}

impl std::error::Error for NotADestination {}

/// Reads an entry of a list, such as `example.com:443`, `*.example.com:443`
/// or `[2001:db8::7]:443`. The host is kept as it is written. A `*` in the
/// place of the port stands for every port.
impl FromStr for Destination {
    type Err = NotADestination;

    fn from_str(text: &str) -> Result<Destination, NotADestination> {
        // The host of an entry for every port is read as that of an entry
        // for one.
        let one_port = text.strip_suffix(":*").map(|host| format!("{host}:1"));
        let every_port = one_port.is_some();
        let host = match host_and_port(one_port.as_deref().unwrap_or(text)) {
            Some((Host::Address(address), port)) => Some((address.to_string(), port)),
            // A colon in a host is that of an address without its brackets.
            Some((Host::Written(host), port)) if !host.is_empty() && !host.contains(':') => {
                Some((host.to_owned(), port))
            }
            _ => None,
        };
        let (host, port) = host.ok_or_else(|| NotADestination(text.to_owned()))?;
        let port = if every_port { EVERY_PORT } else { port };
        Ok(Destination { host, port })
    }
}

impl TryFrom<String> for Destination {
    type Error = NotADestination;

    fn try_from(text: String) -> Result<Destination, NotADestination> {
        text.parse()
    }
}

/// A destination as text, which reads back as the same destination.
impl From<Destination> for String {
    fn from(destination: Destination) -> String {
        destination.to_string()
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Destination { host, port } = self;
        let port: &dyn fmt::Display = if *port == EVERY_PORT { &'*' } else { port };
        if host.contains(':') {
            write!(formatter, "[{host}]:{port}")
        } else {
            write!(formatter, "{host}:{port}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A destination written as text reads back as itself, whatever its
    /// host is: a name, every name under a name, or an address.
    #[test]
    fn a_destination_reads_back_from_its_text() {
        let hosts = [
            "example.com",
            "*.example.com",
            "*",
            "192.0.2.7",
            "2001:db8::7",
            "::1",
        ];
        for host in hosts {
            for port in [EVERY_PORT, 1, 443, 65535] {
                let destination = Destination {
                    host: host.into(),
                    port,
                };
                let text = destination.to_string();
                assert_eq!(text.parse(), Ok(destination), "{text}");
            }
        }
        // An address is kept in its usual form.
        let written: Destination = "[2001:DB8:0:0::7]:443".parse().unwrap();
        assert_eq!(written.host, "2001:db8::7");
    }

    #[test]
    fn a_text_that_lacks_a_host_or_a_port_is_not_a_destination() {
        let texts = [
            "",
            "example.com",
            "example.com:",
            "example.com:0",
            "example.com:65536",
            "example.com:+443",
            "example.com:https",
            ":443",
            "2001:db8::7:443",
            "[2001:db8::7]",
            "[example.com]:443",
            "[::1:443",
        ];
        for text in texts {
            assert!(text.parse::<Destination>().is_err(), "{text}");
        }
    }

    #[test]
    fn name_rejects_legacy_ipv4_and_empty_labels() {
        for valid in [
            "example.com",
            "Example.COM.",
            "my_service",
            "127.0.0.1",
            "0.0.0.0",
        ] {
            assert!(name(valid).is_some(), "{valid}");
        }
        for invalid in [
            "127.1",
            "127.0.1",
            "0177.0.0.1",
            "0127.0.0.1",
            "0x7f000001",
            "0x7f.0.0.1",
            "2130706433",
            ".example.com",
            "a..b.example.com",
            "example.com..",
        ] {
            assert!(name(invalid).is_none(), "{invalid}");
        }
    }
}
