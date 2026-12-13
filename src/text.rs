//! Text parsing and formatting for concrete destinations (`example.com:443`),
//! allow/deny rules (`*.example.com:443`, `10.0.0.0/8:*`, `[fc00::/7]:443`),
//! and upstream proxy endpoints (`http://`, `socks5h://`, `socks5://`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use crate::{Credentials, Destination, EVERY_PORT, Rule, Target, Upstream, UpstreamScheme};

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
    let port = parse_port(port)?;
    let between = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    let host = match between {
        Some(address) => Host::Address(address.parse().ok()?),
        None => Host::Written(host),
    };
    Some((host, port))
}

/// Parses an ASCII-digits-only port in `1..=65535`.
fn parse_port(port: &str) -> Option<u16> {
    Some(port)
        .filter(|p| !p.is_empty() && p.bytes().all(|digit| digit.is_ascii_digit()))
        .and_then(|p| p.parse().ok())
        .filter(|p| *p != 0)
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

/// Masks `network` so all host bits past `prefix` are zero.
pub(crate) fn mask_cidr(network: IpAddr, prefix: u8) -> Option<(IpAddr, u8)> {
    match network {
        IpAddr::V4(v4) if prefix <= 32 => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Some((IpAddr::V4(Ipv4Addr::from(bits & mask)), prefix))
        }
        IpAddr::V6(v6) if prefix <= 128 => {
            // Canonicalize IPv4-mapped IPv6 CIDRs (`::ffff:a.b.c.d/96..=128`)
            // to their IPv4 CIDR equivalents so IPv4 and IPv4-mapped forms match
            // identically.
            let segs = v6.segments();
            if prefix >= 96 && segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                );
                return mask_cidr(IpAddr::V4(v4), prefix - 96);
            }
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Some((IpAddr::V6(Ipv6Addr::from(bits & mask)), prefix))
        }
        _ => None,
    }
}

/// Encodes `input` as standard Base64 with `=` padding (RFC 4648 §4).
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// A text that is not a concrete destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotADestination(pub(crate) String);

impl fmt::Display for NotADestination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = &self.0;
        write!(
            formatter,
            "`{text}` is not a concrete host, a colon and a port from 1 to 65535"
        )
    }
}

impl std::error::Error for NotADestination {}

/// Reads a concrete destination, such as `example.com:443`, `192.0.2.7:80`, or
/// `[2001:db8::7]:443`. Wildcards and port `0` are rejected.
impl FromStr for Destination {
    type Err = NotADestination;

    fn from_str(text: &str) -> Result<Destination, NotADestination> {
        let (host, port) = host_and_port(text).ok_or_else(|| NotADestination(text.to_owned()))?;
        let host = match host {
            Host::Address(address) => address.to_string(),
            Host::Written(host) => name(host).ok_or_else(|| NotADestination(text.to_owned()))?,
        };
        Ok(Destination { host, port })
    }
}

impl TryFrom<String> for Destination {
    type Error = NotADestination;

    fn try_from(text: String) -> Result<Destination, NotADestination> {
        text.parse()
    }
}

impl TryFrom<SocketAddr> for Destination {
    type Error = NotADestination;

    fn try_from(address: SocketAddr) -> Result<Destination, NotADestination> {
        if address.port() == 0 {
            return Err(NotADestination(address.to_string()));
        }
        Ok(Destination {
            host: address.ip().to_string(),
            port: address.port(),
        })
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
        if host.contains(':') {
            write!(formatter, "[{host}]:{port}")
        } else {
            write!(formatter, "{host}:{port}")
        }
    }
}

/// A text that is not a valid allow/deny rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotARule(pub(crate) String);

impl fmt::Display for NotARule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = &self.0;
        write!(
            formatter,
            "`{text}` is not a host, `*.domain`, IP, or CIDR, a colon, and a port from 1 to 65535 or `*`"
        )
    }
}

impl std::error::Error for NotARule {}

/// Parses an allow/deny rule such as `example.com:443`, `*.example.com:*`,
/// `10.0.0.0/8:443`, `[fc00::/7]:*`, or `*:*`.
impl FromStr for Rule {
    type Err = NotARule;

    fn from_str(text: &str) -> Result<Rule, NotARule> {
        let bad = || NotARule(text.to_owned());
        let (host_part, port_part) = text.rsplit_once(':').ok_or_else(bad)?;
        let port = if port_part == "*" {
            EVERY_PORT
        } else {
            parse_port(port_part).ok_or_else(bad)?
        };
        let target = parse_target(host_part).ok_or_else(bad)?;
        Ok(Rule { target, port })
    }
}

fn parse_target(host: &str) -> Option<Target> {
    if host == "*" {
        return Some(Target::Any);
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        if let Some((addr, prefix)) = inner.split_once('/') {
            let ip: Ipv6Addr = addr.parse().ok()?;
            let prefix = parse_prefix(prefix, 128)?;
            let (network, prefix) = mask_cidr(IpAddr::V6(ip), prefix)?;
            return Some(Target::Cidr { network, prefix });
        }
        let ip: Ipv6Addr = inner.parse().ok()?;
        return Some(Target::Ip(IpAddr::V6(ip).to_canonical()));
    }
    if host.contains([':', '[', ']']) {
        return None;
    }
    if let Some((addr, prefix)) = host.split_once('/') {
        let ip: Ipv4Addr = addr.parse().ok()?;
        let prefix = parse_prefix(prefix, 32)?;
        let (network, prefix) = mask_cidr(IpAddr::V4(ip), prefix)?;
        return Some(Target::Cidr { network, prefix });
    }
    if let Some(under) = host.strip_prefix("*.") {
        let domain = name(under)?;
        if domain.parse::<Ipv4Addr>().is_ok() {
            return None;
        }
        return Some(Target::Subdomain(domain));
    }
    let cleaned = name(host)?;
    if let Ok(ip) = cleaned.parse::<Ipv4Addr>() {
        return Some(Target::Ip(IpAddr::V4(ip)));
    }
    Some(Target::Name(cleaned))
}

fn parse_prefix(text: &str, max: u8) -> Option<u8> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u8 = text.parse().ok()?;
    (value <= max).then_some(value)
}

impl TryFrom<String> for Rule {
    type Error = NotARule;

    fn try_from(text: String) -> Result<Rule, NotARule> {
        text.parse()
    }
}

impl From<Rule> for String {
    fn from(rule: Rule) -> String {
        rule.to_string()
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let port: &dyn fmt::Display = if self.port == EVERY_PORT {
            &'*'
        } else {
            &self.port
        };
        match &self.target {
            Target::Any => write!(formatter, "*:{port}"),
            Target::Name(name) => write!(formatter, "{name}:{port}"),
            Target::Subdomain(domain) => write!(formatter, "*.{domain}:{port}"),
            Target::Ip(IpAddr::V4(ip)) => write!(formatter, "{ip}:{port}"),
            Target::Ip(IpAddr::V6(ip)) => write!(formatter, "[{ip}]:{port}"),
            Target::Cidr {
                network: IpAddr::V4(ip),
                prefix,
            } => write!(formatter, "{ip}/{prefix}:{port}"),
            Target::Cidr {
                network: IpAddr::V6(ip),
                prefix,
            } => write!(formatter, "[{ip}/{prefix}]:{port}"),
        }
    }
}

/// Credentials whose username or password violates proxy authentication rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidCredentials(pub(crate) String);

impl fmt::Display for InvalidCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for InvalidCredentials {}

/// A text that is not a valid upstream proxy specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotAnUpstream(pub(crate) String);

impl fmt::Display for NotAnUpstream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = &self.0;
        write!(
            formatter,
            "`{text}` is not an upstream proxy (`[http://|socks5h://|socks5://][user:pass@]host:port`)"
        )
    }
}

impl std::error::Error for NotAnUpstream {}

impl FromStr for Upstream {
    type Err = NotAnUpstream;

    fn from_str(text: &str) -> Result<Upstream, NotAnUpstream> {
        let bad = || NotAnUpstream(text.to_owned());
        let (scheme, rest) = if let Some((raw_scheme, rest)) = text.split_once("://") {
            let scheme = if raw_scheme.eq_ignore_ascii_case("http") {
                UpstreamScheme::Http
            } else if raw_scheme.eq_ignore_ascii_case("socks5h") {
                UpstreamScheme::Socks5h
            } else if raw_scheme.eq_ignore_ascii_case("socks5") {
                UpstreamScheme::Socks5
            } else {
                return Err(bad());
            };
            (scheme, rest)
        } else {
            (UpstreamScheme::Http, text)
        };
        if rest.contains(['/', '?', '#', '\r', '\n']) {
            return Err(bad());
        }
        let (credentials, host_port) = match rest.rsplit_once('@') {
            Some((userinfo, host_port)) => {
                let (username, password) = userinfo.split_once(':').ok_or_else(bad)?;
                let creds = Credentials::new(username, password).map_err(|_| bad())?;
                (Some(creds), host_port)
            }
            None => (None, rest),
        };
        let destination: Destination = host_port.parse().map_err(|_| bad())?;
        Ok(Upstream {
            scheme,
            destination,
            credentials,
        })
    }
}

impl TryFrom<String> for Upstream {
    type Error = NotAnUpstream;

    fn try_from(text: String) -> Result<Upstream, NotAnUpstream> {
        text.parse()
    }
}

impl From<Upstream> for String {
    fn from(upstream: Upstream) -> String {
        upstream.to_string()
    }
}

impl fmt::Display for Upstream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.scheme {
            UpstreamScheme::Http => "http",
            UpstreamScheme::Socks5 => "socks5",
            UpstreamScheme::Socks5h => "socks5h",
        };
        match &self.credentials {
            Some(creds) => write!(
                formatter,
                "{scheme}://{}:{}@{}",
                creds.username, creds.password, self.destination
            ),
            None => write!(formatter, "{scheme}://{}", self.destination),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_destination_reads_back_from_its_text() {
        for host in ["example.com", "192.0.2.7", "2001:db8::7", "::1"] {
            for port in [1, 443, 65535] {
                let destination = Destination {
                    host: host.into(),
                    port,
                };
                let text = destination.to_string();
                assert_eq!(text.parse(), Ok(destination), "{text}");
            }
        }
        let written: Destination = "[2001:DB8:0:0::7]:443".parse().unwrap();
        assert_eq!(written.host, "2001:db8::7");
        let lowered: Destination = "Example.COM.:443".parse().unwrap();
        assert_eq!(lowered.host, "example.com");
    }

    #[test]
    fn a_text_that_lacks_a_host_or_a_port_or_has_wildcards_is_not_a_destination() {
        let texts = [
            "",
            "example.com",
            "example.com:",
            "example.com:0",
            "example.com:*",
            "*:443",
            "*.example.com:443",
            "example.com:65536",
            "example.com:+443",
            "example.com:https",
            ":443",
            "2001:db8::7:443",
            "[2001:db8::7]",
            "[example.com]:443",
            "[::1:443",
            "example.com/path:443",
            " example.com:443",
            "127.1:80",
        ];
        for text in texts {
            assert!(text.parse::<Destination>().is_err(), "{text}");
        }
    }

    #[test]
    fn rules_round_trip_and_reject_malformed_patterns() {
        let valid = [
            "example.com:443",
            "*.example.com:443",
            "*.example.com:*",
            "*:443",
            "*:*",
            "192.0.2.7:80",
            "[2001:db8::7]:443",
            "10.0.0.0/8:443",
            "10.0.0.0/8:*",
            "[fc00::/7]:443",
            "[2001:db8::/32]:*",
        ];
        for text in valid {
            let rule: Rule = text.parse().unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(rule.to_string(), text);
            assert_eq!(rule.to_string().parse(), Ok(rule));
        }
        // Host bits in CIDRs are masked cleanly, and IPv4-mapped CIDRs canonicalize.
        assert_eq!(
            "10.1.2.3/8:443".parse::<Rule>().unwrap().to_string(),
            "10.0.0.0/8:443"
        );
        assert_eq!(
            "[::ffff:10.1.2.3/104]:443"
                .parse::<Rule>()
                .unwrap()
                .to_string(),
            "10.0.0.0/8:443"
        );
        assert_eq!(
            "[::ffff:127.0.0.1]:80".parse::<Rule>().unwrap().to_string(),
            "127.0.0.1:80"
        );

        let invalid = [
            "",
            "example.com",
            "example.com:0",
            "*example.com:443",
            "www.*.com:443",
            "*.:443",
            "*.0.0.1:80",
            "example.com/path:443",
            " example.com:443",
            "10.0.0.0/33:443",
            "[fc00::/129]:443",
            "10.0.0.0/:443",
            "127.1:80",
            "2001:db8::/32:443",
        ];
        for text in invalid {
            assert!(text.parse::<Rule>().is_err(), "{text}");
        }
    }

    #[test]
    fn upstream_parses_schemes_and_credentials_and_rejects_wildcards() {
        let bare: Upstream = "proxy.example.com:8080".parse().unwrap();
        assert_eq!(bare.scheme, UpstreamScheme::Http);
        assert_eq!(bare.destination.to_string(), "proxy.example.com:8080");
        assert!(bare.credentials.is_none());

        for text in [
            "http://proxy.example.com:8080",
            "http://alice:p@ss@proxy.example.com:8080",
            "socks5h://127.0.0.1:1080",
            "socks5://user:pass@[::1]:1080",
        ] {
            let parsed: Upstream = text.parse().unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(parsed.to_string(), text);
            assert_eq!(parsed.to_string().parse(), Ok(parsed));
        }

        for bad in [
            "*:8080",
            "http://*:*",
            "http://proxy.example.com:*",
            "http://proxy.example.com:0",
            "ftp://proxy.example.com:21",
            "http://proxy.example.com:8080/path",
            "http://:pass@proxy.example.com:8080",
            "http://useronly@proxy.example.com:8080",
        ] {
            assert!(bad.parse::<Upstream>().is_err(), "{bad}");
        }
    }

    #[test]
    fn base64_encodes_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"alice:secret"), "YWxpY2U6c2VjcmV0");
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

    #[test]
    fn validated_constructors_normalize_and_reject_invalid_inputs() {
        // Destination::new and TryFrom<SocketAddr>
        let d = Destination::new("Example.COM.", 443).unwrap();
        assert_eq!((d.host(), d.port()), ("example.com", 443));
        let v6 = Destination::new("2001:DB8:0:0::7", 80).unwrap();
        assert_eq!((v6.host(), v6.port()), ("2001:db8::7", 80));
        assert_eq!(v6.to_string(), "[2001:db8::7]:80");
        assert!(Destination::new("example.com", 0).is_err());
        assert!(Destination::new("*.example.com", 443).is_err());
        assert!(Destination::new("[::1]", 443).is_err());
        assert!(Destination::new("127.1", 80).is_err());

        let sa: SocketAddr = "[::1]:8080".parse().unwrap();
        let from_sa = Destination::try_from(sa).unwrap();
        assert_eq!((from_sa.host(), from_sa.port()), ("::1", 8080));
        let zero_port: SocketAddr = "127.0.0.1:0".parse().unwrap();
        assert!(Destination::try_from(zero_port).is_err());

        // Rule constructors
        assert_eq!(Rule::any(EVERY_PORT).to_string(), "*:*");
        assert_eq!(Rule::any(443).to_string(), "*:443");
        let rn = Rule::name("Example.COM.", 443).unwrap();
        assert_eq!(rn.target(), &Target::Name("example.com".into()));
        assert_eq!(rn.port(), 443);
        assert!(Rule::name("127.0.0.1", 443).is_err());
        assert!(Rule::name("*.example.com", 443).is_err());
        let rs = Rule::subdomain("Example.ORG.", EVERY_PORT).unwrap();
        assert_eq!(rs.to_string(), "*.example.org:*");
        assert!(Rule::subdomain("127.0.0.1", 80).is_err());
        assert!(Rule::subdomain("*.example.org", 80).is_err());
        let ri = Rule::ip("::ffff:127.0.0.1".parse().unwrap(), 80);
        assert_eq!(ri.to_string(), "127.0.0.1:80");
        let rc = Rule::cidr("10.1.2.3".parse().unwrap(), 8, 443).unwrap();
        assert_eq!(rc.to_string(), "10.0.0.0/8:443");
        assert!(Rule::cidr("10.0.0.0".parse().unwrap(), 33, 443).is_err());
        assert!(Rule::cidr("fc00::".parse().unwrap(), 129, 443).is_err());

        // Credentials::new
        let c = Credentials::new("alice", "p@:ss").unwrap();
        assert_eq!((c.username(), c.password()), ("alice", "p@:ss"));
        assert!(!format!("{c:?}").contains("p@:ss"));
        assert!(Credentials::new("", "pw").is_err());
        assert!(Credentials::new("a:b", "pw").is_err());
        assert!(Credentials::new("a\rb", "pw").is_err());
        assert!(Credentials::new("a\nb", "pw").is_err());
        assert!(Credentials::new("alice", "p\rw").is_err());
        assert!(Credentials::new("alice", "p\nw").is_err());

        // Upstream constructors
        let dst = Destination::new("proxy.example", 1080).unwrap();
        let u = Upstream::socks5h(dst.clone()).with_credentials(c.clone());
        assert_eq!(u.scheme(), UpstreamScheme::Socks5h);
        assert_eq!(u.destination(), &dst);
        assert_eq!(u.credentials(), Some(&c));
        assert_eq!(u.to_string(), "socks5h://alice:p@:ss@proxy.example:1080");
    }
}
