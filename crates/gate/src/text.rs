//! Text parsing and formatting for concrete destinations (`example.com:443`),
//! port specifications (`443`, `8000-8999`, `*`), allow/deny rules
//! (`*.example.com:443`, `10.0.0.0/8:*`, `[fc00::/7]:443`), and upstream
//! proxy endpoints (`http://`, `socks5h://`, `socks5://`, and `+unix://` /
//! `+vsock://` transports).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[cfg(target_os = "linux")]
use wire::vsock;

use crate::{
    Credentials, Destination, PortSpec, Rule, Target, Upstream, UpstreamScheme, UpstreamTarget,
};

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

/// Decodes standard padded Base64 (RFC 4648 §4), rejecting non-alphabet bytes,
/// invalid lengths, misplaced padding, and non-zero trailing pad bits.
pub(crate) fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let (chunks, remainder) = input.as_bytes().as_chunks::<4>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len() * 3);
    let mut chunks = chunks.iter().peekable();
    while let Some(chunk) = chunks.next() {
        let is_last = chunks.peek().is_none();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = val(chunk[2])?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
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

/// A text that is not a valid port specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotAPortSpec(pub(crate) String);

impl fmt::Display for NotAPortSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = &self.0;
        write!(
            formatter,
            "`{text}` is not a port (`1..=65535`), inclusive range (`start-end`), or `*`"
        )
    }
}

impl std::error::Error for NotAPortSpec {}

impl FromStr for PortSpec {
    type Err = NotAPortSpec;

    fn from_str(text: &str) -> Result<PortSpec, NotAPortSpec> {
        let bad = || NotAPortSpec(text.to_owned());
        if text == "*" {
            return Ok(PortSpec::ANY);
        }
        if let Some((lo, hi)) = text.split_once('-') {
            let start = parse_port(lo).ok_or_else(bad)?;
            let end = parse_port(hi).ok_or_else(bad)?;
            return PortSpec::range(start, end).ok_or_else(bad);
        }
        let port = parse_port(text).ok_or_else(bad)?;
        PortSpec::single(port).ok_or_else(bad)
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.bounds() {
            None => formatter.write_str("*"),
            Some((lo, hi)) if lo == hi => write!(formatter, "{lo}"),
            Some((lo, hi)) => write!(formatter, "{lo}-{hi}"),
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
            "`{text}` is not a host, `*.domain`, IP, or CIDR, a colon, and a port, port range, or `*`"
        )
    }
}

impl std::error::Error for NotARule {}

/// Parses an allow/deny rule such as `example.com:443`, `example.com:8000-8999`,
/// `*.example.com:*`, `10.0.0.0/8:443`, `[fc00::/7]:*`, or `*:*`.
impl FromStr for Rule {
    type Err = NotARule;

    fn from_str(text: &str) -> Result<Rule, NotARule> {
        let bad = || NotARule(text.to_owned());
        let (host_part, port_part) = text.rsplit_once(':').ok_or_else(bad)?;
        let port: PortSpec = port_part.parse().map_err(|_| bad())?;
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
        let port = self.port;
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
            "`{text}` is not an upstream proxy (`[http|socks5h|socks5][+unix|+vsock]://[user:pass@]<target>`)"
        )
    }
}

impl std::error::Error for NotAnUpstream {}

/// Validates and normalizes a Unix socket path for an [`Upstream`].
pub(crate) fn normalize_unix_upstream_path(path: PathBuf) -> Option<PathBuf> {
    let text = path.to_str()?;
    if text.is_empty()
        || text.contains(['\0', '\r', '\n'])
        || matches!(text, "/" | "." | ".." | "./" | "../")
    {
        return None;
    }
    if text.starts_with('/') || text.starts_with("./") || text.starts_with("../") {
        Some(path)
    } else {
        Some(Path::new(".").join(path))
    }
}

/// Validates a concrete Linux `AF_VSOCK` address for an [`Upstream`].
#[cfg(target_os = "linux")]
pub(crate) fn valid_vsock_upstream(addr: vsock::Addr) -> bool {
    addr.cid != vsock::CID_ANY && addr.port != 0 && addr.port != vsock::PORT_ANY
}

enum Transport {
    Tcp,
    Unix,
    Vsock,
}

fn parse_scheme_and_transport(raw: &str) -> Option<(UpstreamScheme, Transport)> {
    let (proto, transport) = match raw.split_once('+') {
        Some((proto, kind)) if kind.eq_ignore_ascii_case("unix") => (proto, Transport::Unix),
        Some((proto, kind)) if kind.eq_ignore_ascii_case("vsock") => (proto, Transport::Vsock),
        Some(_) => return None,
        None => (raw, Transport::Tcp),
    };
    let scheme = if proto.eq_ignore_ascii_case("http") {
        UpstreamScheme::Http
    } else if proto.eq_ignore_ascii_case("socks5h") {
        UpstreamScheme::Socks5h
    } else if proto.eq_ignore_ascii_case("socks5") {
        UpstreamScheme::Socks5
    } else {
        return None;
    };
    Some((scheme, transport))
}

fn parse_userinfo(userinfo: &str) -> Option<Credentials> {
    let (username, password) = userinfo.split_once(':')?;
    Credentials::new(username, password).ok()
}

impl FromStr for Upstream {
    type Err = NotAnUpstream;

    fn from_str(text: &str) -> Result<Upstream, NotAnUpstream> {
        let bad = || NotAnUpstream(text.to_owned());
        let (scheme, transport, rest) = if let Some((raw_scheme, rest)) = text.split_once("://") {
            let (scheme, transport) = parse_scheme_and_transport(raw_scheme).ok_or_else(bad)?;
            (scheme, transport, rest)
        } else {
            (UpstreamScheme::Http, Transport::Tcp, text)
        };
        match transport {
            Transport::Tcp => {
                if rest.contains(['/', '?', '#', '\r', '\n']) {
                    return Err(bad());
                }
                let (credentials, host_port) = match rest.rsplit_once('@') {
                    Some((userinfo, host_port)) => {
                        (Some(parse_userinfo(userinfo).ok_or_else(bad)?), host_port)
                    }
                    None => (None, rest),
                };
                let destination: Destination = host_port.parse().map_err(|_| bad())?;
                Ok(Upstream {
                    scheme,
                    target: UpstreamTarget::Tcp(destination),
                    credentials,
                })
            }
            Transport::Unix => {
                if rest.contains(['\0', '\r', '\n']) {
                    return Err(bad());
                }
                let (credentials, path_str) =
                    if rest.starts_with('/') || rest.starts_with("./") || rest.starts_with("../") {
                        (None, rest)
                    } else {
                        let slash = rest.find('/').ok_or_else(bad)?;
                        let prefix = &rest[..slash];
                        if let Some(userinfo) = prefix.strip_suffix('@') {
                            (
                                Some(parse_userinfo(userinfo).ok_or_else(bad)?),
                                &rest[slash..],
                            )
                        } else if let Some(userinfo) = prefix.strip_suffix("@.") {
                            (
                                Some(parse_userinfo(userinfo).ok_or_else(bad)?),
                                &rest[slash - 1..],
                            )
                        } else if let Some(userinfo) = prefix.strip_suffix("@..") {
                            (
                                Some(parse_userinfo(userinfo).ok_or_else(bad)?),
                                &rest[slash - 2..],
                            )
                        } else {
                            return Err(bad());
                        }
                    };
                let path = normalize_unix_upstream_path(PathBuf::from(path_str)).ok_or_else(bad)?;
                Ok(Upstream {
                    scheme,
                    target: UpstreamTarget::Unix(path),
                    credentials,
                })
            }
            #[cfg(target_os = "linux")]
            Transport::Vsock => {
                if rest.contains(['/', '?', '#', '\r', '\n']) {
                    return Err(bad());
                }
                let (credentials, addr_part) = match rest.rsplit_once('@') {
                    Some((userinfo, addr_part)) => {
                        (Some(parse_userinfo(userinfo).ok_or_else(bad)?), addr_part)
                    }
                    None => (None, rest),
                };
                let addr: vsock::Addr =
                    format!("vsock://{addr_part}").parse().map_err(|_| bad())?;
                if !valid_vsock_upstream(addr) {
                    return Err(bad());
                }
                Ok(Upstream {
                    scheme,
                    target: UpstreamTarget::Vsock(addr),
                    credentials,
                })
            }
            #[cfg(not(target_os = "linux"))]
            Transport::Vsock => Err(bad()),
        }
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
        let suffix = match &self.target {
            UpstreamTarget::Tcp(_) => "",
            UpstreamTarget::Unix(_) => "+unix",
            #[cfg(target_os = "linux")]
            UpstreamTarget::Vsock(_) => "+vsock",
        };
        write!(formatter, "{scheme}{suffix}://")?;
        if let Some(creds) = &self.credentials {
            write!(formatter, "{}:{}@", creds.username, creds.password)?;
        }
        match &self.target {
            UpstreamTarget::Tcp(dst) => write!(formatter, "{dst}"),
            UpstreamTarget::Unix(path) => write!(formatter, "{}", path.display()),
            #[cfg(target_os = "linux")]
            UpstreamTarget::Vsock(addr) => write!(formatter, "{}:{}", addr.cid, addr.port),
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
            "example.com:8000-8999",
            "*.example.com:443",
            "*.example.com:1024-65535",
            "*.example.com:*",
            "*:443",
            "*:8000-8999",
            "*:*",
            "192.0.2.7:80",
            "[2001:db8::7]:443",
            "10.0.0.0/8:443",
            "10.0.0.0/8:8000-8080",
            "10.0.0.0/8:*",
            "[fc00::/7]:443",
            "[2001:db8::/32]:*",
        ];
        for text in valid {
            let rule: Rule = text.parse().unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(rule.to_string(), text);
            assert_eq!(rule.to_string().parse(), Ok(rule));
        }
        // Single-element port ranges canonicalize to a single port.
        assert_eq!(
            "example.com:443-443".parse::<Rule>().unwrap().to_string(),
            "example.com:443"
        );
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
            "example.com:0-80",
            "example.com:8999-8000",
            "example.com:8000-",
            "example.com:-8000",
            "example.com:8000-8001-8002",
            "example.com:8000-65536",
            "example.com:80-*",
        ];
        for text in invalid {
            assert!(text.parse::<Rule>().is_err(), "{text}");
        }
    }

    #[test]
    fn upstream_parses_schemes_and_credentials_and_rejects_wildcards() {
        let bare: Upstream = "proxy.example.com:8080".parse().unwrap();
        assert_eq!(bare.scheme(), UpstreamScheme::Http);
        assert_eq!(
            bare.destination().unwrap().to_string(),
            "proxy.example.com:8080"
        );
        assert!(bare.credentials().is_none());

        for text in [
            "http://proxy.example.com:8080",
            "http://alice:p@ss@proxy.example.com:8080",
            "socks5h://127.0.0.1:1080",
            "socks5://user:pass@[::1]:1080",
            "http+unix:///run/gate.sock",
            "http+unix://./proxy.sock",
            "http+unix:///tmp/dir@1/proxy.sock",
            "http+unix://alice:p@ss@/run/gate.sock",
            "socks5h+unix://bob:pw@./gate.sock",
            "socks5+unix://../gate.sock",
            #[cfg(target_os = "linux")]
            "http+vsock://2:3128",
            #[cfg(target_os = "linux")]
            "socks5h+vsock://alice:pw@1:1080",
            #[cfg(target_os = "linux")]
            "socks5+vsock://2:1080",
        ] {
            let parsed: Upstream = text.parse().unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(parsed.to_string(), text);
            assert_eq!(parsed.to_string().parse(), Ok(parsed));
        }

        // Named vsock CIDs normalize to numeric CIDs (Linux only).
        #[cfg(target_os = "linux")]
        {
            let vsock_host: Upstream = "http+vsock://host:3128".parse().unwrap();
            assert_eq!(vsock_host.to_string(), "http+vsock://2:3128");
            assert!(vsock_host.destination().is_none());
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!("http+vsock://2:3128".parse::<Upstream>().is_err());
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
            "http+unix://",
            "http+unix:///",
            "http+unix://relative.sock",
            "http+unix://:pass@/run/gate.sock",
            "http+unix://useronly@/run/gate.sock",
            "http+vsock://any:3128",
            "http+vsock://2:0",
            "http+vsock://2:any",
            "http+other://127.0.0.1:8080",
        ] {
            assert!(bad.parse::<Upstream>().is_err(), "{bad}");
        }
    }

    #[test]
    fn base64_encodes_and_decodes_rfc4648_vectors() {
        for (raw, encoded) in [
            (b"".as_slice(), ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (b"alice:secret", "YWxpY2U6c2VjcmV0"),
        ] {
            assert_eq!(base64_encode(raw), encoded);
            assert_eq!(base64_decode(encoded).as_deref(), Some(raw));
        }
        // Invalid lengths, non-alphabet bytes, misplaced padding, non-zero pad bits.
        for bad in [
            "a", "ab", "abc", "Zg=", "Zg=a", "==== ", "====", "Zh==", "Zm9=", "Zm9v====", "Zm 9v",
            "Zm9!",
        ] {
            assert!(base64_decode(bad).is_none(), "{bad:?}");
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
        assert_eq!(Rule::any(crate::EVERY_PORT).to_string(), "*:*");
        assert_eq!(Rule::any(443).to_string(), "*:443");
        assert_eq!(
            Rule::any(PortSpec::range(8000, 8999).unwrap()).to_string(),
            "*:8000-8999"
        );
        let rn = Rule::name("Example.COM.", 443).unwrap();
        assert_eq!(rn.target(), &Target::Name("example.com".into()));
        assert_eq!(rn.port(), PortSpec::from(443));
        assert!(Rule::name("127.0.0.1", 443).is_err());
        assert!(Rule::name("*.example.com", 443).is_err());
        let rs = Rule::subdomain("Example.ORG.", PortSpec::ANY).unwrap();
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

        // Upstream constructors (TCP, Unix, vsock)
        let dst = Destination::new("proxy.example", 1080).unwrap();
        let u = Upstream::socks5h(dst.clone()).with_credentials(c.clone());
        assert_eq!(u.scheme(), UpstreamScheme::Socks5h);
        assert_eq!(u.destination(), Some(&dst));
        assert_eq!(u.credentials(), Some(&c));
        assert_eq!(u.to_string(), "socks5h://alice:p@:ss@proxy.example:1080");

        let ux = Upstream::unix(UpstreamScheme::Http, "proxy.sock").unwrap();
        assert_eq!(ux.to_string(), "http+unix://./proxy.sock");
        assert!(Upstream::unix(UpstreamScheme::Http, "/").is_err());
        #[cfg(target_os = "linux")]
        {
            let vs = Upstream::vsock(UpstreamScheme::Socks5h, vsock::Addr::new(2, 1080)).unwrap();
            assert_eq!(vs.to_string(), "socks5h+vsock://2:1080");
            assert!(
                Upstream::vsock(UpstreamScheme::Http, vsock::Addr::new(vsock::CID_ANY, 80))
                    .is_err()
            );
            assert!(Upstream::vsock(UpstreamScheme::Http, vsock::Addr::new(2, 0)).is_err());
        }
    }
}
