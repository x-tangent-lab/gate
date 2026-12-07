//! Rule compilation and evaluation (`allow` and `deny`), CIDR matching, and
//! local/private network detection.

use std::net::IpAddr;

use crate::text::mask_cidr;
use crate::{EVERY_PORT, Rule, Target};

/// Outcome of checking a requested `(host, port)` against the rule set before
/// DNS resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Allowed,
    NotListed,
    Denied,
}

/// A compiled rule entry with normalized host/network data.
#[derive(Debug, Clone)]
enum Entry {
    Any {
        port: u16,
    },
    Ip {
        ip: IpAddr,
        port: u16,
    },
    Cidr {
        network: IpAddr,
        prefix: u8,
        port: u16,
    },
    Name {
        name: String,
        port: u16,
    },
    Subdomain {
        suffix: String,
        port: u16,
    },
}

impl Entry {
    fn compile(rule: &Rule) -> Option<Entry> {
        let port = rule.port;
        match &rule.target {
            Target::Any => Some(Entry::Any { port }),
            Target::Ip(ip) => Some(Entry::Ip {
                ip: ip.to_canonical(),
                port,
            }),
            Target::Cidr { network, prefix } => {
                let (network, prefix) = mask_cidr(*network, *prefix)?;
                Some(Entry::Cidr {
                    network,
                    prefix,
                    port,
                })
            }
            Target::Name(raw) => {
                let cleaned = raw.strip_suffix('.').unwrap_or(raw);
                if cleaned.is_empty() || cleaned.contains('*') {
                    return None;
                }
                if let Ok(ip) = cleaned.parse::<IpAddr>() {
                    return Some(Entry::Ip {
                        ip: ip.to_canonical(),
                        port,
                    });
                }
                Some(Entry::Name {
                    name: cleaned.to_ascii_lowercase(),
                    port,
                })
            }
            Target::Subdomain(raw) => {
                let cleaned = raw.strip_suffix('.').unwrap_or(raw);
                if cleaned.is_empty() || cleaned.contains('*') {
                    return None;
                }
                Some(Entry::Subdomain {
                    suffix: format!(".{}", cleaned.to_ascii_lowercase()),
                    port,
                })
            }
        }
    }

    fn takes(&self, port: u16) -> bool {
        let entry_port = match self {
            Entry::Any { port }
            | Entry::Ip { port, .. }
            | Entry::Cidr { port, .. }
            | Entry::Name { port, .. }
            | Entry::Subdomain { port, .. } => *port,
        };
        entry_port == EVERY_PORT || entry_port == port
    }

    fn matches_ip(&self, canonical: IpAddr, port: u16, any_matches_ip: bool) -> bool {
        if !self.takes(port) {
            return false;
        }
        match self {
            Entry::Any { .. } => any_matches_ip,
            Entry::Ip { ip, .. } => *ip == canonical,
            Entry::Cidr {
                network, prefix, ..
            } => cidr_contains(*network, *prefix, canonical),
            Entry::Name { .. } | Entry::Subdomain { .. } => false,
        }
    }

    fn matches_name(&self, host: &str, port: u16) -> bool {
        if !self.takes(port) {
            return false;
        }
        match self {
            Entry::Any { .. } => true,
            Entry::Name { name, .. } => name.eq_ignore_ascii_case(host),
            Entry::Subdomain { suffix, .. } => host
                .len()
                .checked_sub(suffix.len())
                .filter(|before| *before > 0)
                .and_then(|before| host.as_bytes().get(before..))
                .is_some_and(|end| end.eq_ignore_ascii_case(suffix.as_bytes())),
            Entry::Ip { .. } | Entry::Cidr { .. } => false,
        }
    }
}

/// Whether `canonical` falls inside `network/prefix` (with `network` already
/// masked to `prefix`).
fn cidr_contains(network: IpAddr, prefix: u8, canonical: IpAddr) -> bool {
    match (network, canonical) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(addr) & mask) == u32::from(net)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(addr) & mask) == u128::from(net)
        }
        _ => false,
    }
}

/// Compiled `allow` and `deny` rules shared atomically across connections.
#[derive(Debug, Clone)]
pub(crate) struct RuleSet {
    raw_allow: Vec<Rule>,
    raw_deny: Vec<Rule>,
    allow: Vec<Entry>,
    deny: Vec<Entry>,
}

impl RuleSet {
    /// Compiles `allow` and `deny` rules once.
    pub(crate) fn compile(raw_allow: Vec<Rule>, raw_deny: Vec<Rule>) -> RuleSet {
        let allow = raw_allow.iter().filter_map(Entry::compile).collect();
        let deny = raw_deny.iter().filter_map(Entry::compile).collect();
        RuleSet {
            raw_allow,
            raw_deny,
            allow,
            deny,
        }
    }

    pub(crate) fn raw_allow(&self) -> &[Rule] {
        &self.raw_allow
    }

    pub(crate) fn raw_deny(&self) -> &[Rule] {
        &self.raw_deny
    }

    /// Evaluates a requested `(host, port)`. `deny` always wins over `allow`.
    pub(crate) fn check(&self, host: &str, port: u16) -> Verdict {
        match host.parse::<IpAddr>() {
            Ok(address) => {
                let canonical = address.to_canonical();
                if self
                    .deny
                    .iter()
                    .any(|e| e.matches_ip(canonical, port, true))
                {
                    return Verdict::Denied;
                }
                let allow_any = !is_local(canonical);
                if self
                    .allow
                    .iter()
                    .any(|e| e.matches_ip(canonical, port, allow_any))
                {
                    Verdict::Allowed
                } else {
                    Verdict::NotListed
                }
            }
            Err(_) => {
                if self.deny.iter().any(|e| e.matches_name(host, port)) {
                    return Verdict::Denied;
                }
                if self.allow.iter().any(|e| e.matches_name(host, port)) {
                    Verdict::Allowed
                } else {
                    Verdict::NotListed
                }
            }
        }
    }

    /// Whether any `deny` rule rejects this resolved IP address on `port`.
    pub(crate) fn denies_address(&self, address: IpAddr, port: u16) -> bool {
        let canonical = address.to_canonical();
        self.deny
            .iter()
            .any(|e| e.matches_ip(canonical, port, true))
    }

    /// Whether an explicit IP or CIDR `allow` rule permits this local address
    /// on `port` (`*` alone never explicitly allows a local address).
    pub(crate) fn allows_local_address(&self, address: IpAddr, port: u16) -> bool {
        let canonical = address.to_canonical();
        self.allow
            .iter()
            .any(|e| e.matches_ip(canonical, port, false))
    }
}

/// Whether an address is on this machine or on a network that is not the
/// public one.
pub(crate) fn is_local(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || address.is_multicast()
                || address.is_broadcast()
                // This network, which includes the unspecified address.
                || first == 0
                // The range that providers share between their customers.
                || (first == 100 && second & 0b1100_0000 == 64)
        }
        IpAddr::V6(address) => {
            address.is_loopback()
                || address.is_unspecified()
                || address.is_unique_local()
                || address.is_unicast_link_local()
                || address.is_multicast()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(allow: &[&str], deny: &[&str]) -> RuleSet {
        let parse = |entries: &[&str]| {
            entries
                .iter()
                .map(|text| {
                    text.parse::<Rule>()
                        .unwrap_or_else(|e| panic!("{text}: {e}"))
                })
                .collect()
        };
        RuleSet::compile(parse(allow), parse(deny))
    }

    #[test]
    fn a_name_stands_for_itself_only() {
        let set = rules(&["example.com:443"], &[]);
        assert_eq!(set.check("example.com", 443), Verdict::Allowed);
        assert_eq!(set.check("www.example.com", 443), Verdict::NotListed);
        assert_eq!(set.check("notexample.com", 443), Verdict::NotListed);
        assert_eq!(set.check("example.com.evil.test", 443), Verdict::NotListed);
        assert_eq!(set.check("example.com", 80), Verdict::NotListed);
    }

    #[test]
    fn names_are_compared_without_regard_to_case_or_a_final_dot() {
        let set = rules(&["Example.COM.:443", "*.Example.ORG:443"], &[]);
        assert_eq!(set.check("example.com", 443), Verdict::Allowed);
        assert_eq!(set.check("www.example.org", 443), Verdict::Allowed);
    }

    #[test]
    fn a_star_stands_for_every_name_under_one_and_not_for_that_one() {
        let set = rules(&["*.example.com:443"], &[]);
        assert_eq!(set.check("www.example.com", 443), Verdict::Allowed);
        assert_eq!(set.check("a.b.example.com", 443), Verdict::Allowed);
        assert_eq!(set.check("example.com", 443), Verdict::NotListed);
        assert_eq!(set.check(".example.com", 443), Verdict::NotListed);
        assert_eq!(set.check("notexample.com", 443), Verdict::NotListed);
        assert_eq!(
            set.check("www.example.com.evil.test", 443),
            Verdict::NotListed
        );
    }

    #[test]
    fn a_star_alone_stands_for_every_host_that_is_not_local() {
        let set = rules(&["*:443"], &[]);
        assert_eq!(set.check("example.com", 443), Verdict::Allowed);
        assert_eq!(set.check("a.b.example.org", 443), Verdict::Allowed);
        assert_eq!(set.check("192.0.2.7", 443), Verdict::Allowed);
        assert_eq!(set.check("2001:db8::7", 443), Verdict::Allowed);
        assert_eq!(set.check("example.com", 80), Verdict::NotListed);
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.1",
            "169.254.169.254",
            "::1",
        ] {
            assert_eq!(set.check(local, 443), Verdict::NotListed, "{local}");
            assert!(
                !set.allows_local_address(local.parse().unwrap(), 443),
                "{local}"
            );
        }
        assert_eq!(set.check("localhost", 443), Verdict::Allowed);
    }

    #[test]
    fn cidr_matches_subnets_including_local_and_ipv4_mapped() {
        let set = rules(&["10.0.0.0/8:443", "[fc00::/7]:*"], &[]);
        assert_eq!(set.check("10.1.2.3", 443), Verdict::Allowed);
        assert_eq!(set.check("::ffff:10.9.8.7", 443), Verdict::Allowed);
        assert!(set.allows_local_address("10.255.0.1".parse().unwrap(), 443));
        assert_eq!(set.check("10.1.2.3", 80), Verdict::NotListed);
        assert_eq!(set.check("11.0.0.1", 443), Verdict::NotListed);

        assert_eq!(set.check("fd12::1", 8080), Verdict::Allowed);
        assert!(set.allows_local_address("fc00::1".parse().unwrap(), 22));
        assert_eq!(set.check("fe80::1", 8080), Verdict::NotListed);
    }

    #[test]
    fn deny_rules_override_allow_rules_for_names_ips_cidrs_and_ports() {
        let set = rules(
            &["*:*", "127.0.0.0/8:*"],
            &["*:22", "*.evil.example:*", "127.0.0.1:8080", "10.0.0.0/8:*"],
        );
        assert_eq!(set.check("example.com", 443), Verdict::Allowed);
        assert_eq!(set.check("example.com", 22), Verdict::Denied);
        assert_eq!(set.check("127.0.0.1", 22), Verdict::Denied);
        assert_eq!(set.check("a.evil.example", 443), Verdict::Denied);
        assert_eq!(set.check("evil.example", 443), Verdict::Allowed);
        assert_eq!(set.check("127.0.0.1", 8080), Verdict::Denied);
        assert_eq!(set.check("127.0.0.1", 8081), Verdict::Allowed);
        assert_eq!(set.check("10.2.3.4", 443), Verdict::Denied);
        assert!(set.denies_address("10.2.3.4".parse().unwrap(), 443));
        assert!(set.denies_address("127.0.0.1".parse().unwrap(), 22));
        assert!(!set.denies_address("127.0.0.1".parse().unwrap(), 8081));
    }

    #[test]
    fn an_entry_with_no_port_stands_for_every_port_of_its_host() {
        let set = rules(&["example.com:*", "*.example.org:*", "127.0.0.1:*"], &[]);
        for port in [1, 80, 443, 65535] {
            assert_eq!(set.check("example.com", port), Verdict::Allowed);
            assert_eq!(set.check("www.example.org", port), Verdict::Allowed);
            assert_eq!(set.check("127.0.0.1", port), Verdict::Allowed);
            assert!(set.allows_local_address("127.0.0.1".parse().unwrap(), port));
            assert_eq!(set.check("example.net", port), Verdict::NotListed);
            assert_eq!(set.check("127.0.0.2", port), Verdict::NotListed);
        }
        let set = rules(&["*:*"], &[]);
        assert_eq!(set.check("example.net", 8080), Verdict::Allowed);
        assert_eq!(set.check("192.0.2.7", 22), Verdict::Allowed);
        assert_eq!(set.check("127.0.0.1", 8080), Verdict::NotListed);
    }

    #[test]
    fn an_ipv4_address_written_as_ipv6_is_that_ipv4_address() {
        let set = rules(&["192.0.2.7:80"], &[]);
        assert_eq!(set.check("::ffff:192.0.2.7", 80), Verdict::Allowed);
        assert!(is_local("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_local("::ffff:192.0.2.7".parse().unwrap()));
    }

    #[test]
    fn this_machine_and_private_networks_are_local() {
        let local = [
            "127.0.0.1",
            "127.255.255.254",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fdff::1",
            "fe80::1",
            "ff02::1",
        ];
        for address in local {
            assert!(is_local(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn public_addresses_are_not_local() {
        let public = [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.169.0.1",
            "2606:4700::1111",
            "2001:db8::7",
        ];
        for address in public {
            assert!(!is_local(address.parse().unwrap()), "{address}");
        }
    }
}
