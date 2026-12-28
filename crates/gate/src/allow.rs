//! Indexed rule compilation and evaluation (`allow` and `deny`), port range
//! and CIDR matching, and local/private network detection.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;

use crate::text::mask_cidr;
use crate::{PortSpec, Rule, Target};

/// Outcome of checking a requested `(host, port)` against a [`RuleSet`] before
/// DNS resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Verdict {
    /// Permitted by an `allow` rule and not blocked by any `deny` rule.
    Allowed,
    /// Not matched by any `allow` or `deny` rule.
    NotListed,
    /// Explicitly rejected by a `deny` rule (which always overrides `allow`).
    Denied,
}

fn push_port(ports: &mut Vec<PortSpec>, spec: PortSpec) {
    if spec.is_any() {
        ports.clear();
        ports.push(PortSpec::ANY);
    } else if !ports.first().is_some_and(|p| p.is_any()) && !ports.contains(&spec) {
        ports.push(spec);
    }
}

fn any_port(ports: &[PortSpec], port: u16) -> bool {
    ports.iter().any(|spec| spec.matches(port))
}

/// O(1)-indexed lookup tables for one side (`allow` or `deny`) of a [`RuleSet`].
#[derive(Debug, Default, Clone)]
struct RuleIndex {
    any: Vec<PortSpec>,
    names: HashMap<String, Vec<PortSpec>>,
    subdomains: HashMap<String, Vec<PortSpec>>,
    ips: HashMap<IpAddr, Vec<PortSpec>>,
    cidrs_v4: Vec<(u32, u32, PortSpec)>,
    cidrs_v6: Vec<(u128, u128, PortSpec)>,
}

impl RuleIndex {
    fn from_rules(rules: &[Rule]) -> RuleIndex {
        let mut index = RuleIndex::default();
        for rule in rules {
            index.insert(rule);
        }
        index
    }

    fn insert(&mut self, rule: &Rule) {
        let port = rule.port;
        match &rule.target {
            Target::Any => push_port(&mut self.any, port),
            Target::Ip(ip) => {
                push_port(self.ips.entry(ip.to_canonical()).or_default(), port);
            }
            Target::Cidr { network, prefix } => {
                let Some((masked, prefix)) = mask_cidr(*network, *prefix) else {
                    return;
                };
                match masked {
                    IpAddr::V4(net) => {
                        let mask = if prefix == 0 {
                            0
                        } else {
                            u32::MAX << (32 - prefix)
                        };
                        self.cidrs_v4.push((u32::from(net), mask, port));
                    }
                    IpAddr::V6(net) => {
                        let mask = if prefix == 0 {
                            0
                        } else {
                            u128::MAX << (128 - prefix)
                        };
                        self.cidrs_v6.push((u128::from(net), mask, port));
                    }
                }
            }
            Target::Name(raw) => {
                let cleaned = raw.strip_suffix('.').unwrap_or(raw);
                if cleaned.is_empty() || cleaned.contains('*') {
                    return;
                }
                if let Ok(ip) = cleaned.parse::<IpAddr>() {
                    push_port(self.ips.entry(ip.to_canonical()).or_default(), port);
                } else {
                    push_port(
                        self.names.entry(cleaned.to_ascii_lowercase()).or_default(),
                        port,
                    );
                }
            }
            Target::Subdomain(raw) => {
                let cleaned = raw.strip_suffix('.').unwrap_or(raw);
                if cleaned.is_empty() || cleaned.contains('*') {
                    return;
                }
                push_port(
                    self.subdomains
                        .entry(cleaned.to_ascii_lowercase())
                        .or_default(),
                    port,
                );
            }
        }
    }

    fn matches_ip(&self, canonical: IpAddr, port: u16, any_matches_ip: bool) -> bool {
        if any_matches_ip && any_port(&self.any, port) {
            return true;
        }
        if let Some(ports) = self.ips.get(&canonical)
            && any_port(ports, port)
        {
            return true;
        }
        match canonical {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                self.cidrs_v4
                    .iter()
                    .any(|&(net, mask, spec)| spec.matches(port) && (bits & mask) == net)
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                self.cidrs_v6
                    .iter()
                    .any(|&(net, mask, spec)| spec.matches(port) && (bits & mask) == net)
            }
        }
    }

    fn matches_name(&self, lowered: &str, port: u16) -> bool {
        if any_port(&self.any, port) {
            return true;
        }
        if let Some(ports) = self.names.get(lowered)
            && any_port(ports, port)
        {
            return true;
        }
        if !self.subdomains.is_empty() {
            let bytes = lowered.as_bytes();
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'.'
                    && i > 0
                    && i + 1 < bytes.len()
                    && let Some(ports) = self.subdomains.get(&lowered[i + 1..])
                    && any_port(ports, port)
                {
                    return true;
                }
            }
        }
        false
    }
}

/// Compiled, O(1)-indexed `allow` and `deny` rule set shared across
/// connections and reusable inside custom [`Policy`](crate::Policy)
/// implementations.
///
/// Exact domain names, subdomains (walked by DNS label), and exact IP
/// addresses are hash-indexed so large rule sets (thousands of entries) stay
/// fast per request. `deny` always overrides `allow`.
#[derive(Debug, Default, Clone)]
pub struct RuleSet {
    raw_allow: Vec<Rule>,
    raw_deny: Vec<Rule>,
    allow: RuleIndex,
    deny: RuleIndex,
}

impl RuleSet {
    /// Compiles `allow` and `deny` rules into an indexed [`RuleSet`].
    pub fn new(allow: Vec<Rule>, deny: Vec<Rule>) -> RuleSet {
        let allow_index = RuleIndex::from_rules(&allow);
        let deny_index = RuleIndex::from_rules(&deny);
        RuleSet {
            raw_allow: allow,
            raw_deny: deny,
            allow: allow_index,
            deny: deny_index,
        }
    }

    /// The raw `allow` rules stored in this set.
    pub fn allow_rules(&self) -> &[Rule] {
        &self.raw_allow
    }

    /// The raw `deny` rules stored in this set.
    pub fn deny_rules(&self) -> &[Rule] {
        &self.raw_deny
    }

    /// Evaluates a requested `(host, port)`. `deny` always wins over `allow`.
    /// Returns [`Verdict::NotListed`] if `port == 0` or `host` is empty.
    pub fn check(&self, host: &str, port: u16) -> Verdict {
        if port == 0 {
            return Verdict::NotListed;
        }
        match host.parse::<IpAddr>() {
            Ok(address) => {
                let canonical = address.to_canonical();
                if self.deny.matches_ip(canonical, port, true) {
                    return Verdict::Denied;
                }
                if self.allow.matches_ip(canonical, port, !is_local(canonical)) {
                    Verdict::Allowed
                } else {
                    Verdict::NotListed
                }
            }
            Err(_) => {
                let cleaned = host.strip_suffix('.').unwrap_or(host);
                if cleaned.is_empty() {
                    return Verdict::NotListed;
                }
                let lowered: Cow<'_, str> = if cleaned.bytes().any(|b| b.is_ascii_uppercase()) {
                    Cow::Owned(cleaned.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(cleaned)
                };
                if self.deny.matches_name(&lowered, port) {
                    return Verdict::Denied;
                }
                if self.allow.matches_name(&lowered, port) {
                    Verdict::Allowed
                } else {
                    Verdict::NotListed
                }
            }
        }
    }

    /// Whether any `deny` rule rejects this resolved IP address on `port`.
    pub fn denies_address(&self, address: IpAddr, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        self.deny.matches_ip(address.to_canonical(), port, true)
    }

    /// Whether an explicit IP or CIDR `allow` rule permits this local address
    /// on `port` (`*` alone never explicitly allows a local address).
    pub fn allows_local_address(&self, address: IpAddr, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        self.allow.matches_ip(address.to_canonical(), port, false)
    }
}

/// Whether an IP address is on this machine or on a non-public network
/// (loopback, RFC 1918, CGNAT `100.64.0.0/10`, link-local, `0.0.0.0/8`,
/// multicast, broadcast, `::1`, `::`, `fc00::/7`, `fe80::/10`, `ff00::/8`,
/// and IPv4-mapped forms thereof).
pub fn is_local(address: IpAddr) -> bool {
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
        RuleSet::new(parse(allow), parse(deny))
    }

    #[test]
    fn a_name_stands_for_itself_only() {
        let set = rules(&["example.com:443"], &[]);
        assert_eq!(set.check("example.com", 443), Verdict::Allowed);
        assert_eq!(set.check("www.example.com", 443), Verdict::NotListed);
        assert_eq!(set.check("notexample.com", 443), Verdict::NotListed);
        assert_eq!(set.check("example.com.evil.test", 443), Verdict::NotListed);
        assert_eq!(set.check("example.com", 80), Verdict::NotListed);
        assert_eq!(set.check("example.com", 0), Verdict::NotListed);
        assert_eq!(set.check("", 443), Verdict::NotListed);
    }

    #[test]
    fn names_are_compared_without_regard_to_case_or_a_final_dot() {
        let set = rules(&["Example.COM.:443", "*.Example.ORG:443"], &[]);
        assert_eq!(set.check("example.com", 443), Verdict::Allowed);
        assert_eq!(set.check("EXAMPLE.COM.", 443), Verdict::Allowed);
        assert_eq!(set.check("www.example.org", 443), Verdict::Allowed);
        assert_eq!(set.check("WWW.Example.ORG.", 443), Verdict::Allowed);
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
    fn port_ranges_match_inclusive_bounds_and_deny_overrides() {
        let set = rules(
            &["example.com:8000-8999", "10.0.0.0/8:1024-2048"],
            &["example.com:8443-8444", "10.0.0.1:1500"],
        );
        assert_eq!(set.check("example.com", 7999), Verdict::NotListed);
        assert_eq!(set.check("example.com", 8000), Verdict::Allowed);
        assert_eq!(set.check("example.com", 8442), Verdict::Allowed);
        assert_eq!(set.check("example.com", 8443), Verdict::Denied);
        assert_eq!(set.check("example.com", 8444), Verdict::Denied);
        assert_eq!(set.check("example.com", 8999), Verdict::Allowed);
        assert_eq!(set.check("example.com", 9000), Verdict::NotListed);

        assert_eq!(set.check("10.0.0.1", 1024), Verdict::Allowed);
        assert_eq!(set.check("10.0.0.1", 1500), Verdict::Denied);
        assert_eq!(set.check("10.0.0.1", 2048), Verdict::Allowed);
        assert_eq!(set.check("10.0.0.1", 2049), Verdict::NotListed);
        assert!(set.allows_local_address("10.1.2.3".parse().unwrap(), 1500));
        assert!(set.denies_address("10.0.0.1".parse().unwrap(), 1500));
    }

    #[test]
    fn indexed_ruleset_handles_ten_thousand_rules_accurately() {
        let mut allow = Vec::with_capacity(10_000);
        for i in 0..5_000u32 {
            allow.push(Rule::name(&format!("svc-{i}.example.test"), 443).unwrap());
            allow.push(Rule::subdomain(&format!("tenant-{i}.internal.test"), 8000).unwrap());
        }
        let deny = vec![
            Rule::name("svc-4242.example.test", 443).unwrap(),
            Rule::subdomain("tenant-999.internal.test", 8000).unwrap(),
        ];
        let set = RuleSet::new(allow, deny);
        assert_eq!(set.allow_rules().len(), 10_000);
        assert_eq!(set.check("svc-0.example.test", 443), Verdict::Allowed);
        assert_eq!(set.check("svc-4999.example.test", 443), Verdict::Allowed);
        assert_eq!(set.check("svc-4242.example.test", 443), Verdict::Denied);
        assert_eq!(set.check("svc-5000.example.test", 443), Verdict::NotListed);
        assert_eq!(
            set.check("a.b.tenant-1234.internal.test", 8000),
            Verdict::Allowed
        );
        assert_eq!(
            set.check("a.tenant-999.internal.test", 8000),
            Verdict::Denied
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
