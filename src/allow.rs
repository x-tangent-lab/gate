//! The list of a proxy: what is on it, and which addresses must be on it
//! themselves.

use std::net::IpAddr;

use crate::{Destination, EVERY_PORT};

/// The host of an entry that stands for every host.
const EVERY_HOST: &str = "*";

/// Whether the list holds this host with this port. The host is a name in
/// lower case, or an address.
pub(crate) fn lists(allow: &[Destination], host: &str, port: u16) -> bool {
    match host.parse::<IpAddr>() {
        // No pattern for names stands for an address. The entry for every
        // host does, but for an address that is local: those are listed
        // themselves.
        Ok(address) => {
            let every = |entry: &Destination| entry.host == EVERY_HOST && takes(entry, port);
            lists_address(allow, address, port) || (!is_local(address) && allow.iter().any(every))
        }
        Err(_) => allow
            .iter()
            .any(|entry| takes(entry, port) && covers(&entry.host, host)),
    }
}

/// Whether the list holds this address itself, with this port.
pub(crate) fn lists_address(allow: &[Destination], address: IpAddr, port: u16) -> bool {
    let address = address.to_canonical();
    allow.iter().any(|entry| {
        let listed = entry.host.parse::<IpAddr>();
        takes(entry, port) && listed.is_ok_and(|listed| listed.to_canonical() == address)
    })
}

/// Whether an entry of the list stands for this port: for its own, or for
/// every port when it is written with none.
fn takes(entry: &Destination, port: u16) -> bool {
    entry.port == EVERY_PORT || entry.port == port
}

/// Whether an entry of the list stands for this name.
fn covers(entry: &str, name: &str) -> bool {
    if entry == EVERY_HOST {
        return true;
    }
    let entry = entry.strip_suffix('.').unwrap_or(entry);
    match entry.strip_prefix('*') {
        // Every name under the entry's, which leaves at least one character
        // before the dot.
        Some(under) if under.starts_with('.') => name
            .len()
            .checked_sub(under.len())
            .filter(|before| *before > 0)
            .and_then(|before| name.as_bytes().get(before..))
            .is_some_and(|end| end.eq_ignore_ascii_case(under.as_bytes())),
        _ => entry.eq_ignore_ascii_case(name),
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

    fn list(entries: &[(&str, u16)]) -> Vec<Destination> {
        let entry = |(host, port): &(&str, u16)| Destination {
            host: (*host).into(),
            port: *port,
        };
        entries.iter().map(entry).collect()
    }

    #[test]
    fn a_name_stands_for_itself_only() {
        let allow = list(&[("example.com", 443)]);
        assert!(lists(&allow, "example.com", 443));
        assert!(!lists(&allow, "www.example.com", 443));
        assert!(!lists(&allow, "notexample.com", 443));
        assert!(!lists(&allow, "example.com.evil.test", 443));
        assert!(!lists(&allow, "example.com", 80));
    }

    #[test]
    fn names_are_compared_without_regard_to_case_or_a_final_dot() {
        let allow = list(&[("Example.COM.", 443), ("*.Example.ORG", 443)]);
        assert!(lists(&allow, "example.com", 443));
        assert!(lists(&allow, "www.example.org", 443));
    }

    #[test]
    fn a_star_stands_for_every_name_under_one_and_not_for_that_one() {
        let allow = list(&[("*.example.com", 443)]);
        assert!(lists(&allow, "www.example.com", 443));
        assert!(lists(&allow, "a.b.example.com", 443));
        assert!(!lists(&allow, "example.com", 443));
        assert!(!lists(&allow, ".example.com", 443));
        assert!(!lists(&allow, "notexample.com", 443));
        assert!(!lists(&allow, "www.example.com.evil.test", 443));
    }

    #[test]
    fn a_star_inside_a_name_stands_for_nothing() {
        let allow = list(&[("*example.com", 443), ("www.*.com", 443), ("*.", 443)]);
        assert!(!lists(&allow, "example.com", 443));
        assert!(!lists(&allow, "wwwexample.com", 443));
        assert!(!lists(&allow, "www.example.com", 443));
    }

    /// A star alone stands for every name and for every address, with the
    /// port of its entry. An address that is local is still listed as
    /// itself only, so that the entry for everything opens nothing of this
    /// machine or of its network.
    #[test]
    fn a_star_alone_stands_for_every_host_that_is_not_local() {
        let allow = list(&[("*", 443)]);
        assert!(lists(&allow, "example.com", 443));
        assert!(lists(&allow, "a.b.example.org", 443));
        assert!(lists(&allow, "192.0.2.7", 443));
        assert!(lists(&allow, "2001:db8::7", 443));
        assert!(!lists(&allow, "example.com", 80));
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.1",
            "169.254.169.254",
            "::1",
        ] {
            assert!(!lists(&allow, local, 443), "{local}");
            assert!(
                !lists_address(&allow, local.parse().unwrap(), 443),
                "{local}"
            );
        }
        // A name is on the list, whatever it leads to: where it leads is
        // checked once it is looked up, against the addresses of the list.
        assert!(lists(&allow, "localhost", 443));
    }

    /// An entry that is written with no port stands for every port of its
    /// host, and for no other host.
    #[test]
    fn an_entry_with_no_port_stands_for_every_port_of_its_host() {
        let allow = list(&[("example.com", 0), ("*.example.org", 0), ("127.0.0.1", 0)]);
        for port in [1, 80, 443, 65535] {
            assert!(lists(&allow, "example.com", port));
            assert!(lists(&allow, "www.example.org", port));
            assert!(lists(&allow, "127.0.0.1", port));
            assert!(lists_address(&allow, "127.0.0.1".parse().unwrap(), port));
            assert!(!lists(&allow, "example.net", port));
            assert!(!lists(&allow, "127.0.0.2", port));
        }
        // Everything, but what is local.
        let allow = list(&[("*", 0)]);
        assert!(lists(&allow, "example.net", 8080) && lists(&allow, "192.0.2.7", 22));
        assert!(!lists(&allow, "127.0.0.1", 8080));
    }

    #[test]
    fn an_address_is_listed_only_as_itself() {
        let allow = list(&[("*.0.0.1", 80), ("192.0.2.7", 80), ("2001:db8::7", 80)]);
        assert!(!lists(&allow, "127.0.0.1", 80));
        assert!(lists(&allow, "192.0.2.7", 80));
        assert!(!lists(&allow, "192.0.2.8", 80));
        assert!(!lists(&allow, "192.0.2.7", 81));
        assert!(lists(&allow, "2001:db8:0:0:0:0:0:7", 80));
    }

    #[test]
    fn an_ipv4_address_written_as_ipv6_is_that_ipv4_address() {
        let allow = list(&[("192.0.2.7", 80)]);
        assert!(lists(&allow, "::ffff:192.0.2.7", 80));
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
