// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! A list of IP addresses and CIDR networks, parsed once at startup.
//!
//! Used for `ingest.syslog_allow`. Parsing is strict on purpose: an allow list with
//! a typo in it either lets in less than the operator meant (a device goes silent)
//! or is "repaired" by someone into an empty list, which means everyone. Refusing to
//! start names the entry instead.

use std::net::IpAddr;

/// One `address/prefix` entry; a bare address is the full prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Net {
    addr: IpAddr,
    bits: u8,
}

/// Parsed addresses and networks. An empty list means "no restriction" to the
/// callers, which is why [`is_empty`](Self::is_empty) is part of the interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpList(Vec<Net>);

impl IpList {
    /// Parse `entries`, each an IP address or `address/prefix`. The first entry that
    /// is neither is the error.
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<Self, String> {
        entries
            .iter()
            .map(|e| parse_net(e.as_ref().trim()))
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Is `ip` one of the addresses or inside one of the networks? An IPv4 client on
    /// a dual-stack socket arrives as `::ffff:a.b.c.d`; it matches as IPv4.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.iter().any(|n| n.contains(ip))
    }
}

impl Net {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(t)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.bits)).unwrap_or(0);
                u32::from(n) & mask == u32::from(t) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(t)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.bits))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(t) & mask
            }
            _ => false,
        }
    }
}

fn parse_net(entry: &str) -> Result<Net, String> {
    let bad = || format!("'{entry}' is not an IP address or a CIDR network");
    let (addr, bits) = match entry.split_once('/') {
        Some((a, b)) => (a, Some(b.parse::<u8>().map_err(|_| bad())?)),
        None => (entry, None),
    };
    let addr = addr.parse::<IpAddr>().map_err(|_| bad())?;
    // Canonicalise only a bare address: the prefix of `::ffff:10.0.0.0/104` counts
    // IPv6 bits and would mean something else on the IPv4 form.
    let addr = if bits.is_none() {
        addr.to_canonical()
    } else {
        addr
    };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let bits = bits.unwrap_or(max);
    if bits > max {
        return Err(bad());
    }
    Ok(Net { addr, bits })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn matches_addresses_networks_and_mapped_ipv4() {
        let l = IpList::parse(&["192.0.2.7", "10.20.0.0/16", "2001:db8::/32"]).unwrap();
        assert!(l.contains(ip("192.0.2.7")));
        assert!(!l.contains(ip("192.0.2.8")));
        assert!(l.contains(ip("10.20.255.1")));
        assert!(!l.contains(ip("10.21.0.1")));
        assert!(l.contains(ip("2001:db8:1::5")));
        // What a dual-stack listener reports for an IPv4 client. Without the
        // canonical form every IPv4 device is refused on a `[::]` bind.
        assert!(l.contains(ip("::ffff:10.20.3.4")));
    }

    #[test]
    fn a_zero_prefix_matches_the_whole_family_and_only_that() {
        // A shift by the full width panics in debug and is a no-op in release, so
        // /0 is where a hand-written mask goes wrong.
        let l = IpList::parse(&["0.0.0.0/0"]).unwrap();
        assert!(l.contains(ip("203.0.113.9")));
        assert!(!l.contains(ip("2001:db8::1")));
    }

    #[test]
    fn a_typo_is_an_error_that_names_the_entry() {
        for bad in ["10.0.0.0/33", "10.0.0", "firewall.example", "10.0.0.0/", ""] {
            let err = IpList::parse(&["192.0.2.1", bad]).unwrap_err();
            assert!(err.contains(&format!("'{bad}'")), "{err}");
        }
    }
}
