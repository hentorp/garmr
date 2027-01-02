// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Independent per-action argument validation + the reversibility gate — BOTH
//! the agent-side check (on propose) and the executor's independent re-check
//! (on execute). Pure functions over [`ActionKind`], deliberately separate from
//! the execution state machine in [`crate::executor`] so "is this argument safe
//! to act on" has one home and can be tested in isolation.

use garmr_core::ActionKind;

/// Is this action kind reversible? Only reversible actions are ever added to
/// [`ActionKind`]; this is the enforcement point + the place an irreversible
/// future kind would be caught.
pub fn reversible(kind: ActionKind) -> bool {
    match kind {
        ActionKind::BlockIp | ActionKind::IsolateHost => true,
    }
}

/// Strict per-kind argument validation. This is BOTH the agent-side check (on
/// propose) and the executor's independent re-check (on execute).
pub fn validate_arg(kind: ActionKind, arg: &str) -> std::result::Result<(), String> {
    match kind {
        ActionKind::BlockIp => {
            let parsed: std::net::IpAddr = arg.parse().map_err(|_| format!("invalid IP: {arg}"))?;
            // Canonicalize IPv4-mapped/compatible IPv6 (::ffff:10.0.0.1) down to
            // the embedded IPv4 so the RFC1918/loopback screen below actually
            // sees it — otherwise a mapped form slips past the V4 arm.
            let ip = parsed.to_canonical();
            if !is_public_global(ip) {
                return Err(format!("refusing to block non-global address: {arg}"));
            }
            Ok(())
        }
        ActionKind::IsolateHost => {
            // A host name from the event store: conservative charset, so it is
            // safe even if a future path builds a shell string from it.
            if arg.is_empty() || arg.len() > 253 {
                return Err("invalid host length".into());
            }
            // No leading '-' — a host like "--table=nat" would otherwise be
            // parsed as a FLAG by the operator's isolation command (argv
            // injection, even without a shell).
            if arg.starts_with('-') {
                return Err(format!("host name must not start with '-': {arg}"));
            }
            if !arg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(format!("invalid characters in host name: {arg}"));
            }
            Ok(())
        }
    }
}

/// Conservative global-unicast allowlist for firewall targets. `IpAddr::is_global`
/// is unstable, so spell out the IANA special-purpose exclusions here rather
/// than relying on a blacklist of only the most familiar private ranges.
fn is_public_global(ip: std::net::IpAddr) -> bool {
    fn in_prefix(addr: u128, network: u128, bits: u32, width: u32) -> bool {
        let shift = width - bits;
        (addr >> shift) == (network >> shift)
    }

    match ip {
        std::net::IpAddr::V4(v4) => {
            let n = u32::from(v4) as u128;
            ![
                (0x0000_0000, 8),  // current network
                (0x0a00_0000, 8),  // RFC 1918
                (0x6440_0000, 10), // shared/CGNAT
                (0x7f00_0000, 8),  // loopback
                (0xa9fe_0000, 16), // link-local
                (0xac10_0000, 12), // RFC 1918
                (0xc000_0000, 24), // IETF protocol assignments
                (0xc000_0200, 24), // TEST-NET-1
                (0xc058_6300, 24), // deprecated 6to4 relay anycast
                (0xc0a8_0000, 16), // RFC 1918
                (0xc612_0000, 15), // benchmark testing
                (0xc633_6400, 24), // TEST-NET-2
                (0xcb00_7100, 24), // TEST-NET-3
                (0xe000_0000, 4),  // multicast
                (0xf000_0000, 4),  // reserved/broadcast
            ]
            .iter()
            .any(|&(network, bits)| in_prefix(n, network, bits, 32))
        }
        std::net::IpAddr::V6(v6) => {
            let n = u128::from(v6);
            // Globally routable IPv6 unicast comes from 2000::/3. Exclude
            // special-purpose sub-ranges inside it as well.
            in_prefix(n, 0x2000_u128 << 112, 3, 128)
                && ![
                    (0x2001_0000_u128 << 96, 23), // IETF protocol assignments
                    (0x2001_0db8_u128 << 96, 32), // documentation
                    (0x2002_0000_u128 << 96, 16), // 6to4, which wraps any IPv4 address
                    (0x3fff_0000_u128 << 96, 20), // documentation
                ]
                .iter()
                .any(|&(network, bits)| in_prefix(n, network, bits, 128))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arg_validation_rejects_private_loopback_and_garbage() {
        assert!(validate_arg(ActionKind::BlockIp, "8.8.8.8").is_ok());
        assert!(validate_arg(ActionKind::BlockIp, "10.0.0.5").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "192.168.1.1").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "127.0.0.1").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "not-an-ip").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "169.254.1.1").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "192.0.2.1").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "198.51.100.9").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "203.0.113.7").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "198.18.0.1").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "2001:db8::1").is_err());
        // 6to4 around 10.0.0.1, and NAT64 around 192.168.1.1.
        assert!(validate_arg(ActionKind::BlockIp, "2002:a00:1::1").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "64:ff9b::c0a8:101").is_err());
        assert!(validate_arg(ActionKind::BlockIp, "2606:4700:4700::1111").is_ok());
        assert!(validate_arg(ActionKind::IsolateHost, "pve").is_ok());
        assert!(validate_arg(ActionKind::IsolateHost, "a; rm -rf /").is_err());
        // What an erasure leaves of an argument must never be acted on.
        assert!(validate_arg(ActionKind::BlockIp, garmr_core::ERASED).is_err());
        assert!(validate_arg(ActionKind::IsolateHost, garmr_core::ERASED).is_err());
        assert!(validate_arg(ActionKind::IsolateHost, "").is_err());
    }

    #[test]
    fn arg_validation_closes_review_gaps() {
        // IPv4-mapped IPv6 must be canonicalized before the private screen.
        assert!(
            validate_arg(ActionKind::BlockIp, "::ffff:10.0.0.1").is_err(),
            "mapped private"
        );
        assert!(
            validate_arg(ActionKind::BlockIp, "::ffff:127.0.0.1").is_err(),
            "mapped loopback"
        );
        // CGNAT / Tailscale management overlay.
        assert!(
            validate_arg(ActionKind::BlockIp, "100.127.71.14").is_err(),
            "CGNAT"
        );
        assert!(validate_arg(ActionKind::BlockIp, "100.64.0.1").is_err());
        // isolate_host must reject a leading '-' (argv/flag injection).
        assert!(validate_arg(ActionKind::IsolateHost, "--table=nat").is_err());
        assert!(validate_arg(ActionKind::IsolateHost, "-x").is_err());
    }
}
