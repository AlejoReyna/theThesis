//! Resolves the real client IP behind reverse proxies without trusting forgeable input.
//!
//! `CF-Connecting-IP` and similar headers are plain client input unless the TCP peer that
//! delivered them is a proxy we trust to overwrite them. Believing them unconditionally lets an
//! attacker blame a third party, or claim an allowlisted address so that the event is ignored.
//!
//! Residual risk: if the log carries no peer address at all, a structured proxy header is the only
//! attribution available and is used as is. Log the peer (`remote_ip`, `srcip`...) to close it.

use ipnet::IpNet;
use std::net::IpAddr;

/// Networks whose hosts may speak for a client: local and private ranges (cloudflared, Docker,
/// nginx, Tailscale) plus the edge ranges published at <https://www.cloudflare.com/ips/>
/// (retrieved 2026-12-25).
pub fn default_trusted_proxies() -> Vec<IpNet> {
    [
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
        // Cloudflare
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    ]
    .into_iter()
    .map(|cidr| cidr.parse().expect("valid default proxy CIDR"))
    .collect()
}

/// Parses `ip`, `[ipv6]` or `ip:port`. IPv4-mapped IPv6 is returned as IPv4 so that allowlist and
/// capability checks compare the same representation.
pub(crate) fn parse_ip_str(raw: &str) -> Option<IpAddr> {
    let first = raw.split(',').next()?.trim().trim_matches('"');
    let unbracketed = first
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(first);
    unbracketed
        .parse::<IpAddr>()
        .ok()
        .or_else(|| first.parse::<std::net::SocketAddr>().ok().map(|sa| sa.ip()))
        .map(|ip| ip.to_canonical())
}

/// Parses `CF-Connecting-IP` as set by a trusted proxy: exactly one address, private or public.
/// Lists, ports and addresses that cannot belong to a remote client are rejected.
fn parse_cf_connecting_ip(raw: &str) -> Option<IpAddr> {
    raw.trim()
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
}

/// Addresses that can never identify a client on the Internet.
fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Proxy headers taken from structured fields only, never from free text.
#[derive(Debug, Default)]
pub(crate) struct ProxyHeaders {
    pub cf_connecting_ip: Option<String>,
    /// Other single-address headers (`True-Client-IP`, `X-Real-IP`) in order of preference.
    pub single: Vec<String>,
    /// `X-Forwarded-For`, whose leftmost entries are supplied by the client.
    pub forwarded_for: Option<String>,
}

/// Returns the client address given the directly connected `peer` and its proxy headers.
///
/// - A peer outside `trusted` is the client: whatever it claims in headers is ignored.
/// - Behind a trusted peer, `CF-Connecting-IP` decides: a private client is accepted, and an
///   unusable value yields the peer. Internal addresses claimed by any other header are skipped.
/// - `X-Forwarded-For` is read right to left up to the first address that is not a trusted proxy.
pub(crate) fn resolve_client_ip(
    peer: Option<IpAddr>,
    headers: &ProxyHeaders,
    trusted: &[IpNet],
) -> Option<IpAddr> {
    let is_trusted = |ip: IpAddr| trusted.iter().any(|net| net.contains(&ip));

    if let Some(peer) = peer {
        if !is_trusted(peer) {
            return Some(peer);
        }
        if let Some(raw) = &headers.cf_connecting_ip {
            return Some(parse_cf_connecting_ip(raw).unwrap_or(peer));
        }
    }

    let single: Vec<IpAddr> = headers
        .cf_connecting_ip
        .iter()
        .chain(&headers.single)
        .filter_map(|s| parse_ip_str(s))
        .collect();
    if let Some(ip) = single.iter().find(|ip| !is_internal(**ip)) {
        return Some(*ip);
    }

    let chain: Vec<IpAddr> = headers
        .forwarded_for
        .iter()
        .flat_map(|xff| xff.split(','))
        .filter_map(parse_ip_str)
        .collect();
    if let Some(ip) = chain
        .iter()
        .rev()
        .find(|ip| !is_trusted(**ip) && !is_internal(**ip))
    {
        return Some(*ip);
    }

    peer.or_else(|| single.first().copied())
        .or_else(|| chain.first().copied())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn resolve(peer: Option<&str>, single: &[&str], xff: Option<&str>) -> Option<IpAddr> {
        resolve_client_ip(
            peer.map(ip),
            &ProxyHeaders {
                single: single.iter().map(|s| s.to_string()).collect(),
                forwarded_for: xff.map(ToString::to_string),
                ..Default::default()
            },
            &default_trusted_proxies(),
        )
    }

    fn resolve_cf(peer: &str, cf: &str, xff: Option<&str>) -> Option<IpAddr> {
        resolve_client_ip(
            Some(ip(peer)),
            &ProxyHeaders {
                cf_connecting_ip: Some(cf.into()),
                forwarded_for: xff.map(ToString::to_string),
                ..Default::default()
            },
            &default_trusted_proxies(),
        )
    }

    #[test]
    fn cf_header_from_trusted_proxy_attributes_private_client() {
        assert_eq!(resolve_cf("127.0.0.1", "172.31.46.45", None), Some(ip("172.31.46.45")));
    }

    #[test]
    fn cf_header_from_trusted_proxy_attributes_public_client() {
        assert_eq!(resolve_cf("127.0.0.1", "203.0.113.7", None), Some(ip("203.0.113.7")));
    }

    #[test]
    fn cf_header_from_untrusted_peer_is_ignored() {
        assert_eq!(
            resolve_cf("198.51.100.42", "172.31.46.45", None),
            Some(ip("198.51.100.42"))
        );
    }

    #[test]
    fn unusable_cf_header_from_trusted_proxy_falls_back_to_peer() {
        for cf in [
            "1.2.3.4, 5.6.7.8",
            "not-an-ip",
            "",
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
        ] {
            for xff in [None, Some("203.0.113.7")] {
                assert_eq!(resolve_cf("127.0.0.1", cf, xff), Some(ip("127.0.0.1")), "cf {cf:?}");
            }
        }
    }

    #[test]
    fn untrusted_peer_cannot_forge_its_identity() {
        for claim in ["198.51.100.200", "127.0.0.1", "192.168.1.1", "::ffff:127.0.0.1"] {
            assert_eq!(
                resolve(Some("203.0.113.42"), &[claim], Some(claim)),
                Some(ip("203.0.113.42")),
                "claim {claim}"
            );
        }
    }

    #[test]
    fn trusted_peers_convey_the_real_client() {
        for peer in ["127.0.0.1", "172.18.0.2", "100.64.0.9", "162.158.10.1", "2606:4700::1"] {
            assert_eq!(
                resolve(Some(peer), &["198.51.100.77"], None),
                Some(ip("198.51.100.77")),
                "peer {peer}"
            );
        }
    }

    #[test]
    fn internal_claims_are_skipped_in_favor_of_the_next_header() {
        assert_eq!(
            resolve(Some("172.18.0.2"), &["127.0.0.1", "203.0.113.42"], None),
            Some(ip("203.0.113.42"))
        );
        assert_eq!(
            resolve(Some("172.18.0.2"), &["::ffff:10.0.0.1"], Some("203.0.113.42")),
            Some(ip("203.0.113.42"))
        );
    }

    #[test]
    fn forwarded_for_ignores_entries_prepended_by_the_client() {
        assert_eq!(
            resolve(
                Some("127.0.0.1"),
                &[],
                Some("198.51.100.200, 203.0.113.42, 162.158.10.1")
            ),
            Some(ip("203.0.113.42"))
        );
    }

    #[test]
    fn falls_back_to_peer_or_only_available_claim() {
        assert_eq!(resolve(Some("172.18.0.2"), &[], None), Some(ip("172.18.0.2")));
        assert_eq!(resolve(None, &["198.51.100.77"], None), Some(ip("198.51.100.77")));
        assert_eq!(resolve(None, &["192.168.1.25"], None), Some(ip("192.168.1.25")));
        assert_eq!(resolve(None, &[], None), None);
    }

    #[test]
    fn parses_ports_brackets_and_canonicalizes_mapped_ipv4() {
        assert_eq!(parse_ip_str("203.0.113.9:443"), Some(ip("203.0.113.9")));
        assert_eq!(parse_ip_str("[2001:db8::1]"), Some(ip("2001:db8::1")));
        assert_eq!(parse_ip_str("[2001:db8::1]:443"), Some(ip("2001:db8::1")));
        assert_eq!(parse_ip_str("::ffff:192.168.1.10"), Some(ip("192.168.1.10")));
        assert_eq!(parse_ip_str("not-an-ip"), None);
    }
}
