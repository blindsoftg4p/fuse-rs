//! Client address resolution, including the `trust proxy` setting.

use std::net::{IpAddr, SocketAddr};

use axum::http::{HeaderMap, Uri};

use crate::config::{Config, TrustProxy};

#[derive(Clone, Debug)]
pub struct ClientIp {
    /// Proxy-aware key for credential attempts (claim codes, passwords, logins).
    pub requester: String,
    /// Key for anonymous abuse limits. Only honours `X-Forwarded-For` when the
    /// direct peer itself is named as a trusted proxy, so a spoofed header cannot
    /// reset an upload or account-creation limit.
    pub anonymous: String,
}

pub fn resolve_client_ip(config: &Config, headers: &HeaderMap, peer: Option<SocketAddr>) -> ClientIp {
    let peer_ip = peer.map(|addr| addr.ip());
    let peer_key = peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string());

    // A header the direct peer was not trusted to write is ignored, so a client
    // that reaches the listener directly cannot pick its own limiter bucket.
    let forwarded = forwarded_for(headers).filter(|_| forwarded_trusted(&config.trust_proxy, peer_ip));

    let requester = forwarded.clone().unwrap_or_else(|| peer_key.clone());

    // The anonymous abuse limiters never honour a hop count or `true`: they key
    // on the socket address unless a named rule matched the peer, so a spoofed
    // header cannot reset an upload or account-creation limit.
    let anonymous = match &config.trust_proxy {
        TrustProxy::Named(_) => forwarded.unwrap_or(peer_key),
        _ => peer_key,
    };

    ClientIp { requester, anonymous }
}

/// Whether the direct peer is trusted to set `X-Forwarded-For`. `true` and hop
/// counts trust the hop distance (`proxy-addr` semantics); a named rule trusts
/// only the address or range it names.
fn forwarded_trusted(trust: &TrustProxy, peer_ip: Option<IpAddr>) -> bool {
    match trust {
        TrustProxy::None => false,
        TrustProxy::Any => true,
        TrustProxy::Hop(hops) => *hops >= 1,
        TrustProxy::Named(names) => match peer_ip {
            Some(ip) => names.iter().any(|rule| peer_matches(ip, rule)),
            None => false,
        },
    }
}

fn forwarded_for(headers: &HeaderMap) -> Option<String> {
    let value = headers.get("x-forwarded-for")?.to_str().ok()?;
    let first = value.split(',').next()?.trim();
    if first.is_empty() {
        None
    } else {
        // Strip an optional port from "1.2.3.4:5678".
        match first.parse::<SocketAddr>() {
            Ok(addr) => Some(addr.ip().to_string()),
            Err(_) => Some(first.to_string()),
        }
    }
}

/// Matches one `trust proxy` entry: a keyword, an exact address or a CIDR range.
fn peer_matches(peer: IpAddr, rule: &str) -> bool {
    let rule = rule.trim().to_ascii_lowercase();
    match rule.as_str() {
        "loopback" => peer.is_loopback(),
        "linklocal" => match peer {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        },
        "uniquelocal" => match peer {
            IpAddr::V4(v4) => v4.is_private(),
            IpAddr::V6(v6) => v6.is_unique_local(),
        },
        _ => {
            if let Some((network, prefix)) = rule.split_once('/') {
                match (network.parse::<IpAddr>(), prefix.parse::<u8>()) {
                    (Ok(network), Ok(prefix)) => cidr_contains(network, prefix, peer),
                    _ => false,
                }
            } else {
                rule.parse::<IpAddr>().map(|addr| addr == peer).unwrap_or(false)
            }
        }
    }
}

fn cidr_contains(network: IpAddr, prefix: u8, peer: IpAddr) -> bool {
    match (network, peer) {
        (IpAddr::V4(network), IpAddr::V4(peer)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(network) & mask) == (u32::from(peer) & mask)
        }
        (IpAddr::V6(network), IpAddr::V6(peer)) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(network) & mask) == (u128::from(peer) & mask)
        }
        _ => false,
    }
}

/// Strips `FUSE_BASE_PATH` from the request URI so routes match at the root,
/// whether the reverse proxy forwards the prefix or removes it.
pub fn strip_base_path(uri: &Uri, base_path: &str) -> Option<Uri> {
    if base_path.is_empty() {
        return None;
    }
    let path = uri.path();
    if path != base_path && !path.starts_with(&format!("{base_path}/")) {
        return None;
    }

    let remainder = &path[base_path.len()..];
    let mut new_path = if remainder.is_empty() { "/" } else { remainder };
    if !new_path.starts_with('/') {
        new_path = "/";
    }
    let target = match uri.query() {
        Some(query) => format!("{new_path}?{query}"),
        None => new_path.to_string(),
    };

    let mut parts = uri.clone().into_parts();
    parts.path_and_query = target.parse().ok();
    Uri::from_parts(parts).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching() {
        assert!(cidr_contains(
            "10.0.0.0".parse().unwrap(),
            8,
            "10.2.3.4".parse().unwrap()
        ));
        assert!(!cidr_contains(
            "10.0.0.0".parse().unwrap(),
            8,
            "11.2.3.4".parse().unwrap()
        ));
    }

    #[test]
    fn keywords() {
        assert!(peer_matches("127.0.0.1".parse().unwrap(), "loopback"));
        assert!(!peer_matches("10.0.0.1".parse().unwrap(), "loopback"));
    }

    #[test]
    fn forwarded_header_needs_a_trusted_peer() {
        let named = TrustProxy::Named(vec!["loopback".to_string()]);
        let lan: IpAddr = "192.168.1.7".parse().unwrap();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();

        assert!(forwarded_trusted(&named, Some(loopback)));
        assert!(!forwarded_trusted(&named, Some(lan)));
        assert!(!forwarded_trusted(&named, None));

        assert!(!forwarded_trusted(&TrustProxy::None, Some(loopback)));
        assert!(forwarded_trusted(&TrustProxy::Any, Some(lan)));
        assert!(forwarded_trusted(&TrustProxy::Hop(1), Some(lan)));
        assert!(!forwarded_trusted(&TrustProxy::Hop(0), Some(lan)));
    }

    #[test]
    fn base_path_stripping() {
        let uri: Uri = "/fuse/app.js?v=1".parse().unwrap();
        let stripped = strip_base_path(&uri, "/fuse").unwrap();
        assert_eq!(stripped.path(), "/app.js");
        assert_eq!(stripped.query(), Some("v=1"));

        let root: Uri = "/fuse".parse().unwrap();
        assert_eq!(strip_base_path(&root, "/fuse").unwrap().path(), "/");

        let unrelated: Uri = "/other".parse().unwrap();
        assert!(strip_base_path(&unrelated, "/fuse").is_none());
    }
}
