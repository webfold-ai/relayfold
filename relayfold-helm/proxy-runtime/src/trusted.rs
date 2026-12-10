//! Which peers may set `X-Forwarded-For` themselves.
//!
//! The proxy always writes `X-Forwarded-For` from the socket peer and never passes a client's
//! value through - except when the peer itself is a proxy the operator trusts, in which case
//! the chain it sent is kept and the peer appended (the normal multi-proxy shape). The set is
//! configured with `TRUSTED_PROXIES` (`10.0.0.0/8,192.168.1.5`); empty - the default - trusts
//! nobody.

use std::net::IpAddr;

/// The networks whose direct peer is believed when it sets `X-Forwarded-For` itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    nets: Vec<(IpAddr, u8)>,
}

impl TrustedProxies {
    /// Parse a comma-separated list of `ip` or `ip/prefix` entries. An empty string is the
    /// default (trust nobody); a malformed entry is an error, never silently ignored.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut nets = Vec::new();
        for entry in spec.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (addr, prefix) = match entry.split_once('/') {
                Some((addr, prefix)) => (addr, Some(prefix)),
                None => (entry, None),
            };
            let ip: IpAddr = addr
                .parse()
                .map_err(|_| format!("'{addr}' is not an IP address"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let prefix = match prefix {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_| format!("'{p}' is not a prefix length"))?,
                None => max,
            };
            if prefix > max {
                return Err(format!("prefix /{prefix} is longer than /{max} for {ip}"));
            }
            nets.push((ip, prefix));
        }
        Ok(TrustedProxies { nets })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    /// Whether `ip` is inside one of the configured networks.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|&(net, prefix)| match (net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let (net, ip) = (u32::from(net), u32::from(ip));
                prefix == 0 || (net >> (32 - prefix)) == (ip >> (32 - prefix))
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let (net, ip) = (u128::from(net), u128::from(ip));
                prefix == 0 || (net >> (128 - prefix)) == (ip >> (128 - prefix))
            }
            _ => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::TrustedProxies;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn empty_trusts_nobody() {
        let t = TrustedProxies::default();
        assert!(t.is_empty());
        assert!(!t.contains(ip("127.0.0.1")));
    }

    #[test]
    fn a_bare_address_is_one_host() {
        let t = TrustedProxies::parse("192.168.1.5").unwrap();
        assert!(t.contains(ip("192.168.1.5")));
        assert!(!t.contains(ip("192.168.1.6")));
    }

    #[test]
    fn prefixes_match_inside_the_network_only() {
        let t = TrustedProxies::parse("10.0.0.0/8, 2001:db8::/32").unwrap();
        assert!(t.contains(ip("10.255.255.255")));
        assert!(!t.contains(ip("11.0.0.1")));
        assert!(t.contains(ip("2001:db8::1")));
        assert!(!t.contains(ip("2001:db9::1")));
        assert!(!t.contains(ip("::ffff:10.0.0.1")));
    }

    #[test]
    fn malformed_entries_are_errors_not_silence() {
        assert!(TrustedProxies::parse("not-an-ip").is_err());
        assert!(TrustedProxies::parse("10.0.0.0/33").is_err());
    }
}
