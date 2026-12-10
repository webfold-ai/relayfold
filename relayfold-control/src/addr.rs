//! Where the control plane is willing to send a config push.
//!
//! A registered instance supplies its own `addr`, and an admin's config push makes the control
//! plane POST to `{addr}/relayfold-control/config`. Left unchecked that is server-side request
//! forgery: an enrolled principal registers `http://169.254.169.254` (or an admin port on
//! localhost) and an admin action becomes the request. The policy is applied at two points:
//!
//! * **accept time** ([`ControlPlane::register`](crate::plane::ControlPlane::register)): the
//!   address must be an absolute `http(s)` URL with no userinfo, query or fragment, and an
//!   IP-literal host (or a known-local name) must be allowed. A base path is allowed (an instance
//!   mounted under a prefix), and it never affects which host is contacted. This is a pure
//!   check - the control plane is deterministic and does no I/O in its critical section, so it
//!   cannot resolve a name here;
//! * **connect time** ([`AppState::push_config`](crate::app::AppState::push_config)): the host is
//!   resolved and EVERY address it resolves to must be allowed. This is the check that binds:
//!   the registry is durable, so it can hold addresses written before this policy existed, and a
//!   name can resolve differently than it did at registration.
//!
//! With no configured networks ([`AddrPolicy::default`]) the policy refuses loopback,
//! link-local, unspecified, multicast, broadcast and the reserved `0/8` and `240/4` blocks, and
//! allows everything else - a proxy fleet on RFC 1918 addresses works out of the box, while the
//! metadata service and localhost do not. With an explicit network list it allows exactly those
//! networks and nothing else; that is the configuration a deployment should use
//! (`RELAYFOLD_ALLOWED_INSTANCE_NETWORKS`).
//!
//! Known limit: the connect-time check resolves, and the HTTP client then resolves again, so a
//! name whose answer changes between the two (DNS rebinding) is not fully closed. Deliveries do
//! not follow redirects, which closes the other obvious way around the check.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The schemes a delivery may use. The control plane speaks plain HTTP to instances today; HTTPS
/// is the same origin shape and is allowed for a deployment that terminates TLS at the instance.
const ALLOWED_SCHEMES: [&str; 2] = ["http", "https"];

/// One CIDR network, or a single address when the prefix is the full width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// `None` when `prefix` is wider than the address family.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<IpNet> {
        let bits = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= bits).then_some(IpNet { addr, prefix })
    }

    /// `10.0.0.0/8`, `127.0.0.1` (a /32), `::1/128`. A malformed entry is `None`.
    pub fn parse(s: &str) -> Option<IpNet> {
        let s = s.trim();
        let (host, prefix) = match s.split_once('/') {
            Some((host, prefix)) => (host, Some(prefix.parse::<u8>().ok()?)),
            None => (s, None),
        };
        let addr: IpAddr = host.parse().ok()?;
        let full = if addr.is_ipv4() { 32 } else { 128 };
        IpNet::new(addr, prefix.unwrap_or(full))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = v4_mask(self.prefix);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = v6_mask(self.prefix);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    }
}

/// A parsed instance address: scheme, host (no brackets), port, and an optional base path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

impl Target {
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The base path, without a trailing slash (`""` for a bare origin).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The origin as a URL prefix, with an IPv6 host bracketed again and the port always stated.
    pub fn origin(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{}://{}:{}", self.scheme, host, self.port)
    }

    fn literal(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }
}

/// Why an instance address was refused. `as_str` is the text a caller gets: it never includes
/// the caller-supplied address, because it can end up in a log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrError {
    /// Not `scheme://host[:port][/path]`, or it carries userinfo, a query or a fragment.
    Malformed,
    /// Not http or https.
    Scheme,
    /// A host name that is local by construction, or a host that does not parse.
    Host,
    /// An address (literal or resolved) outside what the policy allows.
    Network,
}

impl AddrError {
    pub fn as_str(self) -> &'static str {
        match self {
            AddrError::Malformed => {
                "instance addr must be an absolute http(s) URL (no userinfo, query or fragment)"
            }
            AddrError::Scheme => "instance addr scheme must be http or https",
            AddrError::Host => "instance addr host is not an allowed target",
            AddrError::Network => "instance addr is on a network the control plane may not contact",
        }
    }
}

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for AddrError {}

/// The networks an instance address may resolve into.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddrPolicy {
    allowed_networks: Vec<IpNet>,
}

impl AddrPolicy {
    /// The shipped default: private and public addresses, never loopback or link-local.
    pub fn new() -> AddrPolicy {
        AddrPolicy::default()
    }

    /// An explicit allowlist: exactly these networks, nothing else.
    pub fn from_networks(nets: impl IntoIterator<Item = IpNet>) -> AddrPolicy {
        AddrPolicy {
            allowed_networks: nets.into_iter().collect(),
        }
    }

    /// Add one network to the allowlist (switching the policy from the default classification to
    /// an explicit allowlist on the first entry).
    pub fn allow(mut self, net: IpNet) -> AddrPolicy {
        self.allowed_networks.push(net);
        self
    }

    pub fn allowed_networks(&self) -> &[IpNet] {
        &self.allowed_networks
    }

    /// Is one address an allowed delivery target?
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        if !self.allowed_networks.is_empty() {
            return self.allowed_networks.iter().any(|net| net.contains(ip));
        }
        match ip {
            IpAddr::V4(ip) => {
                !(ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.octets()[0] == 0
                    || ip.octets()[0] >= 240)
            }
            IpAddr::V6(ip) => {
                !(ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || is_v6_link_local(ip))
            }
        }
    }

    /// Parse and statically check an address (no DNS).
    pub fn check_static(&self, addr: &str) -> Result<Target, AddrError> {
        let target = parse_target(addr)?;
        if let Some(ip) = target.literal() {
            if !self.is_allowed(ip) {
                return Err(AddrError::Network);
            }
        } else if is_local_name(&target.host) {
            return Err(AddrError::Host);
        }
        Ok(target)
    }

    /// The connect-time check: every resolved address must be allowed. An empty resolution is a
    /// refusal (nothing to connect to that was approved).
    pub fn check_resolved(
        &self,
        _target: &Target,
        addrs: impl IntoIterator<Item = IpAddr>,
    ) -> Result<(), AddrError> {
        let mut any = false;
        for ip in addrs {
            any = true;
            if !self.is_allowed(ip) {
                return Err(AddrError::Network);
            }
        }
        if any {
            Ok(())
        } else {
            Err(AddrError::Host)
        }
    }
}

fn parse_target(addr: &str) -> Result<Target, AddrError> {
    let (scheme, rest) = addr.split_once("://").ok_or(AddrError::Malformed)?;
    let scheme = scheme.to_ascii_lowercase();
    if !ALLOWED_SCHEMES.contains(&scheme.as_str()) {
        return Err(AddrError::Scheme);
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    if tail.contains('?') || tail.contains('#') {
        return Err(AddrError::Malformed);
    }
    if tail
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(AddrError::Malformed);
    }
    let path = tail.trim_end_matches('/').to_string();
    if authority.is_empty() || authority.contains('@') {
        return Err(AddrError::Malformed);
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or(AddrError::Malformed)?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(AddrError::Malformed)?),
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '\\')
    {
        return Err(AddrError::Host);
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = match port {
        Some(text) => {
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AddrError::Malformed);
            }
            let port: u16 = text.parse().map_err(|_| AddrError::Malformed)?;
            if port == 0 {
                return Err(AddrError::Malformed);
            }
            port
        }
        None => default_port,
    };
    // A host that is not an IP literal must be a plain DNS name; an unbracketed IPv6 literal is
    // malformed (its colons would have been read as a port above).
    if host.parse::<IpAddr>().is_err() {
        let valid = host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
            && !host.starts_with('.')
            && !host.ends_with('.')
            && !host.contains("..");
        if !valid {
            return Err(AddrError::Host);
        }
    }
    Ok(Target {
        scheme,
        host: host.to_string(),
        port,
        path,
    })
}

/// Names that are local by definition; refused before any resolution happens.
fn is_local_name(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "localhost.localdomain"
        || host == "ip6-localhost"
        || host == "ip6-loopback"
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localdomain")
        || host == "metadata"
}

fn is_v6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// An IPv4 address embedded in an IPv6 one, mapped (`::ffff:a.b.c.d`) or compatible
/// (`::a.b.c.d`), read as the IPv4 address it reaches. `::` and `::1` are excluded: they are the
/// unspecified and loopback addresses in their own right.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = ip.octets();
    let first_five_zero = o[..10].iter().all(|b| *b == 0);
    if !first_five_zero {
        return None;
    }
    let last = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    match (o[10], o[11]) {
        (0xff, 0xff) => Some(last), // ::ffff:a.b.c.d (mapped)
        // ::a.b.c.d (compatible), except :: and ::1, which are their own addresses
        (0, 0) if u32::from(last) > 1 => Some(last),
        _ => None,
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ipnet_parses_and_contains() {
        let net = IpNet::parse("10.0.0.0/8").unwrap();
        assert!(net.contains(ip("10.1.2.3")));
        assert!(!net.contains(ip("11.1.2.3")));
        let one = IpNet::parse("127.0.0.1").unwrap();
        assert!(one.contains(ip("127.0.0.1")));
        assert!(!one.contains(ip("127.0.0.2")));
        let v6 = IpNet::parse("::1/128").unwrap();
        assert!(v6.contains(ip("::1")));
        assert!(IpNet::parse("not-a-network").is_none());
        assert!(IpNet::parse("10.0.0.0/33").is_none());
        // A mapped address is judged as the IPv4 address it reaches.
        assert!(IpNet::parse("127.0.0.0/8")
            .unwrap()
            .contains(ip("::ffff:127.0.0.1")));
    }

    #[test]
    fn the_default_policy_refuses_loopback_link_local_and_special_ranges() {
        let p = AddrPolicy::new();
        for refused in [
            "127.0.0.1",
            "127.1.2.3",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
        ] {
            assert!(!p.is_allowed(ip(refused)), "{refused} must be refused");
        }
        for allowed in [
            "10.1.2.3",
            "192.168.1.10",
            "172.16.0.1",
            "93.184.216.34",
            "fd00::1",
        ] {
            assert!(p.is_allowed(ip(allowed)), "{allowed} must be allowed");
        }
    }

    #[test]
    fn an_explicit_allowlist_allows_exactly_its_networks() {
        let p = AddrPolicy::from_networks([IpNet::parse("127.0.0.0/8").unwrap()]);
        assert!(p.is_allowed(ip("127.0.0.1")));
        assert!(!p.is_allowed(ip("10.0.0.1")));
        assert!(!p.is_allowed(ip("93.184.216.34")));
    }

    #[test]
    fn static_checks_cover_scheme_shape_and_literal_hosts() {
        let p = AddrPolicy::new();
        assert!(p.check_static("http://10.0.0.5:9001").is_ok());
        assert!(p.check_static("https://example.com").is_ok());
        assert_eq!(p.check_static("file:///etc/passwd"), Err(AddrError::Scheme));
        assert_eq!(
            p.check_static("http://127.0.0.1:1"),
            Err(AddrError::Network)
        );
        assert_eq!(p.check_static("http://[::1]:1"), Err(AddrError::Network));
        assert_eq!(
            p.check_static("http://169.254.169.254"),
            Err(AddrError::Network)
        );
        assert_eq!(
            p.check_static("http://localhost:8080"),
            Err(AddrError::Host)
        );
        assert_eq!(
            p.check_static("http://user:pw@10.0.0.5:1"),
            Err(AddrError::Malformed)
        );
        assert!(p.check_static("http://10.0.0.5:1/base").is_ok());
        assert_eq!(
            p.check_static("http://10.0.0.5:1?q"),
            Err(AddrError::Malformed)
        );
        assert_eq!(
            p.check_static("http://10.0.0.5:1#f"),
            Err(AddrError::Malformed)
        );
        assert_eq!(p.check_static("10.0.0.5:1"), Err(AddrError::Malformed));
        assert_eq!(
            p.check_static("http://10.0.0.5:0"),
            Err(AddrError::Malformed)
        );
        assert_eq!(
            p.check_static("http://10.0.0.5:notaport"),
            Err(AddrError::Malformed)
        );
    }

    #[test]
    fn a_trailing_slash_is_the_same_origin() {
        let p = AddrPolicy::new();
        let t = p.check_static("http://10.0.0.5:9001/").unwrap();
        assert_eq!(t.origin(), "http://10.0.0.5:9001");
        assert_eq!(t.path(), "");
        let t = p.check_static("http://10.0.0.5:9001/base/").unwrap();
        assert_eq!(t.path(), "/base");
    }

    #[test]
    fn connect_time_checks_every_resolved_address() {
        let p = AddrPolicy::new();
        let t = p.check_static("http://proxy.example:9001").unwrap();
        assert!(p
            .check_resolved(&t, [ip("10.0.0.5"), ip("10.0.0.6")])
            .is_ok());
        // One disallowed answer poisons the whole resolution: the client may pick any of them.
        assert_eq!(
            p.check_resolved(&t, [ip("10.0.0.5"), ip("127.0.0.1")]),
            Err(AddrError::Network)
        );
        assert_eq!(p.check_resolved(&t, []), Err(AddrError::Host));
    }

    #[test]
    fn the_error_text_never_contains_the_address() {
        let p = AddrPolicy::new();
        let addr = "http://127.0.0.1:9999/secret";
        let err = p.check_static(addr).unwrap_err();
        assert!(!err.as_str().contains("127.0.0.1"));
        assert!(!err.as_str().contains("secret"));
    }
}
