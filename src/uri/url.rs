//! Which URLs the HTTP transport may request.

use std::net::IpAddr;

use crate::error::{Result, error, fail};

/// A network whose hosts can only be reached through its own proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HiddenNetwork {
    Onion,
    I2p,
}

impl HiddenNetwork {
    pub fn of_host(host: &str) -> Option<Self> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.ends_with(".onion") {
            Some(Self::Onion)
        } else if host.ends_with(".i2p") {
            Some(Self::I2p)
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Onion => "onion",
            Self::I2p => "i2p",
        }
    }
}

/// Check that a client may request this URL: `https`, or `http` for hosts in
/// `.onion` and `.i2p`; no credentials; and no literal private address.
///
/// The result is the parsed form of the URL. Names that resolve to private
/// addresses are the HTTP client's concern.
pub fn check_transport_url(raw: &str) -> Result<url::Url> {
    let parsed = url::Url::parse(raw).map_err(|e| error!(InvalidUrl, "{raw:?}: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        // The URL is not repeated here, because it holds a credential.
        fail!(InvalidUrl, "URL must not contain a user name or password");
    }
    let hidden = parsed
        .host_str()
        .is_some_and(|host| HiddenNetwork::of_host(host).is_some());
    match parsed.scheme() {
        "https" => {}
        "http" if hidden => {}
        _ => fail!(
            InsecureUrl,
            "{raw:?} must use https (or http for .onion and .i2p hosts)"
        ),
    }
    let address = match parsed.host() {
        None => fail!(InvalidUrl, "{raw:?} has no host"),
        Some(url::Host::Ipv4(address)) => Some(IpAddr::V4(address)),
        Some(url::Host::Ipv6(address)) => Some(IpAddr::V6(address)),
        Some(url::Host::Domain(name)) => {
            let name = name.trim_end_matches('.');
            if !name.contains('.') || name.ends_with(".localhost") {
                fail!(PrivateAddress, "{raw:?} names a local host");
            }
            None
        }
    };
    if address.is_some_and(|address| !is_public_ip(address)) {
        fail!(PrivateAddress, "{raw:?} is a private or reserved address");
    }
    Ok(parsed)
}

/// Whether an address is routable on the public internet.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_documentation()
                && octets[0] != 0
                && !(octets[0] == 100 && (octets[1] & 0xC0) == 64)
                && !(octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                && !(octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                && octets[0] < 240
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            // Addresses that carry an IPv4 address are judged by that address.
            let embedded = |high: u16, low: u16| {
                let [a, b] = high.to_be_bytes();
                let [c, d] = low.to_be_bytes();
                is_public_ip(IpAddr::V4([a, b, c, d].into()))
            };
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return embedded(segments[6], segments[7]);
            }
            if segments[0] == 0x2002 {
                return embedded(segments[1], segments[2]);
            }
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && segments[..6] != [0; 6]
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
                && (segments[0] & 0xfe00) != 0xfc00
                && (segments[0] & 0xffc0) != 0xfe80
                && (segments[0] & 0xffc0) != 0xfec0
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    #[test]
    fn literal_private_addresses_are_refused() {
        for url in [
            "https://127.0.0.1/x",
            "https://10.0.0.1",
            "https://100.64.0.1",
            "https://169.254.169.254/latest",
            "https://203.0.113.10",
            "https://[::1]/",
            "https://[::7f00:1]/",
            "https://[fe80::1]/",
            "https://[fd00::1]/",
            "https://[::ffff:192.168.0.1]/",
            "https://[64:ff9b::a00:1]/",
            "https://[2002:7f00:1::]/",
            "https://localhost/x",
            "https://a.localhost/x",
            "https://intranet/x",
        ] {
            let code = check_transport_url(url).unwrap_err().code();
            assert_eq!(code, ErrorCode::PrivateAddress, "{url}");
        }
        assert!(check_transport_url("https://1.1.1.1/x").is_ok());
        assert!(check_transport_url("https://[2606:4700::1111]/x").is_ok());
    }

    #[test]
    fn credentials_are_not_repeated_in_the_error() {
        let error = check_transport_url("https://user:hunter2@example.com").unwrap_err();
        assert!(!error.to_string().contains("hunter2"));
    }
}
