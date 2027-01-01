//! CMN hub subdomain helpers.
//!
//! Every CMN public key maps deterministically to a DNS-safe lowercase Base32
//! subdomain of the form `"k-<base32-lowercase-nopad>"` (54 characters), derived
//! from `BLAKE3(canonical_key_string)`. This fits within the 63-character DNS label
//! limit (RFC 1035 §2.3.4) and binds both the algorithm identifier and the full
//! public key bytes regardless of key size.

use super::Key;
use crate::error::Result;

/// Compute a DNS-safe cmnhub subdomain from a public key string.
///
/// Output: `"k-<base32-lowercase-nopad(BLAKE3(canonical_key))>"` (54 chars).
///
/// # Examples
/// ```
/// use substrate::crypto::hub::compute_hub_subdomain;
/// use substrate::{MlDsa87Signer, Signer};
///
/// let signer = MlDsa87Signer::from_seed(&[1u8; 32]).unwrap();
/// let sub = compute_hub_subdomain(signer.key()).unwrap();
/// assert!(sub.starts_with("k-"));
/// assert_eq!(sub.len(), 54);
/// assert!(sub.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'));
/// ```
pub fn compute_hub_subdomain(public_key: &str) -> Result<String> {
    let key = Key::parse(public_key)?;
    let digest = blake3::hash(key.as_str().as_bytes());
    let payload = data_encoding::BASE32_NOPAD
        .encode(digest.as_bytes())
        .to_ascii_lowercase();
    Ok(format!("k-{payload}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::crypto::{MlDsa87Signer, Signer};

    #[test]
    fn test_compute_hub_subdomain_mldsa87() {
        let signer = MlDsa87Signer::from_seed(&[42u8; 32]).unwrap();
        let sub = compute_hub_subdomain(signer.key()).unwrap();
        assert!(sub.starts_with("k-"));
        assert_eq!(sub.len(), 54);
        assert!(
            sub.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        );
        assert_eq!(compute_hub_subdomain(signer.key()).unwrap(), sub);
        let other = MlDsa87Signer::from_seed(&[43u8; 32]).unwrap();
        assert_ne!(compute_hub_subdomain(other.key()).unwrap(), sub);
    }

    #[test]
    fn test_compute_hub_subdomain_rejects_invalid_key() {
        assert!(compute_hub_subdomain("not-a-key").is_err());
    }
}
