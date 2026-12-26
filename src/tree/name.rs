//! Names that mean the same on every platform (specification 03 §4.6.3).

use unicase::UniCase;
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_public_assigned;

use crate::error::{Result, fail};

/// The Unicode version that the tree hash is defined with.
pub const UNICODE_VERSION: (u8, u8, u8) = (18, 0, 0);

// A dependency with other tables would compute other hashes.
const _: () = {
    let actual = unicode_normalization::UNICODE_VERSION;
    assert!(
        actual.0 == UNICODE_VERSION.0
            && actual.1 == UNICODE_VERSION.1
            && actual.2 == UNICODE_VERSION.2,
        "unicode-normalization does not implement the Unicode version of tree_blake3_nfc"
    );
};

/// Check one path segment and return its NFC form.
pub(super) fn normalize_name(name: &str) -> Result<String> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        fail!(FilenameInvalid, "{name:?} is not a valid file name");
    }
    if let Some(c) = name.chars().find(|c| !is_public_assigned(*c)) {
        fail!(
            FilenameUnassigned,
            "{name:?} contains U+{:04X}, which Unicode 18.0 does not assign",
            u32::from(c)
        );
    }
    Ok(name.nfc().collect())
}

/// The key under which names that collapse on common filesystems are equal:
/// `NFD(full_case_fold(NFD(name)))`.
pub(super) fn portable_key(name: &str) -> String {
    let decomposed: String = name.nfd().collect();
    UniCase::unicode(decomposed.as_str())
        .to_folded_case()
        .nfd()
        .collect()
}
