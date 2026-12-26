//! Directory names derived from opaque metadata.

use agent_first_data::slug::{
    AllowedCharacterSet, DotHandlingPolicy, SlugConfig, SlugNormalization, SlugValidationPolicy,
    slugify, validate_slug,
};

fn segment(value: &str) -> Option<String> {
    let config = SlugConfig {
        replacement_delimiter: '-',
        lowercase_enabled: true,
        max_slug_chars: None,
        max_slug_bytes: None,
        normalization: SlugNormalization::None,
        allowed_character_set: AllowedCharacterSet::UnicodeLettersMarksAndDecimalDigits,
        dot_handling_policy: DotHandlingPolicy::PreserveDotsBetweenDecimalDigits,
        validation_policy: SlugValidationPolicy::LocalPathSegment,
        ..SlugConfig::default()
    };
    // Text with nothing to keep is an error, so the caller tries its next name.
    Some(slugify(value, &config).ok()?.slug.into_string())
}

/// Pick a directory name: from `id`, then `name`, and finally the hash.
pub fn local_dir_name(id: Option<&str>, name: Option<&str>, hash: &str) -> String {
    [id, name]
        .into_iter()
        .flatten()
        .find_map(segment)
        .unwrap_or_else(|| hash.to_owned())
}

/// Whether a value is safe as one path segment, whatever produced it.
pub fn is_safe_local_path_segment(value: &str) -> bool {
    validate_slug(value, SlugValidationPolicy::LocalPathSegment).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn falls_back_from_id_to_name_to_hash() {
        assert_eq!(local_dir_name(Some("My Tool"), None, "b3.x"), "my-tool");
        assert_eq!(local_dir_name(Some("///"), Some("Name"), "b3.x"), "name");
        assert_eq!(local_dir_name(None, Some(".."), "b3.x"), "b3.x");
    }

    #[test]
    fn unsafe_segments_are_recognized() {
        for value in ["", ".", "..", "a/b", "a\\b"] {
            assert!(!is_safe_local_path_segment(value), "{value:?}");
        }
        assert!(is_safe_local_path_segment("cmn-spec"));
    }
}
