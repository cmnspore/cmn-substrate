//! Readable formatting of documents on disk.
//!
//! Formatting is not part of the protocol. Keys that matter most to a reader come
//! first; the others follow in the order they already have.

use serde_json::{Map, Value};

/// Keys of any CMN object, in the order in which to show them. One list serves all
/// objects, because the relative order never conflicts between them.
const KEY_ORDER: &[&str] = &[
    "$schema",
    "cmn",
    "type",
    "relation",
    "uri",
    "path",
    "mode",
    "id",
    "domain",
    "serial",
    "name",
    "version",
    "key",
    "status",
    "history",
    "algorithm",
    "hash",
    "entry",
    "media_type",
    "url",
    "blob_url",
    "path_url",
    "format",
    "endpoints",
    "synopsis",
    "bio",
    "nutrients",
    "intent",
    "license",
    "mutations",
    "target_uri",
    "verdict",
    "notes",
    "size_bytes",
    "updated_at_epoch_ms",
    "tasted_at_epoch_ms",
    "retired_at_epoch_ms",
    "replaced_by",
    "effective_serial",
    "rotation_signature",
    "revoked_at_epoch_ms",
    "reason",
    "with",
    "spores",
    "tastes",
    "bonds",
    "tree",
    "files",
    "core",
    "core_signature",
    "access",
    "replicable",
    "dist",
    "capsule",
    "capsule_signature",
];

/// Format a document for a file: ordered keys, two-space indent, final newline.
pub fn pretty_json(value: &Value) -> String {
    format!("{:#}\n", ordered(value, true))
}

fn ordered(value: &Value, known: bool) -> Value {
    match value {
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| ordered(item, known)).collect())
        }
        Value::Object(fields) if known => {
            let mut result = Map::with_capacity(fields.len());
            for name in KEY_ORDER {
                if let Some(value) = fields.get(*name) {
                    // `with` belongs to the bonded convention, not to CMN.
                    result.insert((*name).to_owned(), ordered(value, *name != "with"));
                }
            }
            for (name, value) in fields {
                if !result.contains_key(name) {
                    result.insert(name.clone(), ordered(value, false));
                }
            }
            Value::Object(result)
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn known_keys_come_first_and_nothing_is_lost() {
        let value = json!({
            "zeta": {"b": 1, "a": 2},
            "core": {"name": "n", "cmn": "v1/spore", "bonds": [{"uri": "u", "with": {"url": 1, "type": 2}, "relation": "follows"}]},
            "$schema": "s",
        });
        let text = pretty_json(&value);
        assert_eq!(
            serde_json::from_str::<Value>(&text).ok().as_ref(),
            Some(&value)
        );
        let order: Vec<&str> = [
            "$schema", "\"cmn\"", "\"name\"", "relation", "\"uri\"", "\"with\"", "\"url\"",
            "\"type\"", "zeta", "\"b\"", "\"a\"",
        ]
        .into();
        let positions: Vec<_> = order.iter().map(|key| text.find(key)).collect();
        assert!(positions.is_sorted(), "{text}");
        assert!(text.ends_with("}\n"));
    }
}
