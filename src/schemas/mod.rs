//! Embedded JSON schemas and the one place that decides what a document is.

use std::sync::LazyLock;

use serde_json::Value;

use crate::error::{Result, error};

/// A CMN document type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SchemaType {
    Cmn,
    Mycelium,
    Spore,
    Taste,
    SporeCore,
    Tree,
}

struct Descriptor {
    schema_type: SchemaType,
    /// Significant part of `$schema`: version segment and file name.
    path: &'static str,
    url: &'static str,
    /// Value of the `cmn` field of the signed core (or of the unsigned document).
    core_type: &'static str,
    source: &'static str,
}

macro_rules! descriptor {
    ($type:ident, $file:literal, $core_type:literal) => {
        Descriptor {
            schema_type: SchemaType::$type,
            path: concat!("v1/", $file),
            url: concat!("https://cmn.dev/schemas/v1/", $file),
            core_type: $core_type,
            source: include_str!($file),
        }
    };
}

static DESCRIPTORS: [Descriptor; 6] = [
    descriptor!(Cmn, "cmn.json", "v1/domain"),
    descriptor!(Mycelium, "mycelium.json", "v1/mycelium"),
    descriptor!(Spore, "spore.json", "v1/spore"),
    descriptor!(Taste, "taste.json", "v1/taste"),
    descriptor!(SporeCore, "spore-core.json", "v1/spore-core"),
    descriptor!(Tree, "tree.json", "v1/tree"),
];

static VALIDATORS: LazyLock<[Result<jsonschema::Validator>; 6]> = LazyLock::new(|| {
    DESCRIPTORS.each_ref().map(|descriptor| {
        let schema: Value = serde_json::from_str(descriptor.source)
            .map_err(|e| error!(SchemaInvalid, "embedded {}: {e}", descriptor.path))?;
        jsonschema::validator_for(&schema)
            .map_err(|e| error!(SchemaInvalid, "embedded {}: {e}", descriptor.path))
    })
});

impl SchemaType {
    pub const ALL: [Self; 6] = [
        Self::Cmn,
        Self::Mycelium,
        Self::Spore,
        Self::Taste,
        Self::SporeCore,
        Self::Tree,
    ];

    const fn index(self) -> usize {
        match self {
            Self::Cmn => 0,
            Self::Mycelium => 1,
            Self::Spore => 2,
            Self::Taste => 3,
            Self::SporeCore => 4,
            Self::Tree => 5,
        }
    }

    /// The `$schema` value that publishers write.
    pub fn url(self) -> &'static str {
        DESCRIPTORS[self.index()].url
    }

    /// The `cmn` value of this type, e.g. `v1/spore`.
    pub fn core_type(self) -> &'static str {
        DESCRIPTORS[self.index()].core_type
    }

    /// The embedded JSON schema.
    pub fn source(self) -> &'static str {
        DESCRIPTORS[self.index()].source
    }

    /// Determine the type of a document from `$schema`. The host is not significant.
    pub fn of(document: &Value) -> Result<Self> {
        let url = document
            .get("$schema")
            .and_then(Value::as_str)
            .ok_or_else(|| error!(SchemaUnknown, "document has no $schema"))?;
        DESCRIPTORS
            .iter()
            .find(|descriptor| {
                url.strip_suffix(descriptor.path)
                    .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('/'))
            })
            .map(|descriptor| descriptor.schema_type)
            .ok_or_else(|| error!(SchemaUnknown, "{url:?} is not a known CMN schema"))
    }

    /// Validate a document that has to be of this type.
    pub fn validate(self, document: &Value) -> Result<()> {
        let actual = Self::of(document)?;
        if actual != self {
            return Err(error!(
                SchemaInvalid,
                "expected a {} document, got {}",
                self.core_type(),
                actual.core_type()
            ));
        }
        let validator = VALIDATORS[self.index()].as_ref().map_err(Clone::clone)?;
        let problems: Vec<String> = validator
            .iter_errors(document)
            .map(|e| match e.instance_path().to_string() {
                path if path.is_empty() => e.to_string(),
                path => format!("{e} at {path}"),
            })
            .collect();
        if problems.is_empty() {
            Ok(())
        } else {
            Err(error!(SchemaInvalid, "{}", problems.join("; ")))
        }
    }
}

/// Determine the type of a document and validate it.
pub fn validate(document: &Value) -> Result<SchemaType> {
    let schema_type = SchemaType::of(document)?;
    schema_type.validate(document)?;
    Ok(schema_type)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::ErrorCode;
    use serde_json::json;

    #[test]
    fn embedded_schemas_compile_and_agree_with_the_descriptors() {
        for schema_type in SchemaType::ALL {
            assert_eq!(
                DESCRIPTORS[schema_type.index()].schema_type,
                schema_type,
                "descriptor order"
            );
            assert!(VALIDATORS[schema_type.index()].is_ok(), "{schema_type:?}");
            let schema: Value = serde_json::from_str(schema_type.source()).unwrap();
            assert_eq!(schema["$id"], schema_type.url());
        }
    }

    #[test]
    fn the_schema_host_is_not_significant() {
        for (url, expected) in [
            (
                "https://cmn.dev/schemas/v1/spore.json",
                Some(SchemaType::Spore),
            ),
            (
                "https://mirror.example/x/v1/spore.json",
                Some(SchemaType::Spore),
            ),
            ("v1/spore-core.json", Some(SchemaType::SporeCore)),
            ("https://cmn.dev/schemas/v2/spore.json", None),
            ("https://cmn.dev/schemas/xv1/spore.json", None),
            ("https://cmn.dev/schemas/spore.json", None),
        ] {
            assert_eq!(
                SchemaType::of(&json!({"$schema": url})).ok(),
                expected,
                "{url}"
            );
        }
        assert_eq!(
            SchemaType::of(&json!({"capsule": {}})).unwrap_err().code(),
            ErrorCode::SchemaUnknown
        );
    }
}
