//! Strict JSON input and canonical JSON output.
//!
//! Signed documents are verified in the form in which they were received, so
//! input is parsed to [`Value`] once, and that value is what is canonicalized.

use std::cell::Cell;
use std::fmt;
use std::ops::Range;

use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserializer, Serialize};
use serde_json::{Map, Number, Value};

use crate::error::{Error, ErrorCode, Result, error};

/// Largest integer that every JSON implementation represents exactly.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Parse JSON, rejecting duplicate object keys and unsafe integers.
pub fn parse_json(bytes: &[u8]) -> Result<Value> {
    let violation = Cell::new(None);
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = Strict {
        violation: &violation,
        input: bytes.as_ptr_range(),
    }
    .deserialize(&mut deserializer)
    .and_then(|value| deserializer.end().map(|()| value));
    value.map_err(|e| {
        Error::new(
            violation.get().unwrap_or(ErrorCode::InvalidJson),
            e.to_string(),
        )
    })
}

/// Canonical JSON (RFC 8785) of any serializable value.
pub fn canonical_json<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    serde_jcs::to_string(value)
        .map_err(|e| error!(InvalidJson, "cannot canonicalize JSON value: {e}"))
}

#[derive(Clone)]
struct Strict<'a> {
    violation: &'a Cell<Option<ErrorCode>>,
    input: Range<*const u8>,
}

/// With its `arbitrary_precision` feature, which any dependency can turn on,
/// `serde_json` presents a decimal number as an object with this one key.
const NUMBER_TOKEN: &str = "$serde_json::private::Number";

enum ObjectKey {
    Text(String),
    /// [`NUMBER_TOKEN`] from the library itself and not from the input.
    Number,
}

struct KeySeed(Range<*const u8>);

impl<'de> DeserializeSeed<'de> for KeySeed {
    type Value = ObjectKey;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<ObjectKey, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for KeySeed {
    type Value = ObjectKey;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object key")
    }

    fn visit_str<E>(self, key: &str) -> Result<ObjectKey, E> {
        Ok(ObjectKey::Text(key.to_owned()))
    }

    fn visit_borrowed_str<E>(self, key: &'de str) -> Result<ObjectKey, E> {
        if key == NUMBER_TOKEN && !self.0.contains(&key.as_ptr()) {
            Ok(ObjectKey::Number)
        } else {
            Ok(ObjectKey::Text(key.to_owned()))
        }
    }
}

impl Strict<'_> {
    fn reject<E: serde::de::Error>(&self, code: ErrorCode, message: String) -> E {
        self.violation.set(Some(code));
        E::custom(message)
    }
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Value, E> {
        if value.unsigned_abs() > MAX_SAFE_INTEGER {
            return Err(self.reject(
                ErrorCode::IntegerOutOfRange,
                format!("integer {value} is outside the safe range"),
            ));
        }
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Value, E> {
        if value > MAX_SAFE_INTEGER {
            return Err(self.reject(
                ErrorCode::IntegerOutOfRange,
                format!("integer {value} is outside the safe range"),
            ));
        }
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Value, E> {
        if value.fract() == 0.0 && value.abs() > MAX_SAFE_INTEGER as f64 {
            return Err(self.reject(
                ErrorCode::IntegerOutOfRange,
                format!("integer {value:e} is outside the safe range"),
            ));
        }
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number is not finite"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self.clone())? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key_seed(KeySeed(self.input.clone()))? {
            let key = match key {
                ObjectKey::Text(key) => key,
                ObjectKey::Number => {
                    let number: f64 = map
                        .next_value::<String>()?
                        .parse()
                        .map_err(serde::de::Error::custom)?;
                    return self.visit_f64(number);
                }
            };
            // Reading this key back would turn the object into a number.
            if key == NUMBER_TOKEN {
                return Err(serde::de::Error::custom("reserved object key"));
            }
            if object.contains_key(&key) {
                return Err(self.reject(
                    ErrorCode::DuplicateJsonKey,
                    format!("duplicate object key {key:?}"),
                ));
            }
            let value = map.next_value_seed(self.clone())?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn code(text: &str) -> ErrorCode {
        parse_json(text.as_bytes()).unwrap_err().code()
    }

    #[test]
    fn rejects_what_implementations_read_differently() {
        assert_eq!(code(r#"{"a":{"k":1,"k":1}}"#), ErrorCode::DuplicateJsonKey);
        assert_eq!(code(r#"[{"k":1,"\u006b":1}]"#), ErrorCode::DuplicateJsonKey);
        assert_eq!(code("[9007199254740992]"), ErrorCode::IntegerOutOfRange);
        assert_eq!(code("[-9007199254740992]"), ErrorCode::IntegerOutOfRange);
        assert_eq!(code("[1e300]"), ErrorCode::IntegerOutOfRange);
        assert_eq!(
            code("[100000000000000000000000]"),
            ErrorCode::IntegerOutOfRange
        );
        assert_eq!(code("{} {}"), ErrorCode::InvalidJson);
        assert_eq!(code("{"), ErrorCode::InvalidJson);
    }

    #[test]
    fn keeps_every_field_in_order() {
        let text = r#"{"z":[],"a":{"n":null,"f":1.5,"i":-9007199254740991,"m":9007199254740991}}"#;
        assert_eq!(parse_json(text.as_bytes()).unwrap().to_string(), text);
    }

    #[test]
    fn decimals_have_one_canonical_form() {
        let value = parse_json(b"[1.50,0.0000001,1e-7,-0.5e1,2.0]").unwrap();
        assert_eq!(canonical_json(&value).unwrap(), "[1.5,1e-7,1e-7,-5,2]");
    }

    #[test]
    fn an_object_cannot_pose_as_a_number() {
        for text in [
            r#"{"$serde_json::private::Number":"1"}"#,
            r#"{"\u0024serde_json::private::Number":"1"}"#,
        ] {
            assert_eq!(code(text), ErrorCode::InvalidJson, "{text}");
        }
    }

    #[test]
    fn the_same_key_in_different_objects_is_fine() {
        assert!(parse_json(br#"{"a":{"k":1},"b":[{"k":1},{"k":2}]}"#).is_ok());
    }
}
