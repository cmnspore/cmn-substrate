use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::crypto::value::text_value;
use crate::error::{Error, Result, fail};

text_value!(
    /// A lowercase fully qualified domain name with at least two labels.
    Domain
);

impl Domain {
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > 253 {
            fail!(InvalidDomain, "domain exceeds 253 characters");
        }
        let mut labels = 0;
        for label in text.split('.') {
            labels += 1;
            let valid = (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !valid {
                fail!(
                    InvalidDomain,
                    "{text:?} is not a lowercase domain name (label {label:?})"
                );
            }
        }
        if labels < 2 {
            fail!(InvalidDomain, "{text:?} needs at least two labels");
        }
        Ok(Self(text.to_owned()))
    }

    /// The anonymity network this name belongs to, if any.
    pub fn hidden_network(&self) -> Option<super::HiddenNetwork> {
        super::HiddenNetwork::of_host(&self.0)
    }

    /// Where this domain publishes its `cmn.json`.
    pub fn entry_url(&self) -> String {
        let scheme = if self.hidden_network().is_some() {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{self}/.well-known/cmn.json")
    }
}
