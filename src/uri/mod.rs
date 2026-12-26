//! CMN URIs (specification chapter 06), domains, and transport URLs.

mod cmn;
mod domain;
mod url;

pub use cmn::{CmnUri, CmnUriKind};
pub use domain::Domain;
pub use url::{HiddenNetwork, check_transport_url, is_public_ip};
