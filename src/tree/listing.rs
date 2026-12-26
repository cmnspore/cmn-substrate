//! The listing that a `tree` endpoint serves (specification 03 §5.2).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Tree, TreeBuilder, TreeFile};
use crate::crypto::Hash;
use crate::error::{Result, error, fail};
use crate::schemas::SchemaType;

/// A tree listing as received. It says nothing trustworthy until
/// [`rebuild`](Self::rebuild) succeeds and the result was compared with a signed core.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeListing {
    algorithm: String,
    hash: Hash,
    size_bytes: u64,
    files: Vec<TreeFile>,
}

impl TreeListing {
    pub fn from_value(document: &Value) -> Result<Self> {
        SchemaType::Tree.validate(document)?;
        Self::deserialize(document).map_err(|e| error!(SchemaInvalid, "{e}"))
    }

    /// Rebuild the tree from the listed files and compare it with the listing's claims.
    pub fn rebuild(&self) -> Result<Tree> {
        let mut builder = TreeBuilder::new(&self.algorithm)?;
        let mut previous: Option<&str> = None;
        for file in &self.files {
            if TreeBuilder::check_path(&file.path)? != file.path {
                fail!(FilenameNotNfc, "listed path {:?} is not in NFC", file.path);
            }
            if previous.is_some_and(|previous| previous >= file.path.as_str()) {
                fail!(TreeListingUnsorted, "{:?} is out of order", file.path);
            }
            previous = Some(&file.path);
            builder.add_file(&file.path, file.mode, file.blob())?;
        }
        let tree = builder.finish()?;
        if *tree.hash() != self.hash {
            fail!(
                TreeHashMismatch,
                "listing claims {}, its files are {}",
                self.hash,
                tree.hash()
            );
        }
        if tree.size_bytes() != self.size_bytes {
            fail!(
                SizeMismatch,
                "listing claims {} bytes, its files have {}",
                self.size_bytes,
                tree.size_bytes()
            );
        }
        Ok(tree)
    }
}

impl Tree {
    /// The document to serve for this tree.
    pub fn listing(&self) -> Value {
        json!({
            "$schema": SchemaType::Tree.url(),
            "cmn": SchemaType::Tree.core_type(),
            "algorithm": self.algorithm,
            "hash": self.hash,
            "size_bytes": self.size_bytes,
            "files": self.files,
        })
    }
}
