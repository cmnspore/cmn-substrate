//! The hash of a directory of files (specification 03 §4.6).
//!
//! Files are hashed as a stream and never held in memory. [`TreeBuilder`] takes the
//! path, mode, size, and hash of each file and builds the tree above them.

mod listing;
mod name;

use std::collections::BTreeMap;
use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::crypto::{AlgorithmClass, Hash, algorithm};
use crate::error::{Result, error, fail};
use crate::json::MAX_SAFE_INTEGER;

pub use listing::TreeListing;
pub use name::UNICODE_VERSION;

/// The tree algorithm: plain BLAKE3 files below BLAKE3 directory nodes, NFC names.
pub const TREE_BLAKE3_NFC: &str = "tree_blake3_nfc";

const DIRECTORY_MODE: &str = "40000";
/// Deeper trees cannot be written on common systems and only exhaust the stack.
const MAX_DEPTH: usize = 256;

/// Mode of a file in a tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileMode {
    #[serde(rename = "100644")]
    Regular,
    #[serde(rename = "100755")]
    Executable,
}

impl FileMode {
    pub const fn new(executable: bool) -> Self {
        if executable {
            Self::Executable
        } else {
            Self::Regular
        }
    }

    pub const fn is_executable(self) -> bool {
        matches!(self, Self::Executable)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regular => "100644",
            Self::Executable => "100755",
        }
    }
}

/// Hash and size of a file's bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Blob {
    pub hash: Hash,
    pub size_bytes: u64,
}

/// Hashes a file while it is written elsewhere or read.
#[derive(Debug, Clone, Default)]
pub struct BlobHasher {
    hasher: blake3::Hasher,
    size_bytes: u64,
}

impl BlobHasher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
        self.size_bytes += bytes.len() as u64;
    }

    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    pub fn finish(&self) -> Blob {
        Blob {
            hash: Hash::from_blake3(*self.hasher.finalize().as_bytes()),
            size_bytes: self.size_bytes,
        }
    }
}

impl Write for BlobHasher {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Blob {
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            hash: Hash::of(bytes),
            size_bytes: bytes.len() as u64,
        }
    }

    /// Hash everything a reader yields, in constant memory.
    pub fn read(reader: &mut impl Read) -> Result<Self> {
        let mut hasher = BlobHasher::new();
        copy(reader, &mut hasher)?;
        Ok(hasher.finish())
    }

    /// Check bytes that were hashed while they arrived against this expectation.
    pub fn expect(&self, actual: &Self) -> Result<()> {
        if self.size_bytes != actual.size_bytes {
            fail!(
                SizeMismatch,
                "expected {} bytes, received {}",
                self.size_bytes,
                actual.size_bytes
            );
        }
        if self.hash != actual.hash {
            fail!(
                BlobHashMismatch,
                "expected {}, received {}",
                self.hash,
                actual.hash
            );
        }
        Ok(())
    }
}

pub(crate) fn copy(reader: &mut (impl Read + ?Sized), writer: &mut impl Write) -> Result<()> {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => writer.write_all(&buffer[..n])?,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// One file of a tree. The path is in NFC with `/` between segments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeFile {
    pub path: String,
    pub mode: FileMode,
    pub size_bytes: u64,
    pub hash: Hash,
}

impl TreeFile {
    pub fn blob(&self) -> Blob {
        Blob {
            hash: self.hash.clone(),
            size_bytes: self.size_bytes,
        }
    }
}

/// A hashed directory of files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    algorithm: &'static str,
    hash: Hash,
    size_bytes: u64,
    files: Vec<TreeFile>,
}

impl Tree {
    pub fn algorithm(&self) -> &'static str {
        self.algorithm
    }

    pub fn hash(&self) -> &Hash {
        &self.hash
    }

    /// Sum of all file sizes.
    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// All files, sorted by the UTF-8 bytes of the path.
    pub fn files(&self) -> &[TreeFile] {
        &self.files
    }

    pub fn file(&self, path: &str) -> Option<&TreeFile> {
        self.files
            .binary_search_by(|file| file.path.as_str().cmp(path))
            .ok()
            .map(|index| &self.files[index])
    }
}

#[derive(Debug)]
enum Node {
    File(TreeFile),
    Directory(Directory),
}

#[derive(Debug, Default)]
struct Directory {
    /// NFC name → (name as given, node). Map order is the hash order.
    children: BTreeMap<String, (String, Node)>,
    portable: BTreeMap<String, String>,
}

/// Collects files and computes the root hash.
///
/// Paths are given as they were delivered; names are checked and normalized here.
/// Empty directories are not part of a tree and are simply not added.
#[derive(Debug)]
pub struct TreeBuilder {
    algorithm: &'static str,
    root: Directory,
    size_bytes: u64,
}

impl TreeBuilder {
    pub fn new(algorithm_id: &str) -> Result<Self> {
        Ok(Self {
            algorithm: algorithm(AlgorithmClass::Tree, algorithm_id)?.id,
            root: Directory::default(),
            size_bytes: 0,
        })
    }

    /// Check a path and return its NFC form, without adding it.
    pub fn check_path(path: &str) -> Result<String> {
        let segments: Vec<String> = path
            .split('/')
            .map(name::normalize_name)
            .collect::<Result<_>>()
            .map_err(|e| e.context(format!("path {path:?}")))?;
        if segments.len() > MAX_DEPTH {
            fail!(FilenameInvalid, "path is deeper than {MAX_DEPTH} segments");
        }
        Ok(segments.join("/"))
    }

    pub fn add_file(&mut self, path: &str, mode: FileMode, blob: Blob) -> Result<()> {
        let normalized = Self::check_path(path)?;
        self.size_bytes = self
            .size_bytes
            .checked_add(blob.size_bytes)
            .filter(|size| *size <= MAX_SAFE_INTEGER)
            .ok_or_else(|| error!(IntegerOutOfRange, "content is larger than 2^53 - 1 bytes"))?;

        let given: Vec<&str> = path.split('/').collect();
        let names: Vec<&str> = normalized.split('/').collect();
        let mut directory = &mut self.root;
        let last = names.len() - 1;
        for (index, (name, given)) in names.iter().zip(&given).enumerate() {
            let is_file = index == last;
            if let Some((existing, node)) = directory.children.get(*name) {
                if existing != given || is_file || matches!(node, Node::File(_)) {
                    fail!(
                        FilenameNfcConflict,
                        "{path:?} and another entry have the same name {name:?}"
                    );
                }
            } else {
                let key = name::portable_key(name);
                if let Some(other) = directory.portable.get(&key) {
                    fail!(
                        FilenamePortableConflict,
                        "{name:?} and {other:?} are the same name on some filesystems"
                    );
                }
                directory.portable.insert(key, (*name).to_owned());
                let node = if is_file {
                    Node::File(TreeFile {
                        path: normalized.clone(),
                        mode,
                        size_bytes: blob.size_bytes,
                        hash: blob.hash.clone(),
                    })
                } else {
                    Node::Directory(Directory::default())
                };
                directory
                    .children
                    .insert((*name).to_owned(), ((*given).to_owned(), node));
            }
            if is_file {
                return Ok(());
            }
            match directory.children.get_mut(*name) {
                Some((_, Node::Directory(child))) => directory = child,
                _ => fail!(FilenameInvalid, "{path:?} passes through a file"),
            }
        }
        Ok(())
    }

    pub fn finish(self) -> Result<Tree> {
        let mut files = Vec::new();
        let digest = hash_directory(self.root, &mut files)?;
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Tree {
            algorithm: self.algorithm,
            hash: Hash::from_blake3(digest),
            size_bytes: self.size_bytes,
            files,
        })
    }
}

fn hash_directory(directory: Directory, files: &mut Vec<TreeFile>) -> Result<[u8; 32]> {
    let mut entries = Vec::new();
    for (name, (_, node)) in directory.children {
        let (mode, digest) = match node {
            Node::File(file) => {
                let entry = (file.mode.as_str(), file.hash.digest()?);
                files.push(file);
                entry
            }
            Node::Directory(child) => (DIRECTORY_MODE, hash_directory(child, files)?),
        };
        entries.extend_from_slice(mode.as_bytes());
        entries.push(b' ');
        entries.extend_from_slice(name.as_bytes());
        entries.push(0);
        entries.extend_from_slice(&digest);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(format!("tree {}\0", entries.len()).as_bytes());
    hasher.update(&entries);
    Ok(*hasher.finalize().as_bytes())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    fn add(paths: &[&str]) -> Result<Tree> {
        let mut builder = TreeBuilder::new(TREE_BLAKE3_NFC)?;
        for path in paths {
            builder.add_file(path, FileMode::Regular, Blob::of(path.as_bytes()))?;
        }
        builder.finish()
    }

    #[test]
    fn a_name_can_be_used_once() {
        for (paths, code) in [
            (vec!["a", "a"], ErrorCode::FilenameNfcConflict),
            (vec!["a", "a/b"], ErrorCode::FilenameNfcConflict),
            (vec!["a/b", "a"], ErrorCode::FilenameNfcConflict),
            (
                vec!["caf\u{e9}/a", "cafe\u{301}/b"],
                ErrorCode::FilenameNfcConflict,
            ),
            (vec!["Dir/a", "dir/b"], ErrorCode::FilenamePortableConflict),
        ] {
            assert_eq!(add(&paths).unwrap_err().code(), code, "{paths:?}");
        }
    }

    #[test]
    fn files_are_found_by_path() {
        let tree = add(&["b", "a.txt", "a/z", "a/b/c"]).unwrap();
        let paths: Vec<_> = tree.files().iter().map(|file| file.path.as_str()).collect();
        assert_eq!(paths, ["a.txt", "a/b/c", "a/z", "b"]);
        assert_eq!(tree.file("a/z").unwrap().hash, Hash::of(b"a/z"));
        assert!(tree.file("a").is_none());
    }

    #[test]
    fn streaming_and_in_memory_hashes_agree() {
        let bytes = vec![7; 200_000];
        assert_eq!(Blob::read(&mut bytes.as_slice()).unwrap(), Blob::of(&bytes));
    }

    #[test]
    fn deep_paths_are_refused() {
        let path = vec!["d"; MAX_DEPTH + 1].join("/");
        assert_eq!(
            add(&[&path]).unwrap_err().code(),
            ErrorCode::FilenameInvalid
        );
    }
}
