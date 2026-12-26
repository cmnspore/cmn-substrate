//! Reading archives as a stream, with nothing trusted and nothing skipped.
//!
//! [`unpack`] hands each file to the caller while hashing it, and returns the tree
//! built from **every** entry. The caller writes to a temporary place, compares the
//! tree with the signed core, and only then moves the files into place.

use std::io::Read;

use crate::crypto::{AlgorithmClass, algorithm};
use crate::error::{Error, ErrorCode, Result, error, fail};
use crate::tree::{BlobHasher, FileMode, Tree, TreeBuilder, copy};

/// Archive format identifier of a tar stream compressed with Zstandard.
pub const TAR_ZSTD: &str = "tar+zstd";

/// Limits against resource exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Sum of all file sizes. Use the signed `size_bytes` when it is known.
    pub max_content_bytes: u64,
    pub max_entries: u64,
}

impl ArchiveLimits {
    /// Bound on the decompressed stream: content, and framing for every entry.
    fn max_stream_bytes(&self) -> u64 {
        // Header, padding, and extension records for long names.
        const PER_ENTRY: u64 = 16 * 1024;
        self.max_content_bytes
            .saturating_add(self.max_entries.saturating_mul(PER_ENTRY))
            .saturating_add(64 * 1024)
    }
}

/// A file inside an archive. Reading it yields its bytes.
pub struct ArchiveFile<'a> {
    path: String,
    mode: FileMode,
    size_bytes: u64,
    reader: &'a mut dyn Read,
}

impl ArchiveFile<'_> {
    /// Path in NFC, checked: relative, without `..`, `\`, or empty segments.
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn mode(&self) -> FileMode {
        self.mode
    }

    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

impl Read for ArchiveFile<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.reader.read(buffer)
    }
}

struct Limited<R> {
    inner: R,
    remaining: u64,
}

const LIMIT_MESSAGE: &str = "decompressed archive exceeds the size limit";

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.remaining = self
            .remaining
            .checked_sub(read as u64)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::FileTooLarge, LIMIT_MESSAGE))?;
        Ok(read)
    }
}

struct Hashing<'a, R> {
    inner: &'a mut R,
    hasher: BlobHasher,
}

impl<R: Read> Read for Hashing<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.hasher.update(&buffer[..read]);
        Ok(read)
    }
}

fn read_error(error: std::io::Error) -> Error {
    if error.kind() == std::io::ErrorKind::FileTooLarge {
        Error::new(ErrorCode::ArchiveLimitExceeded, LIMIT_MESSAGE)
    } else {
        Error::new(ErrorCode::ArchiveInvalid, error.to_string())
    }
}

/// Read an archive, pass every file to `on_file`, and return the tree of its content.
///
/// Directories are accepted and ignored. Links, devices, and other special entries
/// are refused, as are names the tree hash does not allow.
pub fn unpack(
    format: &str,
    tree_algorithm: &str,
    archive: impl Read,
    limits: ArchiveLimits,
    mut on_file: impl FnMut(&mut ArchiveFile<'_>) -> Result<()>,
) -> Result<Tree> {
    let format = algorithm(AlgorithmClass::Archive, format)?;
    let decompressed: Box<dyn Read + '_> = match format.id {
        TAR_ZSTD => Box::new(decompress_zstd(archive)?),
        other => fail!(
            UnsupportedAlgorithm,
            "no decoder for archive format {other}"
        ),
    };
    let mut tar = tar::Archive::new(Limited {
        inner: decompressed,
        remaining: limits.max_stream_bytes(),
    });
    let mut builder = TreeBuilder::new(tree_algorithm)?;
    let mut entries = 0;
    let mut content_bytes: u64 = 0;

    for entry in tar.entries().map_err(read_error)? {
        let mut entry = entry.map_err(read_error)?;
        entries += 1;
        if entries > limits.max_entries {
            fail!(
                ArchiveLimitExceeded,
                "archive has more than {} entries",
                limits.max_entries
            );
        }
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() {
            continue; // Metadata of the archive, not an entry.
        }
        let raw_path = entry.path_bytes().into_owned();
        let path = std::str::from_utf8(&raw_path).map_err(|_| {
            error!(
                FilenameInvalid,
                "archive path {:?} is not UTF-8",
                String::from_utf8_lossy(&raw_path)
            )
        })?;
        if kind.is_dir() {
            TreeBuilder::check_path(path.strip_suffix('/').unwrap_or(path))?;
            continue;
        }
        if !kind.is_file() {
            fail!(
                ArchiveEntryForbidden,
                "{path:?} is not a regular file or directory ({kind:?})"
            );
        }
        let size_bytes = entry.size();
        content_bytes = content_bytes.saturating_add(size_bytes);
        if content_bytes > limits.max_content_bytes {
            fail!(
                ArchiveLimitExceeded,
                "archive content exceeds {} bytes",
                limits.max_content_bytes
            );
        }
        let mode = FileMode::new(entry.header().mode().map_err(read_error)? & 0o111 != 0);
        let normalized = TreeBuilder::check_path(path)?;
        let path = path.to_owned();

        let mut hashing = Hashing {
            inner: &mut entry,
            hasher: BlobHasher::new(),
        };
        on_file(&mut ArchiveFile {
            path: normalized,
            mode,
            size_bytes,
            reader: &mut hashing,
        })?;
        // Whatever the caller did not read still belongs to the content.
        copy(&mut hashing, &mut std::io::sink())
            .map_err(|e| Error::new(ErrorCode::ArchiveInvalid, e.message().to_owned()))?;
        let blob = hashing.hasher.finish();
        if blob.size_bytes != size_bytes {
            fail!(ArchiveInvalid, "archive ends inside {path:?}");
        }
        builder.add_file(&path, mode, blob)?;
    }
    builder.finish()
}

#[cfg(feature = "archive-zstd")]
fn decompress_zstd<'a>(input: impl Read + 'a) -> Result<impl Read + 'a> {
    zstd::Decoder::new(input).map_err(read_error)
}

#[cfg(all(feature = "archive-ruzstd", not(feature = "archive-zstd")))]
fn decompress_zstd<'a>(input: impl Read + 'a) -> Result<impl Read + 'a> {
    ruzstd::decoding::StreamingDecoder::new(input)
        .map_err(|e| error!(ArchiveInvalid, "invalid zstd stream: {e}"))
}

/// Writes a `tar+zstd` archive whose bytes depend only on the files added.
#[cfg(feature = "archive-zstd")]
pub struct ArchiveWriter<W: std::io::Write> {
    tar: tar::Builder<zstd::Encoder<'static, W>>,
}

#[cfg(feature = "archive-zstd")]
impl<W: std::io::Write> ArchiveWriter<W> {
    pub fn new(output: W, compression_level: i32) -> Result<Self> {
        Ok(Self {
            tar: tar::Builder::new(zstd::Encoder::new(output, compression_level)?),
        })
    }

    /// Add a file. Add files in the order of [`Tree::files`] for a stable result.
    pub fn add_file(
        &mut self,
        path: &str,
        mode: FileMode,
        size_bytes: u64,
        content: impl Read,
    ) -> Result<()> {
        let path = TreeBuilder::check_path(path)?;
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(size_bytes);
        header.set_mode(if mode.is_executable() { 0o755 } else { 0o644 });
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        // `append_data` writes a long-name record when the path does not fit.
        let mut header = if path.len() > 100 {
            let mut gnu = tar::Header::new_gnu();
            gnu.set_entry_type(tar::EntryType::Regular);
            gnu.set_size(size_bytes);
            gnu.set_mode(if mode.is_executable() { 0o755 } else { 0o644 });
            gnu.set_mtime(0);
            gnu.set_uid(0);
            gnu.set_gid(0);
            gnu
        } else {
            header
        };
        self.tar.append_data(&mut header, &path, content)?;
        Ok(())
    }

    pub fn finish(self) -> Result<W> {
        Ok(self.tar.into_inner()?.finish()?)
    }
}
