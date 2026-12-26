//! Archives are read as a stream and every entry counts.

#![cfg(feature = "archive-zstd")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::Read;

use substrate::archive::{ArchiveLimits, ArchiveWriter, TAR_ZSTD, unpack};
use substrate::tree::TREE_BLAKE3_NFC;
use substrate::{Blob, ErrorCode, FileMode, Result, Tree, TreeBuilder};

const LIMITS: ArchiveLimits = ArchiveLimits {
    max_content_bytes: 1024 * 1024,
    max_entries: 100,
};

type Contents = Vec<(String, Vec<u8>)>;

fn read(archive: &[u8], limits: ArchiveLimits) -> Result<(Tree, Contents)> {
    let mut files = Vec::new();
    let tree = unpack(TAR_ZSTD, TREE_BLAKE3_NFC, archive, limits, |file| {
        let mut content = Vec::new();
        file.read_to_end(&mut content)?;
        files.push((file.path().to_owned(), content));
        Ok(())
    })?;
    Ok((tree, files))
}

/// A tar entry with a raw name, which the tar crate would refuse to write.
fn raw_tar(entries: &[(&[u8], tar::EntryType, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, kind, content) in entries {
        let mut header = tar::Header::new_ustar();
        header.as_old_mut().name[..name.len()].copy_from_slice(name);
        header.set_entry_type(*kind);
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        if kind.is_symlink() || kind.is_hard_link() {
            header.set_link_name("target").unwrap();
        }
        header.set_cksum();
        builder.append(&header, *content).unwrap();
    }
    zstd::encode_all(builder.into_inner().unwrap().as_slice(), 1).unwrap()
}

fn code(archive: &[u8]) -> ErrorCode {
    read(archive, LIMITS).unwrap_err().code()
}

#[test]
fn round_trip_keeps_content_modes_and_hash() {
    let long = format!(
        "{}/file.txt",
        "directory-name/".repeat(20).trim_end_matches('/')
    );
    let files: [(&str, FileMode, &[u8]); 4] = [
        ("bin/run", FileMode::Executable, b"#!/bin/sh\n"),
        ("caf\u{e9}.txt", FileMode::Regular, b"x"),
        (&long, FileMode::Regular, b"deep"),
        ("empty", FileMode::Regular, b""),
    ];
    let mut writer = ArchiveWriter::new(Vec::new(), 3).unwrap();
    let mut expected = TreeBuilder::new(TREE_BLAKE3_NFC).unwrap();
    for (path, mode, content) in files {
        writer
            .add_file(path, mode, content.len() as u64, content)
            .unwrap();
        expected.add_file(path, mode, Blob::of(content)).unwrap();
    }
    let archive = writer.finish().unwrap();
    let (tree, unpacked) = read(&archive, LIMITS).unwrap();
    assert_eq!(tree, expected.finish().unwrap());
    assert_eq!(unpacked.len(), 4);
    assert_eq!(unpacked[2].1, b"deep");
}

#[test]
fn content_the_caller_does_not_read_is_still_hashed() {
    let archive = raw_tar(&[(b"a", tar::EntryType::Regular, b"unread")]);
    let tree = unpack(
        TAR_ZSTD,
        TREE_BLAKE3_NFC,
        archive.as_slice(),
        LIMITS,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(tree.files()[0].blob(), Blob::of(b"unread"));
}

#[test]
fn an_ignore_file_hides_nothing() {
    let archive = raw_tar(&[
        (b".gitignore", tar::EntryType::Regular, b"evil.sh\n"),
        (b"evil.sh", tar::EntryType::Regular, b"evil"),
    ]);
    let (tree, _) = read(&archive, LIMITS).unwrap();
    assert!(tree.file("evil.sh").is_some());
}

#[test]
fn empty_directories_do_not_change_the_hash() {
    let file: (&[u8], _, &[u8]) = (b"a", tar::EntryType::Regular, b"1");
    let with = raw_tar(&[(b"empty/", tar::EntryType::Directory, b""), file]);
    let without = raw_tar(&[file]);
    assert_eq!(
        read(&with, LIMITS).unwrap().0,
        read(&without, LIMITS).unwrap().0
    );
}

#[test]
fn special_entries_are_refused() {
    for kind in [
        tar::EntryType::Symlink,
        tar::EntryType::Link,
        tar::EntryType::Char,
        tar::EntryType::Block,
        tar::EntryType::Fifo,
    ] {
        assert_eq!(
            code(&raw_tar(&[(b"x", kind, b"")])),
            ErrorCode::ArchiveEntryForbidden,
            "{kind:?}"
        );
    }
}

#[test]
fn unsafe_names_are_refused() {
    for name in [
        b"../a".as_slice(),
        b"/a",
        b"a//b",
        b"./a",
        b"a/../../b",
        b"a\\b",
        b"\xff\xfe",
    ] {
        assert_eq!(
            code(&raw_tar(&[(name, tar::EntryType::Regular, b"x")])),
            ErrorCode::FilenameInvalid,
            "{name:?}"
        );
    }
    assert_eq!(
        code(&raw_tar(&[(b"../d/", tar::EntryType::Directory, b"")])),
        ErrorCode::FilenameInvalid
    );
}

#[test]
fn the_same_path_twice_is_refused() {
    let file: (&[u8], _, &[u8]) = (b"a", tar::EntryType::Regular, b"1");
    assert_eq!(
        code(&raw_tar(&[file, file])),
        ErrorCode::FilenameNfcConflict
    );
}

#[test]
fn limits_are_enforced() {
    let content = vec![0; 4096];
    let one: (&[u8], _, &[u8]) = (b"a", tar::EntryType::Regular, &content);
    let two: (&[u8], _, &[u8]) = (b"b", tar::EntryType::Regular, &content);
    let archive = raw_tar(&[one, two]);
    for limits in [
        ArchiveLimits {
            max_content_bytes: 8191,
            ..LIMITS
        },
        ArchiveLimits {
            max_entries: 1,
            ..LIMITS
        },
    ] {
        assert_eq!(
            read(&archive, limits).unwrap_err().code(),
            ErrorCode::ArchiveLimitExceeded
        );
    }
    // Padding after the end of the archive cannot be used to exhaust memory or time.
    let bomb = zstd::encode_all(vec![0; 8 * 1024 * 1024].as_slice(), 1).unwrap();
    let small = ArchiveLimits {
        max_content_bytes: 0,
        max_entries: 0,
    };
    assert_eq!(read(&bomb, small).unwrap().0.files().len(), 0);
}

#[test]
fn damaged_archives_are_refused() {
    assert_eq!(code(b"not zstd at all"), ErrorCode::ArchiveInvalid);
    let content = vec![7; 100_000];
    let archive = raw_tar(&[(b"a", tar::EntryType::Regular, &content)]);
    assert!(read(&archive[..archive.len() / 2], LIMITS).is_err());
    let unknown = unpack("zip", TREE_BLAKE3_NFC, archive.as_slice(), LIMITS, |_| {
        Ok(())
    });
    assert_eq!(unknown.unwrap_err().code(), ErrorCode::UnsupportedAlgorithm);
}
