//! The core runs in a WebAssembly runtime.

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used)]

use substrate::tree::TREE_BLAKE3_NFC;
use substrate::{Blob, Ed25519Signer, FileMode, Hash, Signer, TreeBuilder};
use wasm_bindgen_test::*;

#[wasm_bindgen_test]
fn tree_hash() {
    let mut builder = TreeBuilder::new(TREE_BLAKE3_NFC).unwrap();
    for (path, content) in [("README.md", "hello\n"), ("src/main.rs", "fn main() {}\n")] {
        builder
            .add_file(path, FileMode::Regular, Blob::of(content.as_bytes()))
            .unwrap();
    }
    let tree = builder.finish().unwrap();
    assert_eq!(
        *tree.hash(),
        "b3.8i7eNR1MMWLpTNeukPMbnrH2rtcmS3z4MhixhEf67b2q"
    );
}

#[wasm_bindgen_test]
fn sign_and_verify() {
    let signer = Ed25519Signer::from_seed(&[42; 32]).unwrap();
    let signature = signer.sign(b"message").unwrap();
    assert!(signer.key().verify(b"message", &signature).is_ok());
    assert!(signer.key().verify(b"changed", &signature).is_err());
    assert_eq!(Hash::parse(&Hash::of(b"x")).unwrap(), Hash::of(b"x"));
}
