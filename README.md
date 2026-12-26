# cmn-substrate

The shared Rust library for CMN — data models, cryptographic verification, tree hashing, URI parsing, and JSON-schema validation used by Hypha and Synapse.

Core library for the [Content Mycelial Network](https://cmn.dev) protocol. The default
build performs no I/O, reads no clock, and runs in WebAssembly; HTTP and archive support
are opt-in.

## What it does

- **Verification with one entrance** — `VerifiedDomain` for `cmn.json`, and
  `CheckedCapsule` → `VerifiedCapsule` for spores, mycelia, and taste reports: schema, type,
  requested URI, URI hash, both signatures, and evidence for both keys
- **Signatures over what was received** — `Signed<T>` keeps the original JSON next to the
  parsed value, so unknown fields never break a signature
- **Domain state** — `DomainStatePin` detects rollback, forks, jumps, and unproven key changes
- **Content tree** — `tree_blake3_nfc` as a stream, tree listings, and names that mean the
  same on every platform
- **Values that are valid by construction** — `Hash`, `Key`, `Signature`, `Domain`, `CmnUri`
- **Stable error codes** — `Error::code()` returns an `ErrorCode` with a fixed lowercase name
- **Bond graph and effective verdicts** — directed traversal, and one verdict per taster and
  target

## Features

| Feature | Description |
|---------|-------------|
| `client` | HTTP client with the transport policy of the specification: https only, no private addresses, proxies for `.onion` and `.i2p`, credentials bound to a domain |
| `client-synapse` | Client of a Synapse node |
| `archive-zstd` | Read and write `tar+zstd` archives (native) |
| `archive-ruzstd` | Read `tar+zstd` archives in pure Rust (also WebAssembly) |

## Usage

```rust
use substrate::{CheckedCapsule, CmnUri, SporeCore, VerifiedCapsule, VerifiedDomain, parse_json};

/// Verify a spore that is hosted by its author.
fn verify(
    cmn_json: &[u8],
    spore_json: &[u8],
    uri: &CmnUri,
) -> substrate::Result<VerifiedCapsule<SporeCore>> {
    let domain = VerifiedDomain::verify(parse_json(cmn_json)?, uri.domain())?;
    let spore = CheckedCapsule::<SporeCore>::check(parse_json(spore_json)?, Some(uri))?;
    let author = domain.key_evidence(&spore.document().core().key)?;
    let host = domain.host_evidence(&spore)?;
    spore.confirm(&author, &host)
}
```

Then build a `Tree` from every delivered file and call `SporeCore::verify_content`.

## License

MIT
