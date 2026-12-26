# CMN Conformance Vectors (v1)

Implementation-neutral test vectors for the specification. The entry point is
[`manifest.json`](./manifest.json), which lists every file in [`vectors/`](./vectors/).

| Vector file | Covers |
| :--- | :--- |
| `algorithm_registry` | 07: accepted identifiers, payload lengths, statuses |
| `bond_traversal` | 03 §2.4: directed edges, relation filter, depth, cycles |
| `capsule` | Signatures and URI hashes of spores, mycelia, and taste reports; unknown and omitted fields; substituted content, type, and host |
| `domain_entry` | 01 §1.2.1: `cmn.json` signature and endpoint resolution |
| `domain_state_pin` | 01 §1.2.3: rollback, fork, jump, and rotation of a pinned domain |
| `key_rotation` | 01 §1.2.3: retired and revoked keys, rotation chains, invalid histories |
| `mycelium` | 02: directory content, order without `cmn.json` |
| `signature` | Ed25519 over canonical JSON |
| `spore` | 03: bonds, distribution, delivered files against the signed hash and size |
| `strain` | 05: direct `extends` and `follows` |
| `taste` | 04 §3: effective verdicts |
| `transport_url` | 01 §3.2: URLs an HTTP client may request |
| `tree_blake3_nfc` | 03 §4.6: root hashes and rejected names |
| `tree_listing` | 03 §5.2: rebuilding the root from a listing |
| `uri` | 06: parsing |

Passing all of them indicates baseline protocol compatibility.

## Format

```json
{
  "version": "cmn-conformance-v1",
  "description": "...",
  "cases": [ { "id": "...", "...": "..." } ]
}
```

- A case that must fail has an `error_code`. The code names the check that fails first when
  checks are made in the order of 08 §2.2. An implementation may use other names, but must reject.
- `raw` holds a document as text where parsing itself is tested.
- `test_keys` publishes the seeds behind the signatures. They are public test data and must
  never be used for a real identity.

## Maintenance

```bash
node generate_vectors.mjs     # rewrites the vectors and the manifest
python3 check_manifest.py     # run before release and in CI
```

`generate_vectors.mjs` uses only Node.js built-ins and implements hashing, canonical JSON, and
the tree hash from the specification text, independent of any CMN implementation.
`signature.json` is maintained by hand. `check_manifest.py` also checks that definitions with
the same name are identical across the schemas, when it runs beside them.
