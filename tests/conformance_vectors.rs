//! Runs every conformance vector of the specification.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use serde_json::{Value, json};
use substrate::crypto::{AlgorithmClass, algorithm};
use substrate::*;

const HANDLED: &[&str] = &[
    "algorithm_registry",
    "bond_traversal",
    "capsule",
    "domain_entry",
    "domain_state_pin",
    "key_rotation",
    "mycelium",
    "signature",
    "spore",
    "strain",
    "taste",
    "transport_url",
    "tree_blake3_nfc",
    "tree_listing",
    "uri",
];

fn read(path: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/conformance")
        .join(path);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Run a function on every case and name the case when it fails.
fn each(vector: &str, run: impl Fn(&Value)) {
    let document = read(&format!("vectors/{vector}.json"));
    let cases = document["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(case)));
        assert!(result.is_ok(), "{vector}: case {} failed", case["id"]);
    }
}

/// Compare a result with `error_code`, or its absence.
fn expect<T: std::fmt::Debug>(case: &Value, result: Result<T>) -> Option<T> {
    match (case["error_code"].as_str(), result) {
        (None, Ok(value)) => Some(value),
        (Some(code), Err(error)) => {
            assert_eq!(error.code().as_str(), code, "{error}");
            None
        }
        (None, Err(error)) => panic!("unexpected error {error}"),
        (Some(code), Ok(value)) => panic!("expected {code}, got {value:?}"),
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn key(value: &Value) -> Key {
    Key::parse(text(value)).unwrap()
}

fn uris(value: &Value) -> Vec<CmnUri> {
    serde_json::from_value(value.clone()).unwrap()
}

fn domain_of(raw: &Value) -> Domain {
    Domain::parse(text(&raw["core"]["domain"])).unwrap()
}

fn verified(raw: &Value) -> VerifiedDomain {
    VerifiedDomain::verify(raw.clone(), &domain_of(raw)).unwrap()
}

/// Verify a capsule of any type with keys that are known to belong to its domains.
fn verify_capsule<C: Core>(
    raw: &Value,
    requested: Option<&CmnUri>,
    author: &Key,
    host: &Key,
) -> Result<VerifiedCapsule<C>> {
    let checked = CheckedCapsule::<C>::check(raw.clone(), requested)?;
    let document = checked.document();
    let author = KeyEvidence::remembered(document.core().domain().clone(), author.clone(), None);
    let host = KeyEvidence::remembered(document.uri().domain().clone(), host.clone(), None);
    checked.confirm(&author, &host)
}

fn self_hosted<C: Core>(raw: &Value) -> Result<VerifiedCapsule<C>> {
    let key = key(&raw["capsule"]["core"]["key"]);
    verify_capsule(raw, None, &key, &key)
}

#[test]
fn every_vector_file_is_handled() {
    let manifest = read("manifest.json");
    let listed: BTreeSet<&str> = manifest["vectors"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(listed, HANDLED.iter().copied().collect());
}

#[test]
fn algorithm_registry() {
    use substrate::crypto::AlgorithmStatus;
    each("algorithm_registry", |case| {
        if let Some(status) = case["registry_status"].as_str() {
            let status = match status {
                "active" => AlgorithmStatus::Active,
                "verify_only" => AlgorithmStatus::VerifyOnly,
                "compromised" => AlgorithmStatus::Compromised,
                other => panic!("{other}"),
            };
            assert_eq!(status.may_publish(), case["may_publish"]);
            assert_eq!(status.may_verify(), case["may_verify"]);
            return;
        }
        let value = text(&case["value"]);
        let result = match text(&case["kind"]) {
            "hash" => Hash::parse(value).map(|v| v.into_string()),
            "key" => Key::parse(value).map(|v| v.into_string()),
            "signature" => Signature::parse(value).map(|v| v.into_string()),
            "tree" => algorithm(AlgorithmClass::Tree, value).map(|e| e.id.into()),
            "archive" => algorithm(AlgorithmClass::Archive, value).map(|e| e.id.into()),
            other => panic!("{other}"),
        };
        if let Some(parsed) = expect(case, result) {
            assert_eq!(parsed, value);
        }
    });
}

#[test]
fn bond_traversal() {
    each("bond_traversal", |case| {
        let mut graph = HashMap::new();
        for node in case["graph"].as_array().unwrap() {
            let bonds: Vec<(BondRelation, String)> = node["bonds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|bond| (text(&bond["relation"]).into(), text(&bond["uri"]).into()))
                .collect();
            graph.insert(text(&node["uri"]).to_owned(), bonds);
        }
        let query = &case["query"];
        let result = traverse_bonds(
            &graph,
            BondQuery {
                start: text(&query["start"]).to_owned(),
                direction: serde_json::from_value(query["direction"].clone()).unwrap(),
                relations: query["relation"]
                    .as_str()
                    .map(Into::into)
                    .into_iter()
                    .collect(),
                max_depth: query["max_depth"].as_u64().unwrap() as u32,
                max_edges: usize::MAX,
            },
        );
        let sorted = |edges: Value| {
            let mut edges: Vec<String> = edges
                .as_array()
                .unwrap()
                .iter()
                .map(|edge| canonical_json(edge).unwrap())
                .collect();
            edges.sort();
            edges
        };
        assert_eq!(
            sorted(json!(result.edges)),
            sorted(case["expected_edges"].clone())
        );
        assert_eq!(result.truncated, case["expected_truncated"]);
    });
}

#[test]
fn capsule() {
    each("capsule", |case| {
        let document = &case["document"];
        let requested = CmnUri::parse(text(&case["request_uri"])).unwrap();
        let (author, host) = (key(&case["author_key"]), key(&case["host_key"]));
        match SchemaType::of(document).unwrap() {
            SchemaType::Spore => {
                run::<SporeCore>(case, document, &requested, &author, &host);
            }
            SchemaType::Mycelium => {
                run::<MyceliumCore>(case, document, &requested, &author, &host);
            }
            SchemaType::Taste => {
                run::<TasteCore>(case, document, &requested, &author, &host);
            }
            other => panic!("{other:?}"),
        }
    });

    fn run<C: Core>(case: &Value, raw: &Value, requested: &CmnUri, author: &Key, host: &Key) {
        let result = verify_capsule::<C>(raw, Some(requested), author, host);
        if let Some(capsule) = expect(case, result) {
            assert_eq!(capsule.document().raw(), raw, "received form is kept");
        }
    }
}

#[test]
fn domain_entry() {
    each("domain_entry", |case| {
        let raw = match case["raw"].as_str() {
            Some(raw) => parse_json(raw.as_bytes()),
            None => Ok(case["cmn"].clone()),
        };
        let result = raw.and_then(|raw| {
            let requested = case["request_domain"]
                .as_str()
                .map_or_else(|| Ok(domain_of(&raw)), Domain::parse)?;
            VerifiedDomain::verify(raw, &requested)
        });
        let Some(domain) = expect(case, result) else {
            return;
        };
        let Some(expected) = case["expected_urls"].as_object() else {
            return;
        };
        let core = domain.core();
        let hash = Hash::parse(text(&case["resolve"]["hash"])).unwrap();
        for (kind, expected) in expected {
            let urls = match kind.as_str() {
                "mycelium" => core.mycelium_urls(&hash),
                "spore" => core.spore_urls(&hash),
                "archive" => core.archive_urls(&hash),
                "tree" => core.tree_urls(&hash),
                "taste" => core.taste_urls(&hash),
                "blob" => {
                    core.blob_urls(&Hash::parse(text(&case["resolve"]["blob_hash"])).unwrap())
                }
                "path" => core.path_urls(&hash, text(&case["resolve"]["path"])),
                other => panic!("{other}"),
            };
            match expected.as_str() {
                Some(expected) => assert_eq!(urls.unwrap(), [expected]),
                None => assert_eq!(urls.unwrap_err().code(), ErrorCode::EndpointMissing),
            }
        }
    });
}

#[test]
fn domain_state_pin() {
    each("domain_state_pin", |case| {
        let pin: Option<DomainStatePin> = serde_json::from_value(case["pin"].clone()).unwrap();
        let offered = verified(&case["cmn"]);
        let result = DomainStatePin::advance(pin.as_ref(), &offered, DEFAULT_MAX_SERIAL_JUMP);
        if let Some((next, transition)) = expect(case, result) {
            let expected = match text(&case["expected"]) {
                "pinned" => PinTransition::Pinned,
                "unchanged" => PinTransition::Unchanged,
                "advanced" => PinTransition::Advanced,
                other => panic!("{other}"),
            };
            assert_eq!(transition, expected);
            assert_eq!(next, DomainStatePin::of(&offered).unwrap());
        }
    });
}

#[test]
fn key_rotation() {
    each("key_rotation", |case| {
        let raw = &case["cmn"];
        let Some(expected) = case["expected_trusted"].as_bool() else {
            expect(case, VerifiedDomain::verify(raw.clone(), &domain_of(raw)));
            return;
        };
        let domain = verified(raw);
        let key = key(&case["key"]);
        // Without a signing time, a retired key is never confirmed.
        let signed_at = case["signed_at_epoch_ms"].as_u64().unwrap_or(u64::MAX);
        let trusted = domain
            .key_evidence(&key)
            .and_then(|evidence| evidence.covers(domain.domain(), &key, signed_at));
        assert_eq!(trusted.is_ok(), expected, "{trusted:?}");
    });
}

#[test]
fn mycelium() {
    each("mycelium", |case| {
        if let Some(expected) = case["expected_order"].as_str() {
            let state = |value: &Value| {
                (
                    Hash::parse(text(&value["hash"])).unwrap(),
                    value["updated_at_epoch_ms"].as_u64().unwrap(),
                )
            };
            let (current, offered) = (state(&case["current"]), state(&case["offered"]));
            let order = match MyceliumOrder::of((&current.0, current.1), (&offered.0, offered.1)) {
                MyceliumOrder::Newer => "newer",
                MyceliumOrder::Duplicate => "duplicate",
                MyceliumOrder::Conflict => "conflict",
                MyceliumOrder::Stale => "stale",
            };
            assert_eq!(order, expected);
            return;
        }
        if let Some(mycelium) = expect(case, self_hosted::<MyceliumCore>(&case["mycelium"])) {
            let core = mycelium.core();
            let hashes: Vec<_> = core.spores.iter().map(|s| &s.hash).collect();
            let targets: Vec<_> = core.tastes.iter().map(|t| &t.target_uri).collect();
            let nutrients: Vec<_> = core.nutrients.iter().map(|n| &n.kind).collect();
            assert_eq!(json!(hashes), case["expected_spore_hashes"]);
            assert_eq!(json!(targets), case["expected_taste_targets"]);
            assert_eq!(json!(nutrients), case["expected_nutrient_types"]);
        }
    });
}

#[test]
fn signature() {
    let document = read("vectors/signature.json");
    for case in document["cases"].as_array().unwrap() {
        let result = Key::parse(text(&case["public_key"])).and_then(|key| {
            let signature = Signature::parse(text(&case["signature"]))?;
            key.verify(text(&case["canonical_json"]).as_bytes(), &signature)
        });
        let valid = ["valid", "expected_valid", "expect_ok", "verify_ok"]
            .iter()
            .find_map(|name| case[*name].as_bool())
            .unwrap_or_else(|| panic!("no expectation in {case}"));
        assert_eq!(result.is_ok(), valid, "{case}: {result:?}");
    }
}

fn tree_of(files: &Value) -> Result<Tree> {
    let mut builder = TreeBuilder::new(substrate::tree::TREE_BLAKE3_NFC)?;
    for file in files.as_array().unwrap() {
        if file["directory"] == true {
            continue;
        }
        let mode = FileMode::new(file["executable"] == true);
        let blob = Blob::of(text(&file["content"]).as_bytes());
        builder.add_file(text(&file["path"]), mode, blob)?;
    }
    builder.finish()
}

#[test]
fn spore() {
    each("spore", |case| {
        let spore = self_hosted::<SporeCore>(&case["spore"]).unwrap();
        let core = spore.core();
        if case["files"].is_array() {
            expect(case, core.verify_content(&tree_of(&case["files"]).unwrap()));
            return;
        }
        let kinds: Vec<_> = spore.hosting().dist.iter().map(SporeDist::kind).collect();
        assert_eq!(json!(kinds), case["expected_dist_types"]);
        let followed: Vec<_> = core
            .bonds_of(&BondRelation::Follows)
            .map(|bond| &bond.uri)
            .collect();
        assert_eq!(json!(followed), case["expected_followed_uris"]);
        assert_eq!(
            json!(core.spawned_from()),
            case["expected_spawned_from_uri"]
        );
    });
}

#[test]
fn strain() {
    each("strain", |case| {
        let spore = self_hosted::<SporeCore>(&case["spore"]).unwrap();
        let core = spore.core();
        let required = uris(&case["required_extends"]);
        assert_eq!(
            core.is_strain_definition(&uris(&case["accepted_root_uris"])),
            case["expected_is_strain_definition"]
        );
        assert_eq!(
            core.has_bonds_to(&BondRelation::Extends, &required),
            case["expected_extends_all"]
        );
    });
}

#[test]
fn taste() {
    each("taste", |case| {
        let reports = case["reports"].as_array().unwrap();
        let collect = |reports: Vec<&Value>| {
            let mut effective = EffectiveVerdicts::default();
            for report in reports {
                effective.add(
                    &Domain::parse(text(&report["taster_domain"])).unwrap(),
                    &CmnUri::parse(text(&report["target_uri"])).unwrap(),
                    Verdict {
                        verdict: text(&report["verdict"]).parse().unwrap(),
                        tasted_at_epoch_ms: report["tasted_at_epoch_ms"].as_u64().unwrap(),
                    },
                );
            }
            let found: Vec<Value> = effective
                .iter()
                .map(|(taster_domain, target, verdict)| {
                    json!({"taster_domain": taster_domain, "target": target, "verdict": verdict.verdict})
                })
                .collect();
            json!(found)
        };
        assert_eq!(collect(reports.iter().collect()), case["expected"]);
        assert_eq!(collect(reports.iter().rev().collect()), case["expected"]);
    });
}

#[test]
fn transport_url() {
    each("transport_url", |case| {
        expect(case, check_transport_url(text(&case["url"])));
    });
}

#[test]
fn tree_blake3_nfc() {
    each("tree_blake3_nfc", |case| {
        if let Some(tree) = expect(case, tree_of(&case["entries"])) {
            assert_eq!(*tree.hash(), text(&case["root_hash"]));
            assert_eq!(tree.size_bytes(), case["size_bytes"].as_u64().unwrap());
            if let Some(same) = case["same_root_as"].as_str() {
                assert_eq!(*tree.hash(), same);
            }
            let listing = TreeListing::from_value(&tree.listing()).unwrap();
            assert_eq!(listing.rebuild().unwrap(), tree);
        }
    });
}

#[test]
fn tree_listing() {
    each("tree_listing", |case| {
        let tree = TreeListing::from_value(&case["listing"]).and_then(|l| l.rebuild());
        expect(case, tree);
    });
}

#[test]
fn uri() {
    each("uri", |case| {
        let uri = text(&case["uri"]);
        if let Some(parsed) = expect(case, CmnUri::parse(uri)) {
            assert_eq!(parsed.to_string(), uri);
        }
    });
}
