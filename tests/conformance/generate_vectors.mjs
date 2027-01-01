// Writes every file in vectors/ except signature.json, and manifest.json.
// Run with Node.js; no packages needed: node generate_vectors.mjs
//
// The hashing, canonical JSON and tree code below is written from the
// specification, independent of any CMN implementation, so an implementation
// that passes the vectors agrees with a second reading of the text.
// The Ed25519 seeds are public test data. Never use them for a real identity.
import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readdirSync, writeFileSync } from "node:fs";

// ---- BLAKE3 (unkeyed hash, 32-byte output) ---------------------------------
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1, CHUNK_END = 2, PARENT = 4, ROOT = 8;
const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
function compress(cv, block, counter, length, flags) {
  const v = [...cv, ...IV.slice(0, 4), counter >>> 0, Math.floor(counter / 2 ** 32) >>> 0, length, flags];
  let m = block;
  const g = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) >>> 0; v[d] = rotr(v[d] ^ v[a], 16);
    v[c] = (v[c] + v[d]) >>> 0; v[b] = rotr(v[b] ^ v[c], 12);
    v[a] = (v[a] + v[b] + y) >>> 0; v[d] = rotr(v[d] ^ v[a], 8);
    v[c] = (v[c] + v[d]) >>> 0; v[b] = rotr(v[b] ^ v[c], 7);
  };
  for (let round = 0; round < 7; round++) {
    g(0, 4, 8, 12, m[0], m[1]); g(1, 5, 9, 13, m[2], m[3]);
    g(2, 6, 10, 14, m[4], m[5]); g(3, 7, 11, 15, m[6], m[7]);
    g(0, 5, 10, 15, m[8], m[9]); g(1, 6, 11, 12, m[10], m[11]);
    g(2, 7, 8, 13, m[12], m[13]); g(3, 4, 9, 14, m[14], m[15]);
    m = PERMUTATION.map(i => m[i]);
  }
  return v.slice(0, 8).map((word, i) => (word ^ v[i + 8]) >>> 0);
}
function words(bytes) {
  const block = Buffer.alloc(64);
  bytes.copy(block);
  return Array.from({ length: 16 }, (_, i) => block.readUInt32LE(i * 4));
}
function subtree(bytes, chunk, rootFlag) {
  if (bytes.length <= 1024) {
    let cv = IV;
    const blocks = Math.max(1, Math.ceil(bytes.length / 64));
    for (let i = 0; i < blocks; i++) {
      const block = bytes.subarray(i * 64, (i + 1) * 64), last = i === blocks - 1;
      cv = compress(cv, words(block), chunk, block.length, (i === 0 ? CHUNK_START : 0) | (last ? CHUNK_END | rootFlag : 0));
    }
    return cv;
  }
  let left = 1024;
  while (left * 2 < bytes.length) left *= 2;
  const children = [...subtree(bytes.subarray(0, left), chunk, 0), ...subtree(bytes.subarray(left), chunk + left / 1024, 0)];
  return compress(IV, children, 0, 64, PARENT | rootFlag);
}
function blake3(data) {
  const digest = Buffer.alloc(32);
  subtree(Buffer.from(data), 0, ROOT).forEach((word, i) => digest.writeUInt32LE(word, i * 4));
  return digest;
}
if (blake3("").toString("hex") !== "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262") throw new Error("BLAKE3 self-check failed");

// ---- Value formats -----------------------------------------------------------
const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58(bytes) {
  let value = BigInt("0x" + (bytes.toString("hex") || "0")), result = "";
  for (; value; value /= 58n) result = ALPHABET[Number(value % 58n)] + result;
  for (const byte of bytes) { if (byte) break; result = "1" + result; }
  return result;
}
const b3 = data => "b3." + base58(blake3(data));
// RFC 8785 for the JSON used here: objects sorted by UTF-16 code units, and
// numbers that are safe integers.
function jcs(value) {
  if (Array.isArray(value)) return "[" + value.map(jcs).join(",") + "]";
  if (value && typeof value === "object") return "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + jcs(value[key])).join(",") + "}";
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new Error("not a safe integer: " + value);
  return JSON.stringify(value);
}
function testKey(byte) {
  const seed = Buffer.alloc(32, byte);
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32);
  return { seed_hex: seed.toString("hex"), public_key: "ed25519." + base58(publicKey), privateKey };
}
function testMldsa87Key(byte) {
  const seed = Buffer.alloc(32, byte);
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("3034020100300b060960864801650304031304228020", "hex"), seed]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-2592);
  return { seed_hex: seed.toString("hex"), public_key: "mldsa87." + base58(publicKey), privateKey, prefix: "mldsa87" };
}
const signText = (text, key) => `${key.prefix || "ed25519"}.` + base58(sign(null, Buffer.from(text), key.privateKey));
const signJson = (value, key) => signText(jcs(value), key);
const signedCoreHash = (core, core_signature) => b3(jcs({ core, core_signature }));

// ---- Fixtures ----------------------------------------------------------------
const keys = { author: testKey(17), host: testKey(34), third: testKey(51), taster: testKey(68) };
const { author, host, third, taster } = keys;
const test_keys = Object.fromEntries(Object.entries(keys).map(([name, key]) => [name, { seed_hex: key.seed_hex, public_key: key.public_key }]));
const schema = name => `https://cmn.dev/schemas/v1/${name}.json`;
const MAX_SAFE = 9007199254740991;
const h = label => b3("cmn conformance fixture: " + label);

const HELLO = "hello\n", MAIN = "fn main() {}\n";
const basicFiles = [{ path: "README.md", content: HELLO }, { path: "src/main.rs", content: MAIN }];
function fileNode(file) {
  return { mode: file.executable ? "100755" : "100644", hash: blake3(Buffer.from(file.content)) };
}
// Assumes valid NFC paths; error cases carry only an error code.
function treeRoot(files) {
  const root = new Map();
  for (const file of files) {
    const segments = file.path.normalize("NFC").split("/"), leaf = segments.pop();
    let directory = root;
    for (const segment of segments) {
      if (!directory.has(segment)) directory.set(segment, new Map());
      directory = directory.get(segment);
    }
    directory.set(leaf, fileNode(file));
  }
  const hashDirectory = directory => {
    const entries = [...directory].sort(([a], [b]) => Buffer.compare(Buffer.from(a), Buffer.from(b))).map(([name, node]) =>
      node instanceof Map
        ? Buffer.concat([Buffer.from(`40000 ${name}\0`), hashDirectory(node)])
        : Buffer.concat([Buffer.from(`${node.mode} ${name}\0`), node.hash]));
    const body = Buffer.concat(entries);
    return blake3(Buffer.concat([Buffer.from(`tree ${body.length}\0`), body]));
  };
  return "b3." + base58(hashDirectory(root));
}
const sizeOf = files => files.reduce((sum, file) => sum + Buffer.byteLength(file.content), 0);
function listing(files) {
  return {
    $schema: schema("tree"), cmn: "v1/tree", algorithm: "tree_blake3_nfc", hash: treeRoot(files), size_bytes: sizeOf(files),
    files: files.map(file => ({ path: file.path, mode: file.executable ? "100755" : "100644", size_bytes: Buffer.byteLength(file.content), hash: b3(file.content) }))
      .sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path))),
  };
}

function seal(type, core, { by = author, hostedBy = by, hostDomain = core.domain, hosting = {} } = {}) {
  const core_signature = signJson(core, by);
  const path = type === "spore" ? "" : type + "/";
  const capsule = { uri: `cmn://${hostDomain}/${path}${signedCoreHash(core, core_signature)}`, core, core_signature, ...hosting };
  return { $schema: schema(type), capsule, capsule_signature: signJson(capsule, hostedBy) };
}
function reseal(document, change, hostedBy = author) {
  const capsule = structuredClone(document.capsule);
  change(capsule);
  return { ...document, capsule, capsule_signature: signJson(capsule, hostedBy) };
}
const hosting = { access: "public", replicable: true, dist: [{ type: "archive" }] };
const sporeCore = (fields = {}) => ({
  cmn: "v1/spore", id: "signed-test", name: "Signed test", domain: "author.example", key: author.public_key,
  synopsis: "Public conformance fixture", intent: ["test"], license: "MIT", mutations: [],
  size_bytes: sizeOf(basicFiles), updated_at_epoch_ms: 1000, bonds: [],
  tree: { algorithm: "tree_blake3_nfc", hash: treeRoot(basicFiles) }, ...fields,
});
const spore = (fields, options = {}) => seal("spore", sporeCore(fields), { hosting, ...options });
const without = (value, ...names) => Object.fromEntries(Object.entries(value).filter(([key]) => !names.includes(key)));
function cmnEntry(core, by = author) {
  const full = { cmn: "v1/domain", domain: "author.example", serial: 1, key: by.public_key, history: [], endpoints: [], ...core };
  return { $schema: schema("cmn"), core: full, core_signature: signJson(full, by) };
}
function retired(from, to, effective_serial, retired_at_epoch_ms, domain = "author.example") {
  const statement = { purpose: "cmn-key-rotation-v1", domain, from: from.public_key, to: to.public_key, effective_serial, retired_at_epoch_ms };
  return { key: from.public_key, status: "retired", retired_at_epoch_ms, replaced_by: to.public_key, effective_serial, rotation_signature: signJson(statement, from) };
}
const revoked = (key, at) => ({ key: key.public_key, status: "revoked", retired_at_epoch_ms: at, revoked_at_epoch_ms: at });

const vectors = {};
const vector = (name, description, cases, extra = {}) => { vectors[name] = { version: "cmn-conformance-v1", description, ...extra, cases }; };
const signedNote = " Signatures are deterministic and made with public test seeds; never use these keys outside tests.";

// ---- 01 domain entry -----------------------------------------------------------
const endpoints = [
  { type: "mycelium", url: "https://author.example/cmn/mycelium/{hash}.json", hash: h("mycelium") },
  { type: "spore", url: "https://author.example/cmn/spore/{hash}.json" },
  { type: "archive", url: "https://author.example/cmn/archive/{hash}.tar.zst", format: "tar+zstd" },
  { type: "tree", url: "https://author.example/cmn/tree/{hash}.json", blob_url: "https://author.example/cmn/blob/{blob_hash}", path_url: "https://author.example/cmn/tree/{hash}/{path}" },
  { type: "taste", url: "https://author.example/cmn/taste/{hash}.json" },
];
const S = h("resolved spore"), B = h("resolved blob");
vector("domain_entry", "01-substrate: domain entry structure, signature, and endpoint resolution." + signedNote, [
  { id: "all_endpoints", cmn: cmnEntry({ endpoints }), expected_valid: true, resolve: { hash: S, blob_hash: B, path: "docs/a b#1.md" }, expected_urls: {
    mycelium: `https://author.example/cmn/mycelium/${S}.json`, spore: `https://author.example/cmn/spore/${S}.json`, archive: `https://author.example/cmn/archive/${S}.tar.zst`,
    tree: `https://author.example/cmn/tree/${S}.json`, blob: `https://author.example/cmn/blob/${B}`, path: `https://author.example/cmn/tree/${S}/docs/a%20b%231.md`, taste: `https://author.example/cmn/taste/${S}.json` } },
  { id: "taste_only", cmn: cmnEntry({ endpoints: endpoints.slice(4) }), expected_valid: true, resolve: { hash: S }, expected_urls: { taste: `https://author.example/cmn/taste/${S}.json`, spore: null } },
  { id: "unknown_fields_are_signed_and_ignored", cmn: { ...cmnEntry({ future_field: { b: 1, a: [] }, endpoints: [{ type: "example.future", anything: true }] }), note: "outside core" }, expected_valid: true },
  { id: "changed_after_signing", cmn: (() => { const entry = cmnEntry({ endpoints }); entry.core = { ...entry.core, serial: 2 }; return entry; })(), expected_valid: false, error_code: "signature_invalid" },
  { id: "served_for_another_domain", cmn: cmnEntry({ endpoints }), request_domain: "other.example", expected_valid: false, error_code: "domain_mismatch" },
  { id: "serial_above_safe_integer", raw: jcs(cmnEntry({ serial: 7777777 })).replaceAll("7777777", "9007199254740992"), expected_valid: false, error_code: "integer_out_of_range" },
  { id: "duplicate_key", raw: jcs(cmnEntry({})).replace('"serial":1', '"serial":1,"serial":1'), expected_valid: false, error_code: "duplicate_json_key" },
], { test_keys });

// ---- 01 / 08 key rotation --------------------------------------------------------
const rotated = cmnEntry({ serial: 2, history: [retired(author, host, 2, 1000)] }, host);
const twoHops = cmnEntry({ serial: 9, history: [retired(author, host, 2, 1000), retired(host, third, 7, 5000)] }, third);
const noEffective = structuredClone(rotated.core);
delete noEffective.history[0].effective_serial;
const trust = (id, cmn, key, signed_at_epoch_ms, expected_trusted) => ({ id, cmn, key: key.public_key, signed_at_epoch_ms, expected_trusted });
const badHistory = (id, core, by) => ({ id, cmn: cmnEntry(core, by), expected_history_valid: false, error_code: "key_history_invalid" });
vector("key_rotation", "01-substrate §1.2.3: which keys a domain entry confirms for content declared at a given time, and which histories are invalid." + signedNote, [
  trust("current_key", cmnEntry({}), author, 1000, true),
  trust("unknown_key", cmnEntry({}), third, 1000, false),
  trust("retired_before_cutoff", rotated, author, 999, true),
  trust("retired_at_cutoff", rotated, author, 1000, true),
  trust("retired_after_cutoff", rotated, author, 1001, false),
  trust("retired_without_signing_time", rotated, author, null, false),
  trust("retired_after_later_serials", cmnEntry({ serial: 40, history: [retired(author, host, 2, 1000)] }, host), author, 1000, true),
  trust("two_hops_first_key", twoHops, author, 1000, true),
  trust("two_hops_second_key", twoHops, host, 5000, true),
  trust("revoked_even_when_backdated", cmnEntry({ serial: 2, history: [revoked(author, 1000)] }, host), author, 1, false),
  { id: "missing_effective_serial", cmn: { ...rotated, core: noEffective, core_signature: signJson(noEffective, host) }, expected_history_valid: false, error_code: "schema_invalid" },
  badHistory("duplicate_history_key", { serial: 3, history: [retired(author, host, 2, 1000), revoked(author, 2000)] }, host),
  badHistory("history_contains_current_key", { serial: 3, history: [revoked(host, 1000)] }, host),
  badHistory("effective_serial_after_current", { serial: 2, history: [retired(author, host, 3, 1000)] }, host),
  badHistory("effective_serial_not_increasing", { serial: 9, history: [retired(author, host, 7, 1000), retired(host, third, 7, 5000)] }, third),
  badHistory("rotation_signed_by_wrong_key", { serial: 2, history: [{ ...retired(author, host, 2, 1000), rotation_signature: retired(third, host, 2, 1000).rotation_signature }] }, host),
], { test_keys });

// ---- 01 domain-state pin ---------------------------------------------------------
const pinOf = entry => ({ serial: entry.core.serial, core_digest: b3(jcs(entry.core)), key: entry.core.key });
const first = cmnEntry({ serial: 5 });
const pin = (id, from, cmn, expected) => ({ id, pin: from && pinOf(from), cmn, ...(typeof expected === "string" && expected.startsWith("domain_") ? { error_code: expected } : { expected }) });
vector("domain_state_pin", "01-substrate §1.2.3: transitions of a client's pinned domain state." + signedNote, [
  pin("first_contact", null, first, "pinned"),
  pin("same_state", first, first, "unchanged"),
  pin("newer_serial", first, cmnEntry({ serial: 6 }), "advanced"),
  pin("rollback", first, cmnEntry({ serial: 4 }), "domain_state_rollback"),
  pin("equivocation", first, cmnEntry({ serial: 5, endpoints }), "domain_state_equivocation"),
  pin("jump_at_limit", first, cmnEntry({ serial: 1005 }), "advanced"),
  pin("jump_over_limit", first, cmnEntry({ serial: 1006 }), "domain_state_jump"),
  pin("proven_rotation", cmnEntry({}), rotated, "advanced"),
  pin("proven_rotation_two_hops", cmnEntry({}), twoHops, "advanced"),
  pin("unproven_rotation", first, cmnEntry({ serial: 6 }, third), "domain_key_rotation_unproven"),
  pin("revoked_key_proves_nothing", first, cmnEntry({ serial: 6, history: [revoked(author, 1000)] }, host), "domain_key_rotation_unproven"),
], { test_keys });

// ---- Capsules ----------------------------------------------------------------------
const myceliumCore = (fields = {}) => ({ cmn: "v1/mycelium", domain: "author.example", key: author.public_key, name: "author.example", synopsis: "", updated_at_epoch_ms: 1000, ...fields });
const tasteCore = (fields = {}) => ({ cmn: "v1/taste", domain: "taster.example", key: taster.public_key, target_uri: "cmn://author.example/" + S, verdict: "safe", tasted_at_epoch_ms: 1000, ...fields });
const own = spore(), replica = spore({}, { hostedBy: host, hostDomain: "host.example" });
const taste = seal("taste", tasteCore(), { by: taster }), mycelium = seal("mycelium", myceliumCore());
const capsule = (id, document, fields = {}) => ({ id, document, request_uri: document.capsule.uri, author_key: document.capsule.core.key, host_key: document.capsule.core.key, expected_valid: !fields.error_code, ...fields });
const minimal = seal("spore", without(sporeCore(), "id", "intent", "license", "mutations", "bonds"), { hosting });
const swapped = reseal(own, value => {
  value.core.tree.hash = treeRoot([{ path: "evil.sh", content: "evil\n" }]);
  value.uri = "cmn://author.example/" + signedCoreHash(value.core, value.core_signature);
}, host);
vector("capsule", "Two-layer signatures and URI hashes of spore, mycelium, and taste capsules. A verifier checks the document against request_uri, author_key, and host_key." + signedNote, [
  capsule("spore_self_hosted", own),
  capsule("spore_replicate", replica, { host_key: host.public_key }),
  capsule("mycelium", mycelium),
  capsule("taste", taste),
  capsule("spore_optional_fields_omitted", minimal),
  capsule("spore_empty_optional_arrays_are_different_bytes", spore({ intent: [], mutations: [], bonds: [] })),
  capsule("unknown_fields_are_signed_and_ignored", spore({ future_field: { z: null, a: ["é", 1] } }, { hosting: { ...hosting, future_hosting: true } })),
  capsule("mycelium_unknown_nutrient_fields", seal("mycelium", myceliumCore({ nutrients: [{ type: "lightning", offer: "lno1qgsq" }, { type: "future_network", handle: { a: 1 } }] }))),
  capsule("timestamp_at_safe_integer_limit", spore({ updated_at_epoch_ms: MAX_SAFE })),
  capsule("unknown_field_changed", reseal(spore({ future_field: 1 }), value => { value.core.future_field = 2; }), { error_code: "uri_hash_mismatch" }),
  capsule("author_key_not_confirmed", replica, { author_key: host.public_key, error_code: "key_untrusted" }),
  capsule("core_changed", reseal(own, value => { value.core.synopsis = "Tampered"; }), { error_code: "uri_hash_mismatch" }),
  capsule("content_swapped_by_host", swapped, { host_key: host.public_key, error_code: "signature_invalid" }),
  capsule("hosting_changed_without_resigning", { ...own, capsule: { ...own.capsule, access: "restricted" } }, { error_code: "signature_invalid" }),
  capsule("hosting_changed_keeps_uri", reseal(own, value => { value.access = "restricted"; value.replicable = false; })),
  capsule("uri_hash_is_not_the_core_hash", reseal(own, value => { value.uri = "cmn://author.example/" + S; }), { error_code: "uri_hash_mismatch" }),
  capsule("another_object_returned", own, { request_uri: "cmn://author.example/" + S, error_code: "uri_mismatch" }),
  capsule("another_host_returned", replica, { request_uri: own.capsule.uri, host_key: host.public_key, error_code: "uri_mismatch" }),
  capsule("another_kind_requested", mycelium, { request_uri: mycelium.capsule.uri.replace("/mycelium/", "/"), error_code: "uri_mismatch" }),
  capsule("core_of_another_type", seal("spore", { ...sporeCore(), cmn: "v1/mycelium" }, { hosting }), { error_code: "schema_invalid" }),
  capsule("missing_access", seal("spore", sporeCore(), { hosting: without(hosting, "access") }), { error_code: "schema_invalid" }),
  capsule("missing_replicable", seal("spore", sporeCore(), { hosting: without(hosting, "replicable") }), { error_code: "schema_invalid" }),
  capsule("missing_tree_hash", spore({ tree: { algorithm: "tree_blake3_nfc" } }), { error_code: "schema_invalid" }),
  capsule("missing_size", seal("spore", without(sporeCore(), "size_bytes"), { hosting }), { error_code: "schema_invalid" }),
], { test_keys });

// ---- 02 mycelium ----------------------------------------------------------------------
const listed = seal("mycelium", myceliumCore({
  name: "Author", synopsis: "Conformance publisher", bio: "# Author",
  nutrients: [{ type: "lightning", offer: "lno1qgsq", label: "BOLT12" }, { type: "future_network", handle: "author.example" }],
  spores: [{ id: "one", hash: h("one"), name: "One", synopsis: "First" }, { hash: h("two"), name: "Two" }],
  tastes: [{ hash: h("report"), target_uri: "cmn://author.example/" + h("one") }],
}));
const stamp = (at, label) => ({ hash: h(label), updated_at_epoch_ms: at });
vector("mycelium", "02-mycelium: directory content, and which of two states is current when there is no cmn.json to decide." + signedNote, [
  { id: "directory", mycelium: listed, expected_valid: true, expected_spore_hashes: [h("one"), h("two")], expected_taste_targets: ["cmn://author.example/" + h("one")], expected_nutrient_types: ["lightning", "future_network"] },
  { id: "nothing_listed", mycelium, expected_valid: true, expected_spore_hashes: [], expected_taste_targets: [], expected_nutrient_types: [] },
  { id: "hash_listed_twice", mycelium: seal("mycelium", myceliumCore({ spores: [{ id: "a", hash: h("one"), name: "A" }, { id: "b", hash: h("one"), name: "B" }] })), expected_valid: false, error_code: "duplicate_spore_hash" },
  { id: "order_newer", current: stamp(10, "a"), offered: stamp(11, "b"), expected_order: "newer" },
  { id: "order_duplicate", current: stamp(10, "a"), offered: stamp(10, "a"), expected_order: "duplicate" },
  { id: "order_conflict", current: stamp(10, "a"), offered: stamp(10, "b"), expected_order: "conflict" },
  { id: "order_stale", current: stamp(10, "a"), offered: stamp(9, "b"), expected_order: "stale" },
], { test_keys });

// ---- 03 spore ----------------------------------------------------------------------------
const uri = (domain, label) => `cmn://${domain}/${h(label)}`;
const bonded = spore({ bonds: [
  { relation: "follows", uri: uri("root.example", "root") },
  { relation: "spawned_from", uri: uri("parent.example", "parent") },
  { relation: "follows", uri: uri("strain.example", "strain"), id: "strain-parent", reason: "Implements it", with: { chains: [8453] } },
] }, { hosting: { ...hosting, dist: [{ type: "archive" }, { type: "tree" }, { type: "git", url: "https://git.example/author/signed-test", ref: "v1" }, { type: "example.p2p", topic: "x" }] } });
const content = (id, files, fields = {}, result = {}) => ({ id, files, spore: spore({ size_bytes: sizeOf(files), ...fields, tree: { algorithm: "tree_blake3_nfc", hash: treeRoot(files), ...fields.tree } }), expected_content_valid: !result.error_code, ...result });
const media = [{ path: "ep01.mp4", content: "video bytes" }, { path: "spore.core.json", content: "{}\n" }];
vector("spore", "03-spore: bonds and distribution of a spore, and the check of delivered files against core.tree and core.size_bytes." + signedNote, [
  { id: "bonds_and_distribution", spore: bonded, expected_dist_types: ["archive", "tree", "git", "example.p2p"], expected_followed_uris: [uri("root.example", "root"), uri("strain.example", "strain")], expected_spawned_from_uri: uri("parent.example", "parent") },
  content("content_matches", basicFiles),
  content("content_with_entry", media, { tree: { entry: "ep01.mp4", media_type: "video/mp4" } }),
  { ...content("content_empty_with_zero_size", []), files: [] },
  { ...content("content_changed", basicFiles, {}, { error_code: "tree_hash_mismatch" }), files: [{ path: "README.md", content: "hellO\n" }, basicFiles[1]] },
  { ...content("extra_file_delivered", basicFiles, {}, { error_code: "tree_hash_mismatch" }), files: [...basicFiles, { path: ".gitignore", content: "*\n" }] },
  content("size_wrong", basicFiles, { size_bytes: 1 }, { error_code: "size_mismatch" }),
  content("size_zero_is_not_a_wildcard", basicFiles, { size_bytes: 0 }, { error_code: "size_mismatch" }),
  content("entry_missing", basicFiles, { tree: { entry: "index.html" } }, { error_code: "tree_entry_missing" }),
], { test_keys });

// ---- 03 tree hash and listing ----------------------------------------------------------------
const tree = (id, entries, fields = {}) => ({ id, entries, expect_ok: true, root_hash: treeRoot(entries.filter(entry => !entry.directory)), size_bytes: sizeOf(entries.filter(entry => !entry.directory)), ...fields });
const treeError = (id, entries, error_code) => ({ id, entries, expect_ok: false, error_code });
const large = "0123456789abcdef".repeat(300);
vector("tree_blake3_nfc", "03-spore §4.6: root hash of a set of files. An entry with directory: true is an empty directory.", [
  tree("basic", basicFiles),
  tree("no_files", []),
  tree("empty_file", [{ path: "empty", content: "" }]),
  tree("executable_bit_changes_hash", [basicFiles[0], { ...basicFiles[1], executable: true }]),
  tree("empty_directories_are_pruned", [...basicFiles, { path: "empty", directory: true }, { path: "src/deep/empty", directory: true }]),
  tree("ignore_files_are_ordinary_content", [{ path: ".gitignore", content: "*.log\n" }, { path: "app.log", content: "kept\n" }]),
  tree("file_larger_than_one_blake3_chunk", [{ path: "large.bin", content: large }]),
  tree("sorted_by_utf8_bytes", ["b", "a.txt", "a", "Z", "é", "\u{1F344}", "\uFF21"].map(path => ({ path, content: path }))),
  tree("nfd_name_hashes_as_nfc", [{ path: "cafe\u0301.txt", content: "x\n" }], { same_root_as: treeRoot([{ path: "caf\u00e9.txt", content: "x\n" }]) }),
  tree("compatibility_glyphs_do_not_conflict", [{ path: "A", content: "1" }, { path: "\uFF21", content: "2" }]),
  treeError("nfc_conflict", [{ path: "caf\u00e9.txt", content: "nfc\n" }, { path: "cafe\u0301.txt", content: "nfd\n" }], "filename_nfc_conflict"),
  treeError("case_conflict", [{ path: "File.txt", content: "upper\n" }, { path: "file.txt", content: "lower\n" }], "filename_portable_conflict"),
  treeError("full_case_fold_conflict", [{ path: "Ma\u00dfe.txt", content: "eszett\n" }, { path: "MASSE.txt", content: "ascii\n" }], "filename_portable_conflict"),
  treeError("file_and_directory_conflict", [{ path: "foo", content: "file\n" }, { path: "FOO/bar.txt", content: "child\n" }], "filename_portable_conflict"),
  treeError("parent_segment", [{ path: "a/../b", content: "x" }], "filename_invalid"),
  treeError("empty_segment", [{ path: "a//b", content: "x" }], "filename_invalid"),
  treeError("absolute_path", [{ path: "/a", content: "x" }], "filename_invalid"),
  treeError("backslash", [{ path: "a\\b", content: "x" }], "filename_invalid"),
  treeError("unassigned_code_point", [{ path: "a\u0378", content: "x" }], "filename_unassigned"),
  treeError("private_use_code_point", [{ path: "a\uE000", content: "x" }], "filename_unassigned"),
]);
const good = listing([...media, { path: "bin/run", content: "#!/bin/sh\n", executable: true }]);
const listed2 = (id, change, error_code) => { const value = structuredClone(good); change(value); return { id, listing: value, expect_ok: !error_code, ...(error_code && { error_code }) }; };
vector("tree_listing", "03-spore §5.2: a tree listing is accepted only when the hash rebuilt from its files, and their total size, match the listing.", [
  listed2("valid", () => {}),
  listed2("unknown_fields_are_ignored", value => { value.future = 1; value.files[0].media_type = "video/mp4"; }),
  { id: "no_files", listing: listing([]), expect_ok: true },
  listed2("file_hash_changed", value => { value.files[0].hash = h("other"); }, "tree_hash_mismatch"),
  listed2("file_removed", value => { value.size_bytes -= value.files.pop().size_bytes; }, "tree_hash_mismatch"),
  listed2("mode_changed", value => { value.files[0].mode = "100644"; }, "tree_hash_mismatch"),
  listed2("total_size_wrong", value => { value.size_bytes += 1; }, "size_mismatch"),
  listed2("not_sorted", value => { value.files.reverse(); }, "tree_listing_unsorted"),
  listed2("path_escapes", value => { value.files[0].path = "../run"; }, "schema_invalid"),
  listed2("symlink_mode", value => { value.files[0].mode = "120000"; }, "schema_invalid"),
  listed2("path_not_nfc", value => { value.files = [{ ...value.files[0], path: "cafe\u0301" }]; value.size_bytes = value.files[0].size_bytes; }, "filename_not_nfc"),
]);

// ---- 03 / 05 bonds -----------------------------------------------------------------------------
const node = (name, ...bonds) => ({ uri: uri(name + ".example", name), bonds: bonds.map(([relation, target]) => ({ relation, uri: uri(target + ".example", target) })) });
const edge = (from, relation, to, depth) => ({ from: uri(from + ".example", from), relation, to: uri(to + ".example", to), depth });
const chain = [node("grandchild", ["spawned_from", "child"]), node("child", ["spawned_from", "parent"]), node("parent")];
const app = [node("app", ["spawned_from", "template"], ["depends_on", "lib"], ["follows", "strain"])];
const walk = (id, graph, start, direction, relation, max_depth, expected_edges, expected_truncated = false) =>
  ({ id, graph, query: { start: uri(start + ".example", start), direction, ...(relation && { relation }), max_depth }, expected_edges, expected_truncated });
vector("bond_traversal", "03-spore §2.4: breadth-first traversal of the bond graph. A result is a set of directed edges, always written in the direction the bond was declared. A relation filter applies to every edge followed. Edge order is not significant.", [
  walk("direct_outbound", chain, "child", "outbound", "spawned_from", 1, [edge("child", "spawned_from", "parent", 1)]),
  walk("two_hops", chain, "grandchild", "outbound", "spawned_from", 10, [edge("grandchild", "spawned_from", "child", 1), edge("child", "spawned_from", "parent", 2)]),
  walk("depth_limit", chain, "grandchild", "outbound", "spawned_from", 1, [edge("grandchild", "spawned_from", "child", 1)], true),
  walk("inbound", [node("fork1", ["spawned_from", "original"]), node("fork2", ["spawned_from", "original"]), node("original")], "original", "inbound", "spawned_from", 1, [edge("fork1", "spawned_from", "original", 1), edge("fork2", "spawned_from", "original", 1)]),
  walk("outbound_follows", app, "app", "outbound", "follows", 1, [edge("app", "follows", "strain", 1)]),
  walk("filter_applies_to_the_edge_not_the_target", [...app, node("strain", ["extends", "root"])], "app", "outbound", "follows", 1, [edge("app", "follows", "strain", 1)]),
  walk("unfiltered", app, "app", "outbound", null, 1, [edge("app", "spawned_from", "template", 1), edge("app", "depends_on", "lib", 1), edge("app", "follows", "strain", 1)]),
  walk("two_relations_to_one_target", [node("a", ["follows", "b"], ["depends_on", "b"])], "a", "outbound", null, 1, [edge("a", "follows", "b", 1), edge("a", "depends_on", "b", 1)]),
  walk("cycle", [node("a", ["depends_on", "b"]), node("b", ["depends_on", "a"])], "a", "outbound", "depends_on", 10, [edge("a", "depends_on", "b", 1), edge("b", "depends_on", "a", 2)]),
]);
const root = uri("root.example", "root"), parent = uri("strain.example", "strain");
const strain = (id, bonds, fields) => ({ id, spore: spore({ bonds }), accepted_root_uris: [root], ...fields });
vector("strain", "05-strain: extends and follows are read from the direct bonds only." + signedNote, [
  strain("child_extends_root_and_parent", [{ relation: "extends", uri: root }, { relation: "extends", uri: parent }], { required_extends: [root, parent], expected_is_strain_definition: true, expected_extends_all: true }),
  strain("follower_is_not_a_strain", [{ relation: "follows", uri: parent }], { required_extends: [parent], expected_is_strain_definition: false, expected_extends_all: false }),
  strain("parent_must_be_declared", [{ relation: "extends", uri: root }], { required_extends: [root, parent], expected_is_strain_definition: true, expected_extends_all: false }),
], { test_keys });

// ---- 04 taste ------------------------------------------------------------------------------------
const report = (taster_domain, target_uri, verdict, tasted_at_epoch_ms) => ({ hash: h([taster_domain, target_uri, verdict, tasted_at_epoch_ms].join()), taster_domain, target_uri, verdict, tasted_at_epoch_ms });
const T = h("target"), at = domain => `cmn://${domain}/${T}`;
const effective = (taster_domain, target, verdict) => ({ taster_domain, target, verdict });
vector("taste", "04-taste §3: effective verdicts, one per taster domain and target. target is the content hash, or the domain URI for a domain target. The result does not depend on the order of reports.", [
  { id: "newest_wins", reports: [report("alice.example", at("author.example"), "safe", 10), report("alice.example", at("author.example"), "toxic", 20)], expected: [effective("alice.example", T, "toxic")] },
  { id: "replayed_old_report_does_not_win", reports: [report("alice.example", at("author.example"), "toxic", 20), report("alice.example", at("author.example"), "safe", 10)], expected: [effective("alice.example", T, "toxic")] },
  { id: "mirrors_of_one_hash_are_one_target", reports: [report("alice.example", at("author.example"), "safe", 10), report("alice.example", at("mirror.example"), "fresh", 20)], expected: [effective("alice.example", T, "fresh")] },
  { id: "same_time_takes_the_worse_verdict", reports: [report("alice.example", at("author.example"), "rotten", 10), report("alice.example", at("author.example"), "sweet", 10)], expected: [effective("alice.example", T, "rotten")] },
  { id: "tasters_are_independent", reports: [report("alice.example", at("author.example"), "safe", 10), report("bob.example", at("author.example"), "toxic", 5)], expected: [effective("alice.example", T, "safe"), effective("bob.example", T, "toxic")] },
  { id: "domain_target", reports: [report("alice.example", "cmn://author.example", "sweet", 10)], expected: [effective("alice.example", "cmn://author.example", "sweet")] },
]);

// ---- 06 URI and transport ----------------------------------------------------------------------------
const uriOk = (id, value) => ({ id, uri: value, parse_ok: true });
const uriBad = (id, value, error_code) => ({ id, uri: value, parse_ok: false, error_code });
const X = h("uri");
vector("uri", "06-uri: parsing. A valid URI has exactly one spelling, so there is nothing to normalize.", [
  uriOk("domain", "cmn://example.com"), uriOk("spore", "cmn://example.com/" + X), uriOk("mycelium", "cmn://example.com/mycelium/" + X), uriOk("taste", "cmn://example.com/taste/" + X),
  uriBad("domain_trailing_slash", "cmn://example.com/", "invalid_path"),
  uriBad("spore_trailing_slash", `cmn://example.com/${X}/`, "invalid_path"),
  uriBad("unknown_kind", "cmn://example.com/other/" + X, "invalid_path"),
  uriBad("query", `cmn://example.com/${X}?a=b`, "invalid_hash"),
  uriBad("http_scheme", "http://example.com/" + X, "invalid_scheme"),
  uriBad("uppercase_scheme", "CMN://example.com", "invalid_scheme"),
  uriBad("not_a_hash", "cmn://example.com/not-a-hash", "invalid_hash"),
  uriBad("unknown_hash_algorithm", "cmn://example.com/sha256." + X.slice(3), "unsupported_algorithm"),
  uriBad("hash_too_short", "cmn://example.com/b3." + base58(blake3("x").subarray(0, 30)), "invalid_hash"),
  uriBad("hash_too_long", "cmn://example.com/b3." + base58(Buffer.concat([blake3("x"), Buffer.from([1])])), "invalid_hash"),
  uriBad("single_label_domain", "cmn://example/" + X, "invalid_domain"),
  uriBad("uppercase_domain", "cmn://EXAMPLE.com/" + X, "invalid_domain"),
  uriBad("port", "cmn://example.com:443", "invalid_domain"),
  uriBad("missing_mycelium_hash", "cmn://example.com/mycelium", "missing_hash"),
  uriBad("missing_taste_hash", "cmn://example.com/taste/", "missing_hash"),
]);
const url = (id, value, error_code) => ({ id, url: value, valid: !error_code, ...(error_code && { error_code }) });
vector("transport_url", "01-substrate §3.2: URLs an HTTP client may request.", [
  url("https", "https://example.com/cmn/spore/x.json"),
  url("https_onion", "https://exampleonionaddress.onion/x"),
  url("http_onion", "http://exampleonionaddress.onion/x"),
  url("http_i2p", "http://example.i2p/x"),
  url("http", "http://example.com/x", "insecure_url"),
  url("http_onion_lookalike", "http://example.onion.example.com/x", "insecure_url"),
  url("file", "file:///etc/passwd", "insecure_url"),
  url("ftp", "ftp://example.com/x", "insecure_url"),
  url("credentials_in_url", "https://user:password@example.com/x", "invalid_url"),
  url("relative", "/cmn/spore/x.json", "invalid_url"),
]);

// ---- 07 registry ------------------------------------------------------------------------------------------
const pqAuthor = testMldsa87Key(85);
const value = (id, kind, text, error_code) => ({ id, kind, value: text, accepted: !error_code, ...(error_code && { error_code }) });
const payload = length => base58(Buffer.alloc(length, 7));
vector("algorithm_registry", "07-algorithm-registry: accepted identifiers, payload lengths, and lifecycle statuses.", [
  value("hash_b3", "hash", X),
  value("key_mldsa87", "key", pqAuthor.public_key), value("signature_mldsa87", "signature", signText("x", pqAuthor)),
  value("key_ed25519", "key", author.public_key), value("signature_ed25519", "signature", signText("x", author)),
  value("tree_algorithm", "tree", "tree_blake3_nfc"), value("archive_format", "archive", "tar+zstd"),
  value("hash_unknown", "hash", "sha256." + X.slice(3), "unsupported_algorithm"),
  value("key_unknown", "key", "rsa." + payload(32), "unsupported_algorithm"),
  value("signature_unknown", "signature", "rsa." + payload(64), "unsupported_algorithm"),
  value("tree_unknown", "tree", "merkle_blake3", "unsupported_algorithm"),
  value("tree_replaced_before_v1", "tree", "blob_tree_blake3_nfc", "unsupported_algorithm"),
  value("archive_unknown", "archive", "zip", "unsupported_algorithm"),
  value("hash_wrong_length", "hash", "b3." + payload(31), "invalid_hash"),
  value("key_mldsa87_wrong_length", "key", "mldsa87." + payload(32), "invalid_key"),
  value("signature_mldsa87_wrong_length", "signature", "mldsa87." + payload(64), "invalid_signature"),
  value("key_wrong_length", "key", "ed25519." + payload(33), "invalid_key"),
  value("signature_wrong_length", "signature", "ed25519." + payload(32), "invalid_signature"),
  value("hash_not_base58", "hash", "b3.0OIl", "invalid_hash"),
  { id: "status_active", registry_status: "active", may_publish: true, may_verify: true },
  { id: "status_verify_only", registry_status: "verify_only", may_publish: false, may_verify: true },
  { id: "status_compromised", registry_status: "compromised", may_publish: false, may_verify: false },
]);

for (const [name, document] of Object.entries(vectors)) writeFileSync(new URL(`vectors/${name}.json`, import.meta.url), JSON.stringify(document, null, 2) + "\n");
const names = readdirSync(new URL("vectors/", import.meta.url)).filter(name => name.endsWith(".json")).map(name => name.slice(0, -5)).sort();
writeFileSync(new URL("manifest.json", import.meta.url), JSON.stringify({ version: "cmn-conformance-v1", vectors: Object.fromEntries(names.map(name => [name, `vectors/${name}.json`])) }, null, 2) + "\n");
