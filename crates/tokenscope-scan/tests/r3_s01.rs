//! TARGET-1 against its frozen schema and fixtures, and the owned share-ledger target.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokenscope_model::evidence_view::Evidence;
use tokenscope_scan::{
    product,
    r3::target::{self, ResolvedTarget, TargetError, TargetManifest},
};

const SCHEMA: &str = include_str!("../../../contracts/r3/TARGET-1.json");
const VALID: &str = include_str!("../../../fixtures/r3/TARGET-1/valid.json");
const INVALID: &str = include_str!("../../../fixtures/r3/TARGET-1/invalid.json");
const EXEC_REFERENCE: &str = include_str!("../../../fixtures/r3/exec-1-fixture-reference.json");
const LEDGER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/r3/share-ledger"
);

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn object(value: &Value) -> &Map<String, Value> {
    value.as_object().unwrap()
}

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// A new directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("r3-s01-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// A directory with the files of `valid.json`.
    fn with_files(name: &str) -> Self {
        let dir = Self::new(name);
        dir.add(&parse(VALID)["files"]);
        dir
    }

    fn add(&self, files: &Value) {
        for (file, hex) in files.as_object().into_iter().flatten() {
            let path = self.0.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, unhex(text(hex))).unwrap();
        }
    }

    fn resolve(&self, spec: &Value) -> Result<ResolvedTarget, TargetError> {
        target::resolve_in(canonical(spec).as_bytes(), &self.0)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn canonical(value: &Value) -> String {
    target::canonical_json(value)
}

fn patched(base: &Value, case: &Value) -> Value {
    let mut out = base.clone();
    for (pointer, value) in case["set"].as_object().into_iter().flatten() {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        match out.pointer_mut(parent).unwrap() {
            Value::Object(map) => drop(map.insert(key.into(), value.clone())),
            Value::Array(items) => items[key.parse::<usize>().unwrap()] = value.clone(),
            other => panic!("{other}"),
        }
    }
    for pointer in case["remove"].as_array().into_iter().flatten() {
        let (parent, key) = text(pointer).rsplit_once('/').unwrap();
        match out.pointer_mut(parent).unwrap() {
            Value::Object(map) => assert!(map.remove(key).is_some()),
            Value::Array(items) => drop(items.remove(key.parse().unwrap())),
            other => panic!("{other}"),
        }
    }
    out
}

/// The JSON Schema keywords that the contract uses, except `pattern`, which the reader owns.
fn conforms(value: &Value, schema: &Value, root: &Value) -> Result<(), String> {
    for (keyword, rule) in object(schema) {
        let holds = match keyword.as_str() {
            "$ref" => {
                let target = root.pointer(text(rule).strip_prefix('#').unwrap()).unwrap();
                conforms(value, target, root)?;
                true
            }
            "oneOf" => {
                let schemas = rule.as_array().unwrap().iter();
                schemas.filter(|s| conforms(value, s, root).is_ok()).count() == 1
            }
            "const" => value == rule,
            "enum" => rule.as_array().unwrap().contains(value),
            "type" => match text(rule) {
                "object" => value.is_object(),
                "array" => value.is_array(),
                "string" => value.is_string(),
                "integer" => value.is_u64(),
                "boolean" => value.is_boolean(),
                "null" => value.is_null(),
                other => panic!("type {other}"),
            },
            "required" => {
                let mut names = rule.as_array().unwrap().iter();
                names.all(|k| value.get(text(k)).is_some())
            }
            "properties" => {
                for (key, inner) in object(rule) {
                    if let Some(found) = value.get(key) {
                        conforms(found, inner, root).map_err(|e| format!("{key}: {e}"))?;
                    }
                }
                true
            }
            "additionalProperties" => value
                .as_object()
                .is_none_or(|map| map.keys().all(|k| schema["properties"].get(k).is_some())),
            "items" => {
                for item in value.as_array().into_iter().flatten() {
                    conforms(item, rule, root)?;
                }
                true
            }
            "minItems" => value
                .as_array()
                .is_none_or(|a| a.len() as u64 >= rule.as_u64().unwrap()),
            "maxItems" => value
                .as_array()
                .is_none_or(|a| a.len() as u64 <= rule.as_u64().unwrap()),
            "minimum" => value.as_u64() >= rule.as_u64(),
            "maximum" => value.as_u64() <= rule.as_u64(),
            "maxLength" => value
                .as_str()
                .is_none_or(|s| s.len() as u64 <= rule.as_u64().unwrap()),
            "pattern" | "description" | "title" | "$schema" | "$defs" => true,
            extension if extension.starts_with("x-") => true,
            other => panic!("keyword {other}"),
        };
        if !holds {
            return Err(format!("{keyword} {rule} refuses {value}"));
        }
    }
    Ok(())
}

#[test]
fn the_published_digest_covers_the_frozen_files() {
    let files = [
        ("contracts/r3/TARGET-1.json", SCHEMA),
        ("fixtures/r3/TARGET-1/invalid.json", INVALID),
        ("fixtures/r3/TARGET-1/valid.json", VALID),
    ];
    let lines: String = files
        .iter()
        .map(|(path, body)| format!("{path}\0{}\0{}\n", body.len(), sha(body.as_bytes())))
        .collect();
    assert_eq!(sha(lines.as_bytes()), target::TARGET_1_SHA256);
}

#[test]
fn every_valid_spec_resolves_to_its_manifest() {
    let (valid, schema) = (parse(VALID), parse(SCHEMA));
    let dir = Dir::with_files("valid");
    for (name, case) in object(&valid["cases"]) {
        for record in [&case["spec"], &case["manifest"]] {
            conforms(record, &schema, &schema).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        let resolved = dir
            .resolve(&case["spec"])
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut manifest = resolved.manifest.clone();
        manifest.producer = serde_json::from_value(case["manifest"]["producer"].clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&manifest).unwrap(),
            case["manifest"],
            "{name}"
        );
        assert_eq!(
            TargetManifest::from_json(&manifest.to_json()).unwrap(),
            manifest
        );
        // Every blob reference has its bytes, and no other bytes are carried.
        let fixture = &manifest.fixture;
        let lists = [&fixture["programs"], &fixture["accounts"]];
        let mut used: Vec<&str> = lists
            .iter()
            .flat_map(|l| l.as_array().unwrap())
            .filter_map(|e| e["blob"].as_str())
            .collect();
        used.sort_unstable();
        used.dedup();
        assert!(used.iter().eq(&resolved.blobs.keys().collect::<Vec<_>>()));
        for (blob, bytes) in &resolved.blobs {
            assert_eq!(*blob, format!("sha256:{}", sha(bytes)));
        }
    }
}

#[test]
fn every_invalid_input_is_refused_with_its_code() {
    let (valid, invalid) = (parse(VALID), parse(INVALID));
    let dir = Dir::with_files("invalid");
    let refused = |result: Result<(), TargetError>, case: &Value| {
        let error = result.expect_err(text(&case["name"]));
        assert_eq!(
            error.code(),
            text(&case["error"]),
            "{}: {error}",
            case["name"]
        );
        assert!(!error.to_string().chars().any(char::is_control));
    };
    for case in invalid["cases"].as_array().unwrap() {
        dir.add(&case["files"]);
        let base = &valid["cases"][text(&case["base"])]["spec"];
        refused(dir.resolve(&patched(base, case)).map(drop), case);
    }
    for case in invalid["manifests"].as_array().unwrap() {
        let base = &valid["cases"][text(&case["base"])]["manifest"];
        let bytes = canonical(&patched(base, case)) + "\n";
        refused(TargetManifest::from_json(bytes.as_bytes()).map(drop), case);
    }
    for case in invalid["raw"].as_array().unwrap() {
        let result = target::resolve_in(text(&case["text"]).as_bytes(), &dir.0);
        refused(result.map(drop), case);
    }
}

#[test]
fn hostile_bytes_and_sizes_are_refused() {
    let spec = &parse(VALID)["cases"]["complete"]["spec"];
    let dir = Dir::with_files("bounds");
    let code = |spec: &[u8]| target::resolve_in(spec, &dir.0).unwrap_err().code();

    let mut bytes = canonical(spec).into_bytes();
    let at = bytes.windows(9).position(|w| w == b"synthetic").unwrap();
    bytes[at] = 0xff;
    assert_eq!(code(&bytes), "malformed");
    assert_eq!(code(&vec![b' '; target::MAX_RECORD_BYTES + 1]), "too_large");
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert_eq!(code(deep.as_bytes()), "malformed");
    // Another field order is the same spec. A saved manifest has one form.
    let manifest = dir.resolve(spec).unwrap().manifest;
    let pretty = serde_json::to_vec_pretty(&manifest).unwrap();
    assert_eq!(
        TargetManifest::from_json(&pretty).unwrap_err().code(),
        "malformed"
    );

    // The size limit applies before the digest, and one byte below it is read.
    let big = dir.0.join("big.bin");
    for (len, expected) in [
        (target::MAX_FILE_BYTES + 1, "too_large"),
        (target::MAX_FILE_BYTES, "identity_mismatch"),
    ] {
        std::fs::File::create(&big)
            .unwrap()
            .set_len(len as u64)
            .unwrap();
        let mut spec = spec.clone();
        spec["accounts"][0]["data"]["file"] = "big.bin".into();
        assert_eq!(dir.resolve(&spec).unwrap_err().code(), expected);
    }
    // Seven files of 10 MiB pass the file limit and not the total.
    let digest = sha(&std::fs::read(&big).unwrap());
    let mut spec = spec.clone();
    let names: Vec<String> = (0..7).map(|i| format!("big-{i}.bin")).collect();
    for name in &names {
        std::fs::hard_link(&big, dir.0.join(name)).unwrap();
    }
    spec["source"]["files"] = names
        .iter()
        .map(|name| json!({"file": name, "sha256": digest}))
        .collect();
    assert_eq!(dir.resolve(&spec).unwrap_err().code(), "too_large");
}

#[cfg(unix)]
#[test]
fn symbolic_links_never_lead_out_of_the_target_directory() {
    use std::os::unix::fs::symlink;
    let spec = &parse(VALID)["cases"]["complete"]["spec"];
    let dir = Dir::with_files("links");
    symlink(dir.0.join("program.so"), dir.0.join("link.so")).unwrap();
    symlink(&dir.0, dir.0.join("sub")).unwrap();
    // The digest is right, so only the link can be the reason.
    for file in ["link.so", "sub/program.so"] {
        let mut spec = spec.clone();
        spec["artifact"]["file"] = file.into();
        assert_eq!(dir.resolve(&spec).unwrap_err().code(), "unsafe_path");
    }
}

#[test]
fn an_idl_origin_is_not_vouched_for_without_a_readable_idl() {
    let mut spec = parse(VALID)["cases"]["complete"]["spec"].clone();
    let dir = Dir::with_files("idl");
    spec["declaration"]["origin"] = json!({"anchor_idl": spec["artifact"]});
    conforms(&spec, &parse(SCHEMA), &parse(SCHEMA)).unwrap();
    // The file is the executable, not an IDL.
    assert_eq!(dir.resolve(&spec).unwrap_err().code(), "malformed");
}

#[test]
fn an_incomplete_interface_and_extra_accounts_become_limitations() {
    let mut spec = parse(VALID)["cases"]["complete"]["spec"].clone();
    let dir = Dir::with_files("limits");
    let accounts = spec["transactions"][0]["instructions"][0]["accounts"]
        .as_array_mut()
        .unwrap();
    accounts.push(accounts[2].clone());
    let extra = dir.resolve(&spec).unwrap().manifest;
    assert_eq!(extra.transactions[0].matched, [Some("deposit".into())]);
    assert!(extra.limitations.iter().any(|l| l.contains("1 undeclared")));

    spec["transactions"][0]["instructions"][0]["data_hex"] = "ff".into();
    spec["declaration"]["omitted"] =
        json!([{"name": "migrate", "reason": "Has a variable-length argument."}]);
    let partial = dir.resolve(&spec).unwrap().manifest;
    assert_eq!(partial.transactions[0].matched, [None]);
    assert!(partial.limitations.iter().any(|l| l.contains("incomplete")));
}

/// `exec-1-fixture-reference.json` is a copy of a frozen EXEC-1 record and its published digest.
#[test]
fn the_fixture_has_the_exec_1_form_and_digest() {
    let reference = parse(EXEC_REFERENCE);
    assert_eq!(
        target::record_digest("tokenscope.execution.v2/fixture", &reference["fixture"]),
        text(&reference["digest"])
    );
    let keys = |value: &Value| object(value).keys().cloned().collect::<Vec<_>>();
    let case = &parse(VALID)["cases"]["complete"]["manifest"]["fixture"];
    let theirs = &reference["fixture"];
    assert_eq!(keys(case), keys(theirs));
    for list in ["programs", "accounts", "missing"] {
        assert_eq!(keys(&case[list][0]), keys(&theirs[list][0]), "{list}");
    }
    assert_eq!(keys(&case["clock"]), keys(&theirs["clock"]));
    assert_eq!(
        keys(&case["clock"]["value"]),
        keys(&theirs["clock"]["value"])
    );
}

/// The owned share ledger: a real SBF build, its source, interface, accounts and transactions.
#[test]
fn the_owned_binary_and_source_resolve_to_their_declared_identities() {
    let path = Path::new(LEDGER).join("target.json");
    let resolved = target::resolve(&path).unwrap();
    let manifest = &resolved.manifest;
    let elf = std::fs::read(Path::new(LEDGER).join("demo_share_ledger_corrected.so")).unwrap();

    let artifact = manifest.artifact.as_ref().unwrap();
    assert_eq!(artifact.sha256, sha(&elf));
    let zeros = elf.iter().rev().take_while(|b| **b == 0).count();
    assert_eq!(
        artifact.normalized_sha256,
        sha(&elf[..elf.len() - zeros]),
        "the SCAN-V1 digest"
    );
    // The fixture loads the exact file. It ends in zero bytes, so the two digests differ.
    assert_ne!(artifact.sha256, artifact.normalized_sha256);
    let program = &manifest.fixture["programs"][0];
    assert_eq!(program["executable_sha256"], artifact.sha256.as_str());
    assert_eq!(resolved.blobs[text(&program["blob"])], elf);

    assert_eq!(
        manifest.source.as_ref().unwrap().program_id,
        Evidence::Absent
    );
    let matched: Vec<_> = manifest
        .transactions
        .iter()
        .map(|t| t.matched[0].as_deref().unwrap())
        .collect();
    assert_eq!(matched, ["record_plain", "record_adjusted", "record_plain"]);
    assert_eq!(manifest.fixture["missing"], json!([]));

    let output = product::target_manifest(&path).unwrap();
    assert_eq!(output.schema, target::MANIFEST_SCHEMA);
    assert_eq!(output.json, manifest.to_json());
    assert!(output.text.contains("limitation: The source was not built"));
    let absent = product::target_manifest(&Path::new(LEDGER).join("absent.json"));
    assert!(matches!(absent, Err(product::ProductError::Input(_))));

    // The name and the setup are not part of the target identity. The interface is.
    let bytes = std::fs::read(&path).unwrap();
    let identity = |edit: &dyn Fn(&mut Value)| {
        let mut spec: Value = serde_json::from_slice(&bytes).unwrap();
        edit(&mut spec);
        let resolved = target::resolve_in(spec.to_string().as_bytes(), Path::new(LEDGER)).unwrap();
        resolved.manifest.target_sha256
    };
    assert_eq!(
        identity(&|s| {
            s["target_id"] = "renamed".into();
            s["accounts"][2]["lamports"] = "7".into();
        }),
        manifest.target_sha256
    );
    assert_ne!(
        identity(&|s| s["declaration"]["instructions"][0]["name"] = "renamed".into()),
        manifest.target_sha256
    );
}
