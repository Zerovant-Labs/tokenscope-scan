//! Anchor, legacy Anchor, Codama and manual descriptions of one interface.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokenscope_scan::r3::{
    declarations::{decode, dependencies},
    target::{self, Declaration, FileRef, Origin},
};

const LEDGER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/r3/share-ledger"
);
const PROGRAM: &str = "Bwc4q5v4HfYkA27FbWZBXNdGy2Gn9ud3ShWab8gRHZgd";
const SYSTEM: &str = "11111111111111111111111111111111";
const TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn discriminator() -> Vec<u8> {
    Sha256::digest("global:make_offer")[..8].to_vec()
}

fn file() -> FileRef {
    FileRef {
        file: "idl.json".into(),
        sha256: "0".repeat(64),
    }
}

fn anchor(idl: &Value) -> Result<Declaration, target::TargetError> {
    decode(
        Origin::AnchorIdl(file()),
        idl.to_string().as_bytes(),
        PROGRAM,
    )
}

fn codama(idl: &Value) -> Result<Declaration, target::TargetError> {
    decode(
        Origin::CodamaIdl(file()),
        idl.to_string().as_bytes(),
        PROGRAM,
    )
}

fn anchor_030() -> Value {
    json!({
        "address": PROGRAM,
        "metadata": {"name": "demo", "spec": "0.1.0"},
        "instructions": [{
            "name": "make_offer",
            "discriminator": discriminator(),
            "accounts": [
                {"name": "maker", "signer": true, "writable": true},
                {"name": "offer", "writable": true, "pda": {"seeds": [
                    {"kind": "const", "value": b"offer"},
                    {"kind": "account", "path": "maker"},
                    {"kind": "arg", "path": "offer_id"},
                ]}},
                {"name": "token_program", "address": TOKEN},
            ],
            "args": [
                {"name": "offer_id", "type": "u64"},
                {"name": "terms", "type": {"defined": {"name": "Terms"}}},
            ],
        }],
        "types": [{"name": "Terms", "type": {"kind": "struct", "fields": [
            {"name": "amount", "type": "u64"},
            {"name": "memo_hash", "type": {"array": ["u8", 32]}},
        ]}}],
    })
}

fn anchor_legacy() -> Value {
    json!({
        "version": "0.1.0",
        "name": "demo",
        "instructions": [{
            "name": "makeOffer",
            "accounts": [
                {"name": "maker", "isSigner": true, "isMut": true},
                {"name": "offer", "isSigner": false, "isMut": true, "pda": {"seeds": [
                    {"kind": "const", "type": "string", "value": "offer"},
                    {"kind": "account", "type": "publicKey", "path": "maker"},
                    {"kind": "arg", "type": "u64", "path": "offerId"},
                ]}},
                {"name": "tokenProgram", "isSigner": false, "isMut": false, "address": TOKEN},
            ],
            "args": [
                {"name": "offerId", "type": "u64"},
                {"name": "terms", "type": {"defined": "Terms"}},
            ],
        }],
        "types": [{"name": "Terms", "type": {"kind": "struct", "fields": [
            {"name": "amount", "type": "u64"},
            {"name": "memoHash", "type": {"array": ["u8", 32]}},
        ]}}],
    })
}

fn number(format: &str) -> Value {
    json!({"kind": "numberTypeNode", "format": format, "endian": "le"})
}

fn codama_root(program: Value) -> Value {
    json!({"kind": "rootNode", "standard": "codama", "version": "1.2.0", "program": program})
}

fn codama_offer() -> Value {
    let data = bs58::encode(discriminator()).into_string();
    codama_root(json!({
        "kind": "programNode",
        "publicKey": PROGRAM,
        "pdas": [{"kind": "pdaNode", "name": "offer", "seeds": [
            {"kind": "constantPdaSeedNode",
             "type": {"kind": "stringTypeNode", "encoding": "utf8"},
             "value": {"kind": "stringValueNode", "string": "offer"}},
            {"kind": "variablePdaSeedNode", "name": "maker",
             "type": {"kind": "publicKeyTypeNode"}},
            {"kind": "variablePdaSeedNode", "name": "offerId", "type": number("u64")},
        ]}],
        "definedTypes": [{"name": "terms", "type": {"kind": "structTypeNode", "fields": [
            {"name": "amount", "type": number("u64")},
            {"name": "memoHash", "type": {"kind": "fixedSizeTypeNode", "size": 32,
                "type": {"kind": "bytesTypeNode"}}},
        ]}}],
        "instructions": [{
            "name": "makeOffer",
            "discriminators": [
                {"kind": "fieldDiscriminatorNode", "name": "discriminator", "offset": 0},
            ],
            "accounts": [
                {"name": "maker", "isSigner": true, "isWritable": true},
                {"name": "offer", "isSigner": false, "isWritable": true, "defaultValue": {
                    "kind": "pdaValueNode",
                    "pda": {"kind": "pdaLinkNode", "name": "offer"},
                    "seeds": [
                        {"name": "maker",
                         "value": {"kind": "accountValueNode", "name": "maker"}},
                        {"name": "offerId",
                         "value": {"kind": "argumentValueNode", "name": "offerId"}},
                    ]}},
                {"name": "tokenProgram", "isSigner": false, "isWritable": false,
                 "defaultValue": {"kind": "publicKeyValueNode", "publicKey": TOKEN}},
            ],
            "arguments": [
                {"name": "discriminator",
                 "type": {"kind": "fixedSizeTypeNode", "size": 8,
                          "type": {"kind": "bytesTypeNode"}},
                 "defaultValue": {"kind": "bytesValueNode", "data": data, "encoding": "base58"}},
                {"name": "offerId", "type": number("u64")},
                {"name": "terms", "type": {"kind": "definedTypeLinkNode", "name": "terms"}},
            ],
        }],
    }))
}

fn manual() -> Value {
    let field = |name: &str, ty: Value| json!({"name": name, "type": ty});
    let account = |name: &str, signer: bool, writable: bool, address: Value, pda: Value| json!({"name": name, "signer": signer, "writable": writable, "address": address, "pda": pda});
    json!([{
        "name": "make_offer",
        "discriminator_hex": discriminator().iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "args": [
            field("offer_id", json!("u64")),
            field("terms", json!({"struct": [
                field("amount", json!("u64")),
                field("memo_hash", json!({"bytes": 32})),
            ]})),
        ],
        "accounts": [
            account("maker", true, true, Value::Null, Value::Null),
            account("offer", false, true, Value::Null, json!({"program": null, "seeds": [
                {"const": "6f66666572"}, {"account": "maker"}, {"arg": "offer_id"},
            ]})),
            account("token_program", false, false, json!(TOKEN), Value::Null),
        ],
    }])
}

#[test]
fn equivalent_descriptions_decode_to_the_same_call_roles() {
    let expected = manual();
    for decoded in [
        anchor(&anchor_030()),
        anchor(&anchor_legacy()),
        codama(&codama_offer()),
    ] {
        let decoded = decoded.unwrap();
        assert_eq!(
            serde_json::to_value(&decoded.instructions).unwrap(),
            expected
        );
        assert!(decoded.omitted.is_empty());
        assert_eq!(
            dependencies(&decoded).into_iter().collect::<Vec<_>>(),
            [TOKEN]
        );
    }
}

#[test]
fn what_cannot_be_expressed_is_omitted_with_a_reason() {
    let add = |idl: &mut Value, pointer: &str, ix: Value| {
        idl.pointer_mut(pointer)
            .unwrap()
            .as_array_mut()
            .unwrap()
            .push(ix);
    };
    let ix = |name: &str, byte: u8, accounts: Value, args: Value| json!({"name": name, "discriminator": [byte], "accounts": accounts, "args": args});
    let mut idl = anchor_030();
    for (name, byte, accounts, args) in [
        (
            "text",
            1,
            json!([]),
            json!([{"name": "v", "type": "string"}]),
        ),
        (
            "maybe",
            2,
            json!([{"name": "a", "optional": true}]),
            json!([]),
        ),
        (
            "from_data",
            3,
            json!([{"name": "a", "pda": {"seeds": [{"kind": "account", "path": "a.owner"}]}}]),
            json!([]),
        ),
        (
            "cycle",
            4,
            json!([]),
            json!([{"name": "v", "type": {"defined": {"name": "Loop"}}}]),
        ),
    ] {
        add(&mut idl, "/instructions", ix(name, byte, accounts, args));
    }
    add(
        &mut idl,
        "/types",
        json!({"name": "Loop", "type": {"kind": "struct", "fields": [
            {"name": "a", "type": {"defined": {"name": "Loop"}}},
            {"name": "b", "type": {"defined": {"name": "Loop"}}},
        ]}}),
    );
    add(
        &mut idl,
        "/instructions",
        json!({"name": "unmarked", "accounts": [], "args": []}),
    );
    let decoded = anchor(&idl).unwrap();
    let omitted: Vec<&str> = decoded.omitted.iter().map(|o| o.name.as_str()).collect();
    assert_eq!(omitted, ["text", "maybe", "from_data", "cycle", "unmarked"]);
    assert_eq!(decoded.instructions.len(), 1);

    // A camelCase name with digits does not say where the underscores were.
    let mut legacy = anchor_legacy();
    add(
        &mut legacy,
        "/instructions",
        json!({"name": "swapV2", "accounts": [], "args": []}),
    );
    assert_eq!(anchor(&legacy).unwrap().omitted[0].name, "swap_v2");

    // Unknown Codama nodes.
    for (pointer, node) in [
        (
            "/program/instructions/0/arguments/1/type",
            json!({"kind": "optionTypeNode"}),
        ),
        (
            "/program/instructions/0/accounts/2/defaultValue",
            json!({"kind": "resolverValueNode"}),
        ),
    ] {
        let mut idl = codama_offer();
        let mut other = idl["program"]["instructions"][0].clone();
        other["name"] = "other".into();
        other["arguments"][0]["defaultValue"]["data"] = "11111111".into();
        *idl.pointer_mut(pointer).unwrap() = node;
        add(&mut idl, "/program/instructions", other);
        let decoded = codama(&idl).unwrap();
        assert_eq!(decoded.omitted[0].name, "make_offer", "{pointer}");
        assert_eq!(decoded.instructions[0].name, "other");
    }
}

#[test]
fn an_idl_that_needs_a_manual_declaration_is_refused() {
    let code = |result: Result<Declaration, target::TargetError>| result.unwrap_err().code();

    let mut ambiguous = anchor_030();
    let mut twin = ambiguous["instructions"][0].clone();
    twin["name"] = "twin".into();
    twin["discriminator"] = json!(discriminator()[..4]);
    ambiguous["instructions"].as_array_mut().unwrap().push(twin);
    assert_eq!(code(anchor(&ambiguous)), "unsupported");

    let mut other = anchor_030();
    other["address"] = SYSTEM.into();
    assert_eq!(code(anchor(&other)), "identity_mismatch");

    // A Shank IDL of a native program looks like legacy Anchor with other discriminators.
    let mut shank = anchor_legacy();
    shank["metadata"] = json!({"origin": "shank", "address": PROGRAM});
    assert_eq!(code(anchor(&shank)), "unsupported");

    let mut empty = codama_offer();
    empty["program"]["instructions"][0]["discriminators"] = json!([]);
    assert_eq!(code(codama(&empty)), "unsupported");

    assert_eq!(code(codama(&anchor_030())), "unsupported");
    assert_eq!(code(anchor(&json!({}))), "unsupported");
}

/// The owned native program: its manual declaration and a Codama file of it give the same matches.
#[test]
fn a_resolved_target_carries_exactly_what_the_idl_decodes_to() {
    let dir = std::env::temp_dir().join(format!("r3-s03-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for entry in std::fs::read_dir(LEDGER).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            std::fs::copy(&path, dir.join(path.file_name().unwrap())).unwrap();
        }
    }
    let mut spec: Value =
        serde_json::from_slice(&std::fs::read(dir.join("target.json")).unwrap()).unwrap();
    // The source sits in a subdirectory and plays no part here.
    spec["source"] = Value::Null;
    let resolve = |spec: &Value| target::resolve_in(spec.to_string().as_bytes(), &dir);
    let manual = resolve(&spec).unwrap().manifest;

    let instruction = |name: &str, byte: u8| {
        json!({
            "name": name,
            "discriminators": [
                {"kind": "fieldDiscriminatorNode", "name": "discriminator", "offset": 0},
            ],
            "accounts": [
                {"name": "issued", "isSigner": false, "isWritable": true},
                {"name": "reported", "isSigner": false, "isWritable": true},
            ],
            "arguments": [
                {"name": "discriminator", "type": number("u8"),
                 "defaultValue": {"kind": "numberValueNode", "number": byte}},
                {"name": "amount", "type": number("u8")},
            ],
        })
    };
    let idl = codama_root(json!({"publicKey": PROGRAM, "instructions": [
        instruction("recordPlain", 0),
        instruction("recordAdjusted", 1),
    ]}))
    .to_string();
    std::fs::write(dir.join("idl.json"), &idl).unwrap();
    spec["declaration"]["origin"] =
        json!({"codama_idl": {"file": "idl.json", "sha256": sha(idl.as_bytes())}});
    let decoded = resolve(&spec).unwrap().manifest;
    assert_eq!(decoded.transactions, manual.transactions);
    assert!(decoded.limitations.iter().any(|l| l.contains("IDL file")));

    // The spec cannot claim more, less or other than the file says.
    spec["declaration"]["instructions"][0]["accounts"][0]["writable"] = false.into();
    assert_eq!(resolve(&spec).unwrap_err().code(), "identity_mismatch");

    std::fs::remove_dir_all(&dir).unwrap();
}
