//! R3 A1: TARGET-1 targets on the Mollusk backend of the pinned Framework revision.
//!
//! The escrow test uses the Framework fixture programs in `TOKENSCOPE_PROGRAM_DIR`.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokenscope_executor::{
    Harness, derive_address,
    r3::{
        mollusk::{MolluskBackend, capture_fixture},
        progress::Discard,
    },
};
use tokenscope_model::{
    MintSpec,
    evidence_view::Evidence,
    r3::{
        ContractError, Digest as RecordDigest, Id,
        execution_v2::{
            BackendError, ExecutionBackend, ExecutionControl, ExecutionEnvelope, ExecutionLimits,
            ExecutionObservation, ExecutionRecord, OutcomeKind, Producer, SessionId,
        },
    },
};
use tokenscope_scan::{
    FrameworkRevisionError,
    r3::{
        local,
        target::{self, Expectation, ResolvedTarget, TargetError, TransactionVersion},
    },
    verify_framework_revision,
};

/// The cumulative Framework revision that A1 adopts.
const FRAMEWORK: &str = "e9dce4452252cfa9515c90eebb10eb190497d7d9";
const LOCK: &[u8] = include_bytes!("../../../Cargo.lock");
const LEDGER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/r3/share-ledger/target.json"
);
const CEILING: u64 = 1_400_000;

struct Control {
    cancel: bool,
}

const GO: Control = Control { cancel: false };

impl ExecutionControl for Control {
    fn cancellation_requested(&self) -> bool {
        self.cancel
    }
    fn remaining_ms(&self) -> u64 {
        u64::MAX
    }
}

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// A backend with one session on the target's starting state.
fn session(target: &ResolvedTarget) -> (MolluskBackend, SessionId) {
    let (fixture, blobs) = local::fixture(target).unwrap();
    let mut backend = MolluskBackend::new(blobs, Some(&sha(LOCK))).unwrap();
    let id = backend
        .prepare(&fixture, &ExecutionLimits::local(CEILING))
        .unwrap();
    (backend, id)
}

fn run(
    backend: &mut MolluskBackend,
    id: SessionId,
    target: &ResolvedTarget,
    transaction: usize,
    control: &Control,
) -> Result<ExecutionObservation, BackendError> {
    let (fixture, _) = local::fixture(target).unwrap();
    let declared = &target.manifest.transactions[transaction].transaction;
    let request = local::request(&*backend, &fixture, declared, CEILING).unwrap();
    backend.execute(id, &request, control, &Discard)
}

fn changed(observation: &ExecutionObservation) -> Vec<String> {
    let accounts = observation.accounts.value().unwrap();
    accounts
        .iter()
        .filter(|a| a.before != a.after)
        .map(|a| a.address.to_string())
        .collect()
}

#[test]
fn another_framework_revision_is_refused() {
    let locked = verify_framework_revision(LOCK, FRAMEWORK).unwrap();
    assert_eq!(
        locked.packages,
        [
            "tokenscope-adapter",
            "tokenscope-executor",
            "tokenscope-model"
        ]
    );
    let old = "6bebbbe66237f4e060e849f9aefde1b90339fa49";
    assert!(matches!(
        verify_framework_revision(LOCK, old),
        Err(FrameworkRevisionError::Mismatch { .. })
    ));
}

#[test]
fn the_owned_target_runs_as_declared() {
    let ledger = target::resolve(Path::new(LEDGER)).unwrap();
    let (mut backend, id) = session(&ledger);
    let start = backend.snapshot(id).unwrap();
    let mut rejections = 0;
    for (i, checked) in ledger.manifest.transactions.iter().enumerate() {
        backend.restore(id, &start).unwrap();
        let observation = run(&mut backend, id, &ledger, i, &GO).unwrap();
        match &checked.transaction.expect {
            Expectation::Success(effects) => {
                assert_eq!(observation.outcome.kind, OutcomeKind::Executed);
                let expected: Vec<&String> = effects.iter().map(|e| &e.address).collect();
                assert_eq!(changed(&observation).iter().collect::<Vec<_>>(), expected);
            }
            Expectation::Rejection(_) => {
                rejections += 1;
                assert_eq!(observation.outcome.kind, OutcomeKind::ExecutionFailed);
                assert!(changed(&observation).is_empty());
            }
        }
    }
    assert_eq!(rejections, 1);
}

#[test]
fn what_cannot_run_is_not_a_result() {
    let spec: Value = serde_json::from_slice(&std::fs::read(LEDGER).unwrap()).unwrap();
    let root = Path::new(LEDGER).parent().unwrap();
    let resolve = |spec: &Value| target::resolve_in(spec.to_string().as_bytes(), root);
    let refusal = |target: &ResolvedTarget| {
        let (mut backend, id) = session(target);
        let error = run(&mut backend, id, target, 0, &GO).unwrap_err();
        (error.outcome, error.code.to_string())
    };

    let mut other = spec.clone();
    other["schema_version"] = json!(2);
    assert_eq!(resolve(&other), Err(TargetError::UnsupportedSchema));

    let ledger = resolve(&spec).unwrap();
    let mut v0 = ledger.clone();
    v0.manifest.transactions[0].transaction.version = TransactionVersion::V0;
    let (outcome, code) = refusal(&v0);
    assert_eq!(
        (outcome, code.as_str()),
        (OutcomeKind::Unsupported, "unsupported_capability")
    );

    // Without one of its accounts the target still resolves, and the transaction is unresolved.
    let mut short = spec.clone();
    short["accounts"].as_array_mut().unwrap().remove(0);
    let short = resolve(&short).unwrap();
    assert_eq!(local::fixture(&short).unwrap().0.missing.len(), 1);
    let (outcome, code) = refusal(&short);
    assert_eq!(
        (outcome, code.as_str()),
        (OutcomeKind::SetupError, "missing_account")
    );

    // A manifest whose fixture was changed after it was written is not run.
    let mut tampered = ledger;
    tampered.manifest.fixture["accounts"][0]["lamports"] = json!("1");
    assert!(matches!(
        local::fixture(&tampered),
        Err(ContractError::Invalid {
            field: "fixture_sha256",
            ..
        })
    ));
}

/// A new directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("r3-a1-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// Write `bytes` and return the TARGET-1 reference to them.
    fn file(&self, name: &str, bytes: &[u8]) -> Value {
        std::fs::write(self.0.join(name), bytes).unwrap();
        json!({"file": name, "sha256": sha(bytes)})
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The owned demo escrow before `initialize`, written as a TARGET-1 target from the accounts that
/// the Framework harness sets up.
fn escrow(flavor: &str) -> ResolvedTarget {
    let programs = PathBuf::from(
        std::env::var_os("TOKENSCOPE_PROGRAM_DIR")
            .expect("set TOKENSCOPE_PROGRAM_DIR to the verified Framework fixture directory"),
    );
    let elf = std::fs::read(programs.join(format!("demo_escrow_{flavor}.so"))).unwrap();
    let program = derive_address(&format!("program/demo-escrow-{flavor}"));

    let mut harness = Harness::new();
    harness.load_program(&program, &elf);
    let mint = harness
        .create_mint(
            "mint",
            &MintSpec {
                decimals: 6,
                transfer_fee: None,
            },
        )
        .unwrap();
    let state = harness
        .create_owned_account("state", 105, &program)
        .unwrap();
    let (authority, _) =
        solana_pubkey::Pubkey::find_program_address(&[b"escrow", state.as_ref()], &program);
    let vault = harness
        .create_token_account("vault", &mint, &authority)
        .unwrap();
    let (fixture, blobs) = capture_fixture(&harness, &[(program, &elf)]).unwrap();

    let dir = Dir::new(flavor);
    let depositor = derive_address("depositor").to_string();
    let mut accounts: Vec<Value> = fixture
        .accounts
        .iter()
        .enumerate()
        .map(|(i, account)| {
            let data = account
                .blob
                .as_ref()
                .map(|blob| dir.file(&format!("{i}.bin"), &blobs[blob]));
            json!({
                "address": account.address, "owner": account.owner,
                "lamports": account.lamports, "rent_epoch": account.rent_epoch,
                "executable": account.executable, "data": data,
            })
        })
        .collect();
    accounts.push(json!({
        "address": depositor, "owner": "11111111111111111111111111111111",
        "lamports": "1000000000", "rent_epoch": "0", "executable": false, "data": null,
    }));
    let role = |address: String, signer: bool, writable: bool| json!({"address": address, "signer": signer, "writable": writable});
    let spec = json!({
        "schema": target::TARGET_SCHEMA,
        "schema_version": 1,
        "target_id": format!("tokenscope/demo-escrow-{flavor}"),
        "program": {
            "id": program.to_string(), "cluster": null,
            "loader": "BPFLoaderUpgradeab1e11111111111111111111111",
        },
        "artifact": dir.file("program.so", &elf),
        "source": null,
        "declaration": null,
        "dependencies": [],
        "accounts": accounts,
        "clock": fixture.clock.value(),
        "capture": null,
        "transactions": [{
            "name": "initialize",
            "version": "legacy",
            "payer": depositor,
            "signers": [depositor],
            "lookup_tables": [],
            "instructions": [{
                "program": program.to_string(),
                "accounts": [
                    role(state.to_string(), false, true),
                    role(depositor.clone(), true, false),
                    role(mint.to_string(), false, false),
                    role(vault.to_string(), false, false),
                ],
                "data_hex": "00",
            }],
            "expect": {"success": []},
        }],
    });
    std::fs::write(dir.0.join("target.json"), spec.to_string()).unwrap();
    target::resolve(&dir.0.join("target.json")).unwrap()
}

#[test]
fn of_two_escrow_runs_one_is_cancelled_and_the_other_is_reopened() {
    let (first, second) = (escrow("vulnerable"), escrow("corrected"));
    let (mut cancelled, cancelled_id) = session(&first);
    let (mut finished, finished_id) = session(&second);

    let start = cancelled.snapshot(cancelled_id).unwrap();
    let stop = Control { cancel: true };
    let error = run(&mut cancelled, cancelled_id, &first, 0, &stop).unwrap_err();
    assert_eq!(error.outcome, OutcomeKind::Cancelled);
    assert_eq!(cancelled.snapshot(cancelled_id).unwrap(), start);

    let observation = run(&mut finished, finished_id, &second, 0, &GO).unwrap();
    assert_eq!(observation.outcome.kind, OutcomeKind::Executed);
    assert!(!changed(&observation).is_empty());

    let id = |text: &str| Id::try_from(text).unwrap();
    let mut envelope = ExecutionEnvelope::new(
        Producer {
            name: id("tokenscope-scan"),
            version: id(env!("CARGO_PKG_VERSION")),
            revision: Evidence::Unknown,
        },
        ExecutionRecord::Observation(Box::new(observation.clone())),
    );
    envelope.target_sha256 =
        Evidence::observed(RecordDigest::try_from(second.manifest.target_sha256.as_str()).unwrap());
    let dir = Dir::new("saved");
    let saved = dir.0.join("observation.json");
    std::fs::write(&saved, envelope.to_json()).unwrap();
    drop((cancelled, finished));

    // Reconnect: only the saved file is left.
    let text = std::fs::read_to_string(&saved).unwrap();
    let opened = ExecutionEnvelope::from_json(&text).unwrap();
    assert_eq!(opened, envelope);
    let ExecutionRecord::Observation(record) = &opened.body else {
        panic!("not an observation");
    };
    assert_eq!(record.digest(), observation.digest());

    let newer = text.replace("\"schema_version\":2", "\"schema_version\":3");
    assert_ne!(newer, text);
    assert!(ExecutionEnvelope::from_json(&newer).is_err());
}
