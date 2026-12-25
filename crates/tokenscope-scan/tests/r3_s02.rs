//! R3 S02: bounded account snapshots, their limitations and the TARGET-1 setup made from them.

use std::{
    cell::Cell,
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokenscope_executor::r3::{
    mollusk::MolluskBackend,
    progress::{Discard, ProgressEmitter},
};
use tokenscope_model::r3::{
    Id,
    execution_v2::{ExecutionBackend, ExecutionControl, ExecutionLimits, ExecutionObservation},
    progress::OperationKind,
};
use tokenscope_scan::{
    classify::{BPF_LOADER_UPGRADEABLE, NATIVE_LOADER, SYSTEM_PROGRAM, SYSVAR_OWNER},
    id::Cluster,
    r3::{
        hydration::{Captured, Gap, Relation, Snapshot, SnapshotError, capture},
        local,
        target::{self, ResolvedTarget},
    },
    rpc::{AccountSource, FinalizedAccounts, HttpRpc, RpcAccount, RpcError},
};

const LEDGER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/r3/share-ledger/target.json"
);
const CLOCK: &str = "SysvarC1ock11111111111111111111111111111111";
const NOW: u64 = 1_700_000_100;

struct Control(bool);

impl ExecutionControl for Control {
    fn cancellation_requested(&self) -> bool {
        self.0
    }
    fn remaining_ms(&self) -> u64 {
        u64::MAX
    }
}

/// A source over a fixed account map. Each call is at the next slot when `advance` is set.
#[derive(Default)]
struct Chain {
    accounts: BTreeMap<String, RpcAccount>,
    advance: bool,
    fail: bool,
    calls: Cell<u64>,
}

impl AccountSource for Chain {
    fn get_account(&self, _: Cluster, _: &str) -> Result<Option<RpcAccount>, RpcError> {
        panic!("a capture reads only at the finalized commitment")
    }

    fn get_finalized_accounts(
        &self,
        _: Cluster,
        addresses: &[String],
    ) -> Result<FinalizedAccounts, RpcError> {
        let call = self.calls.get();
        self.calls.set(call + 1);
        if self.fail {
            return Err(RpcError {
                cluster: "devnet".into(),
                detail: "https://rpc.invalid/?api-key=secret refused".into(),
            });
        }
        Ok(FinalizedAccounts {
            slot: 500 + if self.advance { call } else { 0 },
            accounts: addresses
                .iter()
                .map(|a| self.accounts.get(a).cloned())
                .collect(),
        })
    }
}

fn account(owner: &str, executable: bool, data: Vec<u8>) -> RpcAccount {
    RpcAccount {
        owner: owner.into(),
        executable,
        lamports: 946_560,
        data,
    }
}

fn address(n: u16) -> String {
    let mut bytes = [9u8; 32];
    bytes[..2].copy_from_slice(&n.to_le_bytes());
    bs58::encode(bytes).into_string()
}

fn run_capture(chain: &dyn AccountSource, addresses: &[String]) -> Captured {
    capture(
        chain,
        Cluster::Devnet,
        addresses,
        NOW,
        &Control(false),
        &mut ProgressEmitter::new(OperationKind::Discovery, &Discard),
    )
    .unwrap()
}

fn gaps(snapshot: &Snapshot) -> Vec<(Gap, Option<&str>)> {
    snapshot
        .limitations
        .iter()
        .filter(|l| {
            !matches!(
                l.code,
                Gap::CpiDependenciesNotDiscovered | Gap::RentEpochNotRead
            )
        })
        .map(|l| (l.code, l.address.as_deref()))
        .collect()
}

/// The owned share ledger as if it were deployed: program, ProgramData, its accounts and the clock.
fn deployed(owned: &ResolvedTarget) -> (Chain, String) {
    let program = owned.manifest.program.id.clone();
    let (fixture, blobs) = local::fixture(owned).unwrap();
    let fixture = serde_json::to_value(&fixture).unwrap();
    let blob = |v: &Value| {
        v.as_str()
            .map_or_else(Vec::new, |b| blobs[&Id::try_from(b).unwrap()].clone())
    };
    let mut chain = Chain::default();
    for a in fixture["accounts"].as_array().unwrap() {
        chain.accounts.insert(
            a["address"].as_str().unwrap().into(),
            RpcAccount {
                lamports: a["lamports"].as_str().unwrap().parse().unwrap(),
                ..account(a["owner"].as_str().unwrap(), false, blob(&a["blob"]))
            },
        );
    }
    let programdata = address(1);
    let mut pointer = vec![2, 0, 0, 0];
    pointer.extend(bs58::decode(&programdata).into_vec().unwrap());
    let mut data = vec![3, 0, 0, 0];
    data.extend(42u64.to_le_bytes());
    data.push(1);
    data.extend([7u8; 32]);
    data.extend(blob(&fixture["programs"][0]["blob"]));
    let mut clock = Vec::new();
    for field in [1u64, 0, 0, 0, 1_700_000_000] {
        clock.extend(field.to_le_bytes());
    }
    for (address, value) in [
        (
            program.clone(),
            account(BPF_LOADER_UPGRADEABLE, true, pointer),
        ),
        (
            programdata.clone(),
            account(BPF_LOADER_UPGRADEABLE, false, data),
        ),
        (CLOCK.into(), account(SYSVAR_OWNER, false, clock)),
    ] {
        chain.accounts.insert(address, value);
    }
    (chain, programdata)
}

/// A new directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("r3-s02-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn execute(target: &ResolvedTarget) -> Vec<ExecutionObservation> {
    let (fixture, blobs) = local::fixture(target).unwrap();
    let lock = format!(
        "{:x}",
        Sha256::digest(include_bytes!("../../../Cargo.lock"))
    );
    let mut backend = MolluskBackend::new(blobs, Some(&lock)).unwrap();
    let id = backend
        .prepare(&fixture, &ExecutionLimits::local(1_400_000))
        .unwrap();
    let start = backend.snapshot(id).unwrap();
    target
        .manifest
        .transactions
        .iter()
        .map(|checked| {
            backend.restore(id, &start).unwrap();
            let request =
                local::request(&backend, &fixture, &checked.transaction, 1_400_000).unwrap();
            backend
                .execute(id, &request, &Control(false), &Discard)
                .unwrap()
        })
        .collect()
}

#[test]
fn the_owned_program_hydrates_and_runs_like_its_declared_setup() {
    let owned = target::resolve(Path::new(LEDGER)).unwrap();
    let (chain, programdata) = deployed(&owned);
    let program = owned.manifest.program.id.clone();

    // The same target without a setup: the manifest names what has to be read.
    let mut bare: Value = serde_json::from_slice(&std::fs::read(LEDGER).unwrap()).unwrap();
    for (field, value) in [
        ("artifact", Value::Null),
        ("source", Value::Null),
        ("clock", Value::Null),
        ("accounts", json!([])),
    ] {
        bare[field] = value;
    }
    let dir = Dir::new("hydrate");
    let bare = bare.to_string();
    let unhydrated = target::resolve_in(bare.as_bytes(), &dir.0).unwrap();
    let missing: Vec<String> = local::fixture(&unhydrated)
        .unwrap()
        .0
        .missing
        .iter()
        .map(|m| m.address.to_string())
        .collect();

    let captured = run_capture(&chain, &missing);
    let snapshot = &captured.snapshot;
    assert_eq!(snapshot.slot, Some(500));
    assert_eq!(gaps(snapshot), []);
    // One pass finds the ProgramData, the second reads everything at one slot.
    assert_eq!((snapshot.rpc_calls, chain.calls.get()), (2, 2));
    let deployment = snapshot
        .accounts
        .iter()
        .find(|a| a.address == program)
        .and_then(|a| a.program.as_ref())
        .unwrap();
    let artifact = owned.manifest.artifact.as_ref().unwrap();
    assert_eq!(deployment.elf_sha256, artifact.sha256);
    assert_eq!(deployment.normalized_sha256, artifact.normalized_sha256);
    assert_eq!(deployment.deploy_slot, Some(42));
    assert_eq!(
        deployment.upgrade_authority,
        Some(bs58::encode([7u8; 32]).into_string())
    );
    assert!(snapshot.edges.iter().any(|e| {
        e.from == program && e.relation == Relation::ProgramData && e.to == programdata
    }));
    assert!(snapshot.edges.iter().any(|e| {
        e.from == program && e.relation == Relation::OwnedBy && e.to == BPF_LOADER_UPGRADEABLE
    }));
    assert_eq!(
        Snapshot::from_json(&snapshot.to_json()).as_ref(),
        Ok(snapshot)
    );

    let spec = target::TargetSpec::from_json(bare.as_bytes()).unwrap();
    let hydrated = captured.hydrate(&spec, &dir.0, NOW, 60).unwrap();
    let hydrated = target::resolve_in(&serde_json::to_vec(&hydrated).unwrap(), &dir.0).unwrap();
    let fixture = local::fixture(&hydrated).unwrap().0;
    assert_eq!(fixture.missing, []);
    assert_eq!(fixture.slot.value().map(|s| s.0), Some(500));
    assert_eq!(hydrated.manifest.artifact, owned.manifest.artifact);

    let changes = |observations: Vec<ExecutionObservation>| -> Vec<_> {
        observations
            .into_iter()
            .map(|o| (o.outcome.kind, o.accounts))
            .collect()
    };
    assert_eq!(changes(execute(&hydrated)), changes(execute(&owned)));
}

#[test]
fn each_limitation_is_distinct_and_no_setup_is_made_from_a_weak_capture() {
    let spec = target::TargetSpec::from_json(&std::fs::read(LEDGER).unwrap()).unwrap();
    let dir = Dir::new("limits");
    let refused = |captured: &Captured, now| captured.hydrate(&spec, &dir.0, now, 60).map(drop);
    let mut chain = Chain::default();
    chain
        .accounts
        .insert(address(2), account(SYSTEM_PROGRAM, false, Vec::new()));
    let wanted = [address(2), address(3)];

    let coherent = run_capture(&chain, &wanted);
    assert_eq!(coherent.snapshot.slot, Some(500));
    // The clock is not in this chain.
    assert_eq!(
        gaps(&coherent.snapshot),
        [
            (Gap::AbsentAccount, Some(address(3).as_str())),
            (Gap::AbsentAccount, Some(CLOCK)),
        ]
    );
    let expired = |now| {
        let limitations = coherent.snapshot.limitations_at(now, 60);
        limitations.iter().any(|l| l.code == Gap::Expired)
    };
    assert!(!expired(NOW + 60));
    assert!(expired(NOW + 61) && expired(NOW - 1));
    assert_eq!(refused(&coherent, NOW + 61), Err(SnapshotError::Expired));

    // More than one batch, and the chain moves between them.
    let many: Vec<String> = (100..220).map(address).collect();
    let mixed = run_capture(
        &Chain {
            advance: true,
            ..Chain::default()
        },
        &many,
    );
    assert_eq!(mixed.snapshot.slot, None);
    assert!(gaps(&mixed.snapshot).contains(&(Gap::MixedSlots, None)));
    assert_eq!(refused(&mixed, NOW), Err(SnapshotError::Incoherent));

    let failed = run_capture(
        &Chain {
            fail: true,
            ..Chain::default()
        },
        &wanted,
    );
    assert_eq!(failed.snapshot.slot, None);
    assert!(
        gaps(&failed.snapshot)
            .iter()
            .all(|(code, _)| *code == Gap::ProviderError)
    );
    assert_eq!(gaps(&failed.snapshot).len(), 3);
    assert!(
        !String::from_utf8(failed.snapshot.to_json())
            .unwrap()
            .contains("secret")
    );
    assert_eq!(refused(&failed, NOW), Err(SnapshotError::Incoherent));
}

#[test]
fn what_is_not_supported_is_named() {
    let mut chain = Chain::default();
    let (builtin, headless, sbf) = (address(4), address(5), address(6));
    chain.accounts.insert(
        builtin.clone(),
        account(NATIVE_LOADER, true, b"native".to_vec()),
    );
    let mut pointer = vec![2, 0, 0, 0];
    pointer.extend(bs58::decode(address(7)).into_vec().unwrap());
    chain.accounts.insert(
        headless.clone(),
        account(BPF_LOADER_UPGRADEABLE, true, pointer),
    );
    // An account brings its owner program with it.
    chain
        .accounts
        .insert(address(8), account(&sbf, false, vec![1]));
    let captured = run_capture(&chain, &[builtin.clone(), headless.clone(), address(8)]);
    let found = gaps(&captured.snapshot);
    for expected in [
        (Gap::NoBytecode, Some(builtin.as_str())),
        (Gap::MissingProgramData, Some(headless.as_str())),
        (Gap::AbsentAccount, Some(sbf.as_str())),
    ] {
        assert!(found.contains(&expected), "{expected:?} in {found:?}");
    }
    assert!(!found.contains(&(Gap::NoBytecode, Some(headless.as_str()))));

    let calls = chain.calls.get();
    let attempt = |addresses: &[String], cancel| {
        let mut progress = ProgressEmitter::new(OperationKind::Discovery, &Discard);
        capture(
            &chain,
            Cluster::Devnet,
            addresses,
            NOW,
            &Control(cancel),
            &mut progress,
        )
        .map(drop)
    };
    assert_eq!(attempt(&[builtin], true), Err(SnapshotError::Cancelled));
    assert_eq!(
        attempt(&["x".into()], false),
        Err(SnapshotError::InvalidAddress)
    );
    let too_many: Vec<String> = (0..256).map(address).collect();
    assert_eq!(
        attempt(&too_many, false),
        Err(SnapshotError::TooManyAccounts)
    );
    assert_eq!(chain.calls.get(), calls);

    let mut other = captured.snapshot.clone();
    other.schema_version = 2;
    assert_eq!(
        Snapshot::from_json(&other.to_json()),
        Err(SnapshotError::UnsupportedSchema)
    );
}

#[test]
fn http_reads_use_one_read_only_method() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/?api-key=secret", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        // The capture answers, and then a status that is not retried.
        for status in ["200 OK", "403 Forbidden"] {
            let mut stream = listener.accept().unwrap().0;
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut line, mut length) = (String::new(), 0);
            while reader.read_line(&mut line).unwrap() > 2 {
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            seen.push(serde_json::from_slice::<Value>(&body).unwrap());
            let reply = json!({"jsonrpc": "2.0", "id": 1, "result": {
                "context": {"slot": 9}, "value": [null]}})
            .to_string();
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
        }
        seen
    });
    let rpc = HttpRpc::with_endpoint(Cluster::Devnet, url);
    assert_eq!(run_capture(&rpc, &[]).snapshot.slot, Some(9));
    let refused = run_capture(&rpc, &[]).snapshot;
    assert_eq!(gaps(&refused), [(Gap::ProviderError, Some(CLOCK))]);
    assert!(
        !String::from_utf8(refused.to_json())
            .unwrap()
            .contains("secret")
    );
    for request in server.join().unwrap() {
        assert_eq!(request["method"], "getMultipleAccounts");
        assert_eq!(request["params"][1]["commitment"], "finalized");
    }
}
