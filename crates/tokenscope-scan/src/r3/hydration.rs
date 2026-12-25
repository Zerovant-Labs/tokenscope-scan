//! A bounded, read-only capture of on-chain accounts, and the TARGET-1 setup made from it.
//!
//! [`capture`] makes one kind of call, [`AccountSource::get_finalized_accounts`]. It adds the owner
//! program and the ProgramData of what it finds, and reads the whole set again, so that one context
//! slot can cover all of it. [`Captured::hydrate`] replaces the setup of a [`TargetSpec`] with the
//! accounts that were observed. It is the state at the time of the read, never an earlier one.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{ErrorKind, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokenscope_executor::r3::progress::ProgressEmitter;
use tokenscope_model::r3::{
    execution_v2::ExecutionControl,
    progress::{OperationState, ProgressStage},
};

use super::target::{
    self, AccountSpec, ClockSpec, Commitment, Dependency, FileRef, TargetSpec, canonical_json,
};
use crate::{
    classify::{
        self, AccountKind, BPF_LOADER_1, BPF_LOADER_2, BPF_LOADER_UPGRADEABLE, LOADER_V4,
        LOADER_V4_ELF_OFFSET, NATIVE_LOADER, PROGRAMDATA_ELF_OFFSET, SYSTEM_PROGRAM, SYSVAR_OWNER,
    },
    hex,
    id::Cluster,
    rpc::{AccountSource, RpcAccount},
    trim_elf,
};

/// `schema` of a [`Snapshot`].
pub const SNAPSHOT_SCHEMA: &str = "tokenscope.snapshot.v1";
/// The only `schema_version` that this build reads.
pub const SNAPSHOT_VERSION: u16 = 1;
/// Most accounts in one capture, the clock and the discovered programs included.
pub const MAX_ACCOUNTS: usize = target::MAX_ENTRIES;
/// Most addresses in one call: the limit of `getMultipleAccounts`.
pub const BATCH: usize = 100;
/// The one RPC method that [`capture`] uses, through `get_finalized_accounts`.
pub const RPC_METHOD: &str = "getMultipleAccounts";
/// Account, owner program and ProgramData need three.
const MAX_PASSES: usize = 4;
const CLOCK: &str = "SysvarC1ock11111111111111111111111111111111";

/// What a snapshot does not establish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    /// A read failed, so the account is unknown.
    ProviderError,
    /// The account does not exist.
    AbsentAccount,
    /// The accounts were read at different slots.
    MixedSlots,
    /// The capture is older than the caller allows.
    Expired,
    /// The account is over the size limit of one or of all accounts, and was left out.
    OverSizeLimit,
    /// A dependency was not read because the capture is full.
    OverAccountLimit,
    /// An executable account without SBF bytecode that this build can extract.
    NoBytecode,
    /// An upgradeable program without a readable ProgramData account.
    MissingProgramData,
    /// Programs that are only reached by CPI are not known.
    CpiDependenciesNotDiscovered,
    /// The source does not report rent epochs.
    RentEpochNotRead,
}

/// One [`Gap`], about one address or about the whole capture.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limitation {
    /// What is missing.
    pub code: Gap,
    /// Where. Null for the whole capture.
    pub address: Option<String>,
}

/// How two accounts depend on each other, as the account data states it. Nothing is inferred from
/// bytecode or from behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// The owner field. For a program it names the loader.
    OwnedBy,
    /// The ProgramData pointer of an upgradeable program.
    ProgramData,
}

/// A dependency between two accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    /// Dependent account.
    pub from: String,
    /// Kind.
    pub relation: Relation,
    /// What it depends on.
    pub to: String,
}

/// Bytecode and loader metadata of a program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    /// SHA-256 of the executable.
    pub elf_sha256: String,
    /// SHA-256 without trailing zero bytes: `elf_sha256` of a saved scan.
    pub normalized_sha256: String,
    /// Executable length.
    pub size_bytes: u64,
    /// Slot of the last deployment. Null when the loader does not record it.
    pub deploy_slot: Option<u64>,
    /// Who can replace the code. Null when nobody can.
    pub upgrade_authority: Option<String>,
}

/// One account that exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    /// Address.
    pub address: String,
    /// Context slot of the read.
    pub slot: u64,
    /// Owning program.
    pub owner: String,
    /// Balance as a decimal string.
    pub lamports: String,
    /// Executable flag.
    pub executable: bool,
    /// Data length.
    pub data_len: u64,
    /// SHA-256 of the data.
    pub data_sha256: String,
    /// Set for a program whose bytecode was extracted.
    pub program: Option<Program>,
}

/// The record of a capture. It holds digests, not account bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// [`SNAPSHOT_SCHEMA`].
    pub schema: String,
    /// [`SNAPSHOT_VERSION`].
    pub schema_version: u16,
    /// Cluster that was read. The endpoint is not recorded, it can hold a credential.
    pub cluster: Cluster,
    /// Always finalized.
    pub commitment: Commitment,
    /// When the capture started, in Unix seconds, from the caller's clock.
    pub captured_at_unix: u64,
    /// The one context slot of all reads. Null when there is none.
    pub slot: Option<u64>,
    /// [`RPC_METHOD`].
    pub rpc_method: String,
    /// Calls that were made.
    pub rpc_calls: u32,
    /// Addresses that the caller asked for, sorted.
    pub requested: Vec<String>,
    /// Accounts that exist, sorted by address.
    pub accounts: Vec<Account>,
    /// Dependencies, sorted by `from`.
    pub edges: Vec<Edge>,
    /// What the snapshot does not establish.
    pub limitations: Vec<Limitation>,
}

/// A snapshot and the bytes that it refers to. The bytes are private evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    /// The record.
    pub snapshot: Snapshot,
    /// Account data and executables by SHA-256.
    pub blobs: BTreeMap<String, Vec<u8>>,
}

/// Why there is no snapshot or no setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    /// Not a base58 address of 32 bytes.
    #[error("a requested value is not an address")]
    InvalidAddress,
    /// Over [`MAX_ACCOUNTS`].
    #[error("too many accounts for one capture")]
    TooManyAccounts,
    /// The caller cancelled.
    #[error("the capture was cancelled")]
    Cancelled,
    /// No time was left before a call.
    #[error("no time was left for the capture")]
    DeadlineExceeded,
    /// No single slot covers the accounts.
    #[error("the accounts were not all read at one slot")]
    Incoherent,
    /// Older than the caller allows, or from the caller's future.
    #[error("the capture has expired")]
    Expired,
    /// The target is on another cluster.
    #[error("the target declares another cluster")]
    ClusterMismatch,
    /// A file cannot be written.
    #[error("cannot write an account file")]
    Unwritable,
    /// Another schema or version.
    #[error("unsupported schema or version")]
    UnsupportedSchema,
    /// Not the canonical form of a snapshot, or its bytes are missing.
    #[error("malformed snapshot")]
    Malformed,
}

impl SnapshotError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidAddress => "invalid_address",
            Self::TooManyAccounts => "too_many_accounts",
            Self::Cancelled => "cancelled",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::Incoherent => "incoherent",
            Self::Expired => "expired",
            Self::ClusterMismatch => "cluster_mismatch",
            Self::Unwritable => "unwritable",
            Self::UnsupportedSchema => "unsupported_schema",
            Self::Malformed => "malformed",
        }
    }
}

fn is_address(text: &str) -> bool {
    text.len() <= 44
        && bs58::decode(text)
            .into_vec()
            .is_ok_and(|bytes| bytes.len() == 32)
}

fn sha(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Accounts that `account` cannot be used without.
fn needs(account: &RpcAccount) -> impl Iterator<Item = String> {
    let supplied = [
        SYSTEM_PROGRAM,
        NATIVE_LOADER,
        SYSVAR_OWNER,
        BPF_LOADER_UPGRADEABLE,
        BPF_LOADER_2,
        BPF_LOADER_1,
        LOADER_V4,
    ];
    let owner = (!supplied.contains(&account.owner.as_str())).then(|| account.owner.clone());
    let programdata = match classify::classify(account) {
        AccountKind::UpgradeableProgram { programdata } => Some(programdata),
        _ => None,
    };
    owner.into_iter().chain(programdata)
}

/// One read of the whole set.
#[derive(Default)]
struct Pass {
    read: BTreeMap<String, (u64, Option<RpcAccount>)>,
    failed: BTreeSet<String>,
}

/// Read `addresses`, the clock and what they depend on, at the finalized commitment.
///
/// A failed read or an absent account is a [`Limitation`], not an error. Cancellation and the
/// deadline are read before each call, and a started call finishes. `progress` gets the fetch
/// counters; the caller ends the operation, also after an error.
pub fn capture(
    source: &dyn AccountSource,
    cluster: Cluster,
    addresses: &[String],
    captured_at_unix: u64,
    control: &dyn ExecutionControl,
    progress: &mut ProgressEmitter,
) -> Result<Captured, SnapshotError> {
    let requested: BTreeSet<String> = addresses.iter().cloned().collect();
    if !requested.iter().all(|a| is_address(a)) {
        return Err(SnapshotError::InvalidAddress);
    }
    let mut wanted = requested.clone();
    wanted.insert(CLOCK.into());
    if wanted.len() > MAX_ACCOUNTS {
        return Err(SnapshotError::TooManyAccounts);
    }
    // Telemetry that does not fit the contract is lost. The capture is not.
    let _ = progress.enter(OperationState::Preparing, ProgressStage::Fetch);
    let _ = progress.enter(OperationState::Running, ProgressStage::Fetch);

    let (mut calls, mut passes) = (0, 0);
    let (pass, left_out) = loop {
        passes += 1;
        let mut pass = Pass::default();
        let list: Vec<String> = wanted.iter().cloned().collect();
        for batch in list.chunks(BATCH) {
            if control.cancellation_requested() {
                return Err(SnapshotError::Cancelled);
            }
            if control.remaining_ms() == 0 {
                return Err(SnapshotError::DeadlineExceeded);
            }
            calls += 1;
            let _ = progress.count("rpc_calls", "count", 1, None);
            // The provider's message is dropped: it can hold the endpoint and its key.
            match source.get_finalized_accounts(cluster, batch) {
                Ok(found) if found.accounts.len() == batch.len() => {
                    let _ =
                        progress.count("accounts_fetched", "accounts", batch.len() as u64, None);
                    for (address, account) in batch.iter().zip(found.accounts) {
                        if account.as_ref().is_some_and(|a| !is_address(&a.owner)) {
                            pass.failed.insert(address.clone());
                        } else {
                            pass.read.insert(address.clone(), (found.slot, account));
                        }
                    }
                }
                _ => pass.failed.extend(batch.iter().cloned()),
            }
        }
        let new: BTreeSet<String> = pass
            .read
            .values()
            .filter_map(|(_, account)| account.as_ref())
            .flat_map(needs)
            .filter(|a| !wanted.contains(a))
            .collect();
        let room = MAX_ACCOUNTS - wanted.len();
        if new.is_empty() || room == 0 || passes == MAX_PASSES {
            break (pass, new);
        }
        wanted.extend(new.into_iter().take(room));
    };
    Ok(assemble(
        cluster,
        captured_at_unix,
        calls,
        requested,
        &pass,
        left_out,
    ))
}

fn assemble(
    cluster: Cluster,
    captured_at_unix: u64,
    rpc_calls: u32,
    requested: BTreeSet<String>,
    pass: &Pass,
    left_out: BTreeSet<String>,
) -> Captured {
    let mut limitations = BTreeSet::new();
    let mut note = |code, address: Option<&String>| {
        limitations.insert(Limitation {
            code,
            address: address.cloned(),
        });
    };
    note(Gap::CpiDependenciesNotDiscovered, None);
    note(Gap::RentEpochNotRead, None);
    pass.failed
        .iter()
        .for_each(|a| note(Gap::ProviderError, Some(a)));
    left_out
        .iter()
        .for_each(|a| note(Gap::OverAccountLimit, Some(a)));

    let slots: BTreeSet<u64> = pass.read.values().map(|(slot, _)| *slot).collect();
    if slots.len() > 1 {
        note(Gap::MixedSlots, None);
    }
    let slot = slots
        .first()
        .copied()
        .filter(|_| slots.len() == 1 && pass.failed.is_empty());

    // Accounts within the size limits. One that is left out is as unknown as an unread one.
    let mut total = 0;
    let mut kept = BTreeMap::new();
    for (address, (slot, account)) in &pass.read {
        match account {
            None => note(Gap::AbsentAccount, Some(address)),
            Some(a)
                if a.data.len() > target::MAX_FILE_BYTES
                    || total + a.data.len() > target::MAX_TOTAL_BYTES =>
            {
                note(Gap::OverSizeLimit, Some(address));
            }
            Some(a) => {
                total += a.data.len();
                kept.insert(address, (*slot, a));
            }
        }
    }

    let (mut accounts, mut edges, mut blobs) = (Vec::new(), Vec::new(), BTreeMap::new());
    for (&address, &(account_slot, account)) in &kept {
        let edge = |relation, to: &str| Edge {
            from: address.clone(),
            relation,
            to: to.into(),
        };
        edges.push(edge(Relation::OwnedBy, &account.owner));
        let kind = classify::classify(account);
        let (mut metadata, mut unreadable) = (None, false);
        let elf = match &kind {
            AccountKind::UpgradeableProgram { programdata } => {
                edges.push(edge(Relation::ProgramData, programdata));
                let found = kept
                    .get(programdata)
                    .filter(|(_, data)| data.owner == BPF_LOADER_UPGRADEABLE)
                    .and_then(|(_, data)| {
                        metadata = classify::parse_programdata(&data.data);
                        metadata.as_ref()?;
                        data.data.get(PROGRAMDATA_ELF_OFFSET..)
                    });
                unreadable = found.is_none();
                if unreadable {
                    note(Gap::MissingProgramData, Some(address));
                }
                found
            }
            AccountKind::LegacyProgram { .. } => Some(&account.data[..]),
            AccountKind::LoaderV4Program => {
                metadata = classify::parse_loader_v4(&account.data);
                account.data.get(LOADER_V4_ELF_OFFSET..)
            }
            _ => None,
        };
        let elf = elf.filter(|elf| elf.starts_with(b"\x7fELF"));
        let program = elf.map(|elf| {
            let digest = sha(elf);
            blobs.insert(digest.clone(), elf.to_vec());
            Program {
                elf_sha256: digest,
                normalized_sha256: sha(trim_elf(elf)),
                size_bytes: elf.len() as u64,
                deploy_slot: metadata.as_ref().map(|m| m.deploy_slot),
                upgrade_authority: metadata.as_ref().and_then(|m| m.upgrade_authority.clone()),
            }
        });
        let loadable = matches!(
            kind,
            AccountKind::UpgradeableProgram { .. }
                | AccountKind::LegacyProgram { .. }
                | AccountKind::LoaderV4Program
        );
        if program.is_none() && (account.executable || loadable) && !unreadable {
            note(Gap::NoBytecode, Some(address));
        }
        let data_sha256 = sha(&account.data);
        if program.is_none()
            && !account.executable
            && !account.data.is_empty()
            && kind != AccountKind::ProgramData
        {
            blobs.insert(data_sha256.clone(), account.data.clone());
        }
        accounts.push(Account {
            address: address.clone(),
            slot: account_slot,
            owner: account.owner.clone(),
            lamports: account.lamports.to_string(),
            executable: account.executable,
            data_len: account.data.len() as u64,
            data_sha256,
            program,
        });
    }

    Captured {
        snapshot: Snapshot {
            schema: SNAPSHOT_SCHEMA.into(),
            schema_version: SNAPSHOT_VERSION,
            cluster,
            commitment: Commitment::Finalized,
            captured_at_unix,
            slot,
            rpc_method: RPC_METHOD.into(),
            rpc_calls,
            requested: requested.into_iter().collect(),
            accounts,
            edges,
            limitations: limitations.into_iter().collect(),
        },
        blobs,
    }
}

impl Snapshot {
    /// Seconds since the capture, or `None` when `now_unix` is before it.
    pub fn age_secs(&self, now_unix: u64) -> Option<u64> {
        now_unix.checked_sub(self.captured_at_unix)
    }

    fn expired(&self, now_unix: u64, max_age_secs: u64) -> bool {
        self.age_secs(now_unix).is_none_or(|age| age > max_age_secs)
    }

    /// The limitations at `now_unix`, with [`Gap::Expired`] when the capture is too old.
    pub fn limitations_at(&self, now_unix: u64, max_age_secs: u64) -> Vec<Limitation> {
        let mut limitations = self.limitations.clone();
        if self.expired(now_unix, max_age_secs) {
            limitations.push(Limitation {
                code: Gap::Expired,
                address: None,
            });
        }
        limitations
    }

    /// Canonical JSON and a newline.
    pub fn to_json(&self) -> Vec<u8> {
        let value = serde_json::to_value(self).expect("a snapshot is plain data");
        (canonical_json(&value) + "\n").into_bytes()
    }

    /// Read a saved snapshot. This checks its form and slots, not who wrote it.
    pub fn from_json(bytes: &[u8]) -> Result<Self, SnapshotError> {
        if bytes.len() > target::MAX_RECORD_BYTES {
            return Err(SnapshotError::Malformed);
        }
        let snapshot: Self = serde_json::from_slice(bytes).map_err(|_| SnapshotError::Malformed)?;
        if snapshot.schema != SNAPSHOT_SCHEMA || snapshot.schema_version != SNAPSHOT_VERSION {
            return Err(SnapshotError::UnsupportedSchema);
        }
        let coherent = snapshot
            .slot
            .is_none_or(|slot| snapshot.accounts.iter().all(|a| a.slot == slot));
        if !coherent || snapshot.to_json() != bytes {
            return Err(SnapshotError::Malformed);
        }
        Ok(snapshot)
    }
}

/// Write `bytes` below `root` under the name of their digest. An existing file is not replaced:
/// TARGET-1 checks its digest when it reads it.
fn store(root: &Path, digest: &str, bytes: &[u8]) -> Result<FileRef, SnapshotError> {
    let file = format!("snapshot-{digest}.bin");
    let opened = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(&file));
    match opened {
        Ok(mut out) => out.write_all(bytes),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
    .map_err(|_| SnapshotError::Unwritable)?;
    Ok(FileRef {
        file,
        sha256: digest.into(),
    })
}

impl Captured {
    /// `spec` with its starting accounts, clock and capture replaced by the observed ones. Missing
    /// dependencies are added, and the artifact when `spec` has none: a declared one is kept, so
    /// that a new build can run against observed state. The files are written below `root`, which
    /// must be the directory that `target::resolve_in` gets for the result.
    ///
    /// An account that was not observed stays out and TARGET-1 lists it as missing. A rent epoch
    /// is set to the rent-exempt value, `u64::MAX`, because none is read.
    pub fn hydrate(
        &self,
        spec: &TargetSpec,
        root: &Path,
        now_unix: u64,
        max_age_secs: u64,
    ) -> Result<TargetSpec, SnapshotError> {
        let snapshot = &self.snapshot;
        let slot = snapshot.slot.ok_or(SnapshotError::Incoherent)?;
        if snapshot.expired(now_unix, max_age_secs) {
            return Err(SnapshotError::Expired);
        }
        if spec.program.cluster.is_some_and(|c| c != snapshot.cluster) {
            return Err(SnapshotError::ClusterMismatch);
        }
        let file = |digest: &str| {
            let bytes = self.blobs.get(digest).ok_or(SnapshotError::Malformed)?;
            store(root, digest, bytes)
        };
        let mut out = spec.clone();
        out.program.cluster = Some(snapshot.cluster);
        out.accounts = Vec::new();
        out.clock = None;
        out.capture = Some(target::Capture {
            slot: slot.to_string(),
            commitment: snapshot.commitment,
        });
        for account in &snapshot.accounts {
            let id = &account.address;
            if let Some(program) = &account.program {
                if *id == spec.program.id {
                    if out.artifact.is_none() {
                        out.artifact = Some(file(&program.elf_sha256)?);
                        out.program.loader = Some(account.owner.clone());
                    }
                } else if !out.dependencies.iter().any(|d| d.id == *id) {
                    out.dependencies.push(Dependency {
                        id: id.clone(),
                        loader: account.owner.clone(),
                        artifact: file(&program.elf_sha256)?,
                    });
                }
                continue;
            }
            if id == CLOCK {
                out.clock = self.blobs.get(&account.data_sha256).and_then(|b| clock(b));
                continue;
            }
            // Executables without bytecode and ProgramData accounts are not starting accounts.
            let data = self.blobs.contains_key(&account.data_sha256);
            if account.executable
                || (account.data_len > 0 && !data)
                || *id == spec.program.id
                || out.dependencies.iter().any(|d| d.id == *id)
            {
                continue;
            }
            out.accounts.push(AccountSpec {
                address: id.clone(),
                owner: account.owner.clone(),
                lamports: account.lamports.clone(),
                rent_epoch: u64::MAX.to_string(),
                executable: false,
                data: (account.data_len > 0)
                    .then(|| file(&account.data_sha256))
                    .transpose()?,
            });
        }
        Ok(out)
    }
}

/// The Clock sysvar: slot, epoch start, epoch, leader schedule epoch and time, 8 bytes each.
fn clock(data: &[u8]) -> Option<ClockSpec> {
    let at = |from: usize| data.get(from..from + 8)?.try_into().ok();
    Some(ClockSpec {
        slot: u64::from_le_bytes(at(0)?).to_string(),
        epoch: u64::from_le_bytes(at(16)?).to_string(),
        unix_timestamp: i64::from_le_bytes(at(32)?).to_string(),
    })
}
