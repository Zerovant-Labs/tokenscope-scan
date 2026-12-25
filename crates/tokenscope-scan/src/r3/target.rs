//! TARGET-1: what is assessed, from declared local files to one checked manifest.
//!
//! [`resolve`] reads a [`TargetSpec`], reads the files it names, checks that every declared identity
//! agrees and returns a [`TargetManifest`] with the bytes it refers to. Nothing here builds source,
//! runs a program or opens a connection. The manifest's `fixture` has the EXEC-1 `FixtureManifest`
//! form.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use solana_pubkey::Pubkey;
use tokenscope_model::evidence_view::Evidence;

use super::declarations;
use crate::{
    classify::{
        BPF_LOADER_1, BPF_LOADER_2, BPF_LOADER_UPGRADEABLE, LOADER_V4, NATIVE_LOADER,
        SYSTEM_PROGRAM,
    },
    hex,
    id::Cluster,
    is_hex, trim_elf, visible,
};

/// `schema` of a [`TargetSpec`].
pub const TARGET_SCHEMA: &str = "tokenscope.target.v1";
/// `schema` of a [`TargetManifest`].
pub const MANIFEST_SCHEMA: &str = "tokenscope.target-manifest.v1";
/// The only `schema_version` of both records that this build reads.
pub const TARGET_VERSION: u16 = 1;
/// SHA-256 over the frozen TARGET-1 schema and fixtures: `path NUL length NUL sha256 LF` lines in
/// path order.
pub const TARGET_1_SHA256: &str =
    "ed1582da25db38de1429c708657154d46a7f991d1de8fef85b8d265f1c2503c5";

/// Longest spec or manifest in bytes.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;
/// Longest single referenced file in bytes.
pub const MAX_FILE_BYTES: usize = 10 * 1024 * 1024;
/// Most bytes in all referenced files together.
pub const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Most entries in one list, and most distinct addresses in the fixture.
pub const MAX_ENTRIES: usize = 256;
/// Most transactions in one target.
pub const MAX_TRANSACTIONS: usize = 64;
/// Most data bytes in one instruction: the size limit of a transaction packet.
pub const MAX_INSTRUCTION_DATA: usize = 1232;
/// Longest instruction discriminator in bytes.
pub const MAX_DISCRIMINATOR: usize = 32;

const MAX_TEXT: usize = 512;
const MAX_ID: usize = 128;
const LOADERS: [&str; 4] = [
    BPF_LOADER_UPGRADEABLE,
    BPF_LOADER_2,
    BPF_LOADER_1,
    LOADER_V4,
];
/// Programs that the runtime supplies, so a fixture does not need them.
const BUILTINS: [&str; 6] = [
    SYSTEM_PROGRAM,
    NATIVE_LOADER,
    "ComputeBudget111111111111111111111111111111",
    "Vote111111111111111111111111111111111111111",
    "Ed25519SigVerify111111111111111111111111111",
    "KeccakSecp256k11111111111111111111111111111",
];

/// Why a target was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    /// A record or file is over its limit.
    #[error("{0} is over its size limit")]
    TooLarge(String),
    /// Not strict JSON of the expected form.
    #[error("malformed record: {0}")]
    Malformed(String),
    /// Another schema or version.
    #[error("unsupported schema or version")]
    UnsupportedSchema,
    /// A value breaks a rule of the contract.
    #[error("invalid {field}: {reason}")]
    Invalid {
        /// Where.
        field: String,
        /// Why.
        reason: &'static str,
    },
    /// Two declared or observed identities disagree.
    #[error("identity mismatch in {field}: {reason}")]
    IdentityMismatch {
        /// Where.
        field: String,
        /// Why.
        reason: &'static str,
    },
    /// A path leaves the target directory or goes through a symbolic link.
    #[error("unsafe path in {0}: use a relative path to a regular file, without symbolic links")]
    UnsafePath(String),
    /// A referenced file cannot be read.
    #[error("cannot read the file of {0}")]
    Unreadable(String),
    /// Well formed, and not supported by this build.
    #[error("unsupported {field}: {reason}")]
    Unsupported {
        /// Where.
        field: String,
        /// Why.
        reason: &'static str,
    },
}

impl TargetError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge(_) => "too_large",
            Self::Malformed(_) => "malformed",
            Self::UnsupportedSchema => "unsupported_schema",
            Self::Invalid { .. } => "invalid",
            Self::IdentityMismatch { .. } => "identity_mismatch",
            Self::UnsafePath(_) => "unsafe_path",
            Self::Unreadable(_) => "unreadable",
            Self::Unsupported { .. } => "unsupported",
        }
    }
}

type Checked<T = ()> = Result<T, TargetError>;

fn ensure(holds: bool, field: impl Into<String>, reason: &'static str) -> Checked {
    if holds {
        Ok(())
    } else {
        Err(TargetError::Invalid {
            field: field.into(),
            reason,
        })
    }
}

fn agree(holds: bool, field: impl Into<String>, reason: &'static str) -> Checked {
    if holds {
        Ok(())
    } else {
        Err(TargetError::IdentityMismatch {
            field: field.into(),
            reason,
        })
    }
}

/// A nullable field that must still be present.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

// Records ----------------------------------------------------------------------------------------

/// A file below the target directory and the digest it must have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRef {
    /// Relative path with `/` separators.
    pub file: String,
    /// SHA-256 of the exact bytes.
    pub sha256: String,
}

/// The assessed program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramRef {
    /// Base58 program address.
    pub id: String,
    /// Cluster it is deployed on. Null for a local program.
    #[serde(deserialize_with = "nullable")]
    pub cluster: Option<Cluster>,
    /// Loader that owns it. Required with an artifact.
    #[serde(deserialize_with = "nullable")]
    pub loader: Option<String>,
}

/// Where the source came from, and the files that identify it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    /// Repository name or URL without credentials. Never fetched.
    pub repository: String,
    /// Full commit hash.
    pub revision: String,
    /// Source files, sorted by path.
    pub files: Vec<FileRef>,
}

/// A fixed-size little-endian argument type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Type {
    /// One byte, 0 or 1.
    Bool,
    /// Unsigned, 1 byte.
    U8,
    /// Unsigned, 2 bytes.
    U16,
    /// Unsigned, 4 bytes.
    U32,
    /// Unsigned, 8 bytes.
    U64,
    /// Unsigned, 16 bytes.
    U128,
    /// Signed, 1 byte.
    I8,
    /// Signed, 2 bytes.
    I16,
    /// Signed, 4 bytes.
    I32,
    /// Signed, 8 bytes.
    I64,
    /// Signed, 16 bytes.
    I128,
    /// A 32-byte address.
    Pubkey,
    /// Exactly this many bytes.
    Bytes(u16),
    /// Fields in order, without padding.
    Struct(Vec<Field>),
}

/// A named argument or structure field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    /// Name, unique among its siblings.
    pub name: String,
    /// Type.
    #[serde(rename = "type")]
    pub ty: Type,
}

/// One seed of a derived address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Seed {
    /// Literal bytes in lowercase hex.
    Const(String),
    /// The address of the named account of the same instruction.
    Account(String),
    /// The bytes of the named top-level argument.
    Arg(String),
}

/// How an account address is derived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pda {
    /// Deriving program. Null for the target.
    #[serde(deserialize_with = "nullable")]
    pub program: Option<String>,
    /// Seeds in order, without the bump.
    pub seeds: Vec<Seed>,
}

/// One account of a declared instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDecl {
    /// Name, unique in the instruction.
    pub name: String,
    /// Must sign.
    pub signer: bool,
    /// Must be writable.
    pub writable: bool,
    /// Fixed address.
    #[serde(deserialize_with = "nullable")]
    pub address: Option<String>,
    /// Derivation. Not together with `address`.
    #[serde(deserialize_with = "nullable")]
    pub pda: Option<Pda>,
}

/// One declared instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionDecl {
    /// Name, unique in the declaration.
    pub name: String,
    /// Leading data bytes that select it, in lowercase hex, at their exact length.
    pub discriminator_hex: String,
    /// Arguments after the discriminator.
    pub args: Vec<Field>,
    /// Accounts in order.
    pub accounts: Vec<AccountDecl>,
}

/// An instruction that the declaration could not express.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Omission {
    /// Name.
    pub name: String,
    /// Why.
    pub reason: String,
}

/// Where a declaration came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Written by a person.
    Manual,
    /// Decoded from an Anchor IDL file.
    AnchorIdl(FileRef),
    /// Decoded from a Codama IDL file.
    CodamaIdl(FileRef),
}

/// The program's interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    /// Program that the interface belongs to.
    pub program_id: String,
    /// Where it came from.
    pub origin: Origin,
    /// Instructions.
    pub instructions: Vec<InstructionDecl>,
    /// Instructions known to be left out.
    pub omitted: Vec<Omission>,
}

/// Another program that the target needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    /// Address.
    pub id: String,
    /// Loader.
    pub loader: String,
    /// Executable.
    pub artifact: FileRef,
}

/// An account of the starting state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountSpec {
    /// Address.
    pub address: String,
    /// Owning program.
    pub owner: String,
    /// Balance as a decimal string.
    pub lamports: String,
    /// Rent epoch as a decimal string.
    pub rent_epoch: String,
    /// Executable flag.
    pub executable: bool,
    /// Data. Null for an empty account.
    #[serde(deserialize_with = "nullable")]
    pub data: Option<FileRef>,
}

/// Clock of the starting state, as decimal strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClockSpec {
    /// Slot.
    pub slot: String,
    /// Epoch.
    pub epoch: String,
    /// Unix seconds, signed.
    pub unix_timestamp: String,
}

/// Commitment of a capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Commitment {
    /// Processed.
    Processed,
    /// Confirmed.
    Confirmed,
    /// Finalized.
    Finalized,
}

/// When every account of the setup was read. Null in the spec for a synthetic setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    /// Slot as a decimal string.
    pub slot: String,
    /// Commitment.
    pub commitment: Commitment,
}

/// An account passed to an instruction. EXEC-1 `AccountRole`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRole {
    /// Address.
    pub address: String,
    /// Signs.
    pub signer: bool,
    /// Writable.
    pub writable: bool,
}

/// One top-level instruction. EXEC-1 `InstructionSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionSpec {
    /// Program.
    pub program: String,
    /// Accounts in order.
    pub accounts: Vec<AccountRole>,
    /// Data in lowercase hex.
    pub data_hex: String,
}

/// Transaction format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionVersion {
    /// Legacy.
    Legacy,
    /// Version 0.
    V0,
}

/// A change that a successful transaction must make or must not make.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effect {
    /// Account.
    pub address: String,
    /// Balance change as a signed decimal string, fees excluded. Null when not stated.
    #[serde(deserialize_with = "nullable")]
    pub lamports_delta: Option<String>,
    /// Whether the data changes. Null when not stated.
    #[serde(deserialize_with = "nullable")]
    pub data_changed: Option<bool>,
}

/// The declared outcome of a transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expectation {
    /// It succeeds with these effects.
    Success(Vec<Effect>),
    /// It is rejected, for the stated reason.
    Rejection(String),
}

/// One declared transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionSpec {
    /// Name, unique in the target.
    pub name: String,
    /// Format.
    pub version: TransactionVersion,
    /// Fee payer.
    pub payer: String,
    /// Signing intent: exactly the payer and every signing account, sorted. Never a key.
    pub signers: Vec<String>,
    /// Address lookup tables. Version 0 only.
    pub lookup_tables: Vec<String>,
    /// Instructions in order.
    pub instructions: Vec<InstructionSpec>,
    /// Declared outcome.
    pub expect: Expectation,
}

/// The external input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSpec {
    /// [`TARGET_SCHEMA`].
    pub schema: String,
    /// [`TARGET_VERSION`].
    pub schema_version: u16,
    /// Opaque name.
    pub target_id: String,
    /// Program.
    pub program: ProgramRef,
    /// SBF executable.
    #[serde(deserialize_with = "nullable")]
    pub artifact: Option<FileRef>,
    /// Source reference.
    #[serde(deserialize_with = "nullable")]
    pub source: Option<SourceRef>,
    /// Interface.
    #[serde(deserialize_with = "nullable")]
    pub declaration: Option<Declaration>,
    /// Programs that the target needs, dependencies first.
    pub dependencies: Vec<Dependency>,
    /// Starting accounts.
    pub accounts: Vec<AccountSpec>,
    /// Starting clock.
    #[serde(deserialize_with = "nullable")]
    pub clock: Option<ClockSpec>,
    /// When the accounts were read.
    #[serde(deserialize_with = "nullable")]
    pub capture: Option<Capture>,
    /// Transactions to run.
    pub transactions: Vec<TransactionSpec>,
}

/// Component that wrote a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    /// Component.
    pub name: String,
    /// Version.
    pub version: String,
    /// Source revision, when the build records it.
    pub revision: Evidence<String>,
}

/// Identity of an executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactIdentity {
    /// SHA-256 of the exact file. The fixture loads these bytes.
    pub sha256: String,
    /// SHA-256 without trailing zero bytes: `elf_sha256` of a saved scan.
    pub normalized_sha256: String,
    /// File length.
    pub size_bytes: u32,
}

/// Identity of a source reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceIdentity {
    /// Repository as declared.
    pub repository: String,
    /// Commit as declared.
    pub revision: String,
    /// SHA-256 over `path NUL length NUL sha256 LF` lines of the checked files.
    pub tree_sha256: String,
    /// Program ID that a `declare_id!` in the files confirms. Absent when they have none.
    pub program_id: Evidence<String>,
}

/// A checked transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetTransaction {
    /// The transaction as declared.
    pub transaction: TransactionSpec,
    /// For each instruction, the declared instruction it matches. Null when none is established.
    pub matched: Vec<Option<String>>,
}

/// The normalized target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetManifest {
    /// [`MANIFEST_SCHEMA`].
    pub schema: String,
    /// [`TARGET_VERSION`].
    pub schema_version: u16,
    /// Producer.
    pub producer: Producer,
    /// Name from the spec.
    pub target_id: String,
    /// Identity of the program, artifact, source and declaration. It excludes the setup, the
    /// transactions and the name.
    pub target_sha256: String,
    /// SHA-256 of the exact spec bytes.
    pub input_sha256: String,
    /// Program.
    pub program: ProgramRef,
    /// Executable. Null when none was given.
    #[serde(deserialize_with = "nullable")]
    pub artifact: Option<ArtifactIdentity>,
    /// Source. Null when none was given.
    #[serde(deserialize_with = "nullable")]
    pub source: Option<SourceIdentity>,
    /// Interface. Null when none was given.
    #[serde(deserialize_with = "nullable")]
    pub declaration: Option<Declaration>,
    /// Transactions.
    pub transactions: Vec<TargetTransaction>,
    /// EXEC-1 `FixtureManifest`. Its `blob` references are keys of [`ResolvedTarget::blobs`].
    pub fixture: Value,
    /// The EXEC-1 digest of `fixture`.
    pub fixture_sha256: String,
    /// What the manifest does not establish.
    pub limitations: Vec<String>,
}

/// A manifest and the bytes that its fixture refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    /// The manifest.
    pub manifest: TargetManifest,
    /// Executables and account data by blob reference, `sha256:` and the digest.
    pub blobs: BTreeMap<String, Vec<u8>>,
}

// Values -----------------------------------------------------------------------------------------

fn sha(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// JSON with sorted keys and no spaces. Sorted here because any crate in the build can enable
/// `preserve_order` of serde_json.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<_, _> = map.iter().collect();
            let members: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| format!("{}:{}", Value::from(k.as_str()), canonical_json(v)))
                .collect();
            format!("{{{}}}", members.join(","))
        }
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", items.join(","))
        }
        scalar => scalar.to_string(),
    }
}

/// The EXEC-1 record digest: the domain and the canonical JSON, each preceded by its length.
pub fn record_digest(domain: &str, record: &Value) -> String {
    let mut hasher = Sha256::new();
    for part in [domain.as_bytes(), canonical_json(record).as_bytes()] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hex(&hasher.finalize())
}

fn is_id(text: &str) -> bool {
    (1..=MAX_ID).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic())
}

fn is_text(text: &str) -> bool {
    (1..=MAX_TEXT).contains(&text.len()) && text.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

pub(super) fn key(text: &str) -> Option<[u8; 32]> {
    if text.len() > 44 {
        return None;
    }
    let bytes: [u8; 32] = bs58::decode(text).into_vec().ok()?.try_into().ok()?;
    Some(bytes)
}

pub(super) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !is_hex(text, text.len()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn is_decimal<T: std::str::FromStr + ToString>(text: &str) -> bool {
    text.parse::<T>().is_ok_and(|v| v.to_string() == text)
}

fn ascending<T: Ord>(items: impl IntoIterator<Item = T>) -> bool {
    items.into_iter().is_sorted_by(|a, b| a < b)
}

fn check_key(text: &str, field: impl Into<String>) -> Checked {
    ensure(
        key(text).is_some(),
        field,
        "expected a base58 address of 32 bytes",
    )
}

fn check_len<T>(items: &[T], max: usize, field: impl Into<String>) -> Checked {
    ensure(items.len() <= max, field, "too many entries")
}

fn check_loader(loader: &str, field: &str) -> Checked {
    check_key(loader, field)?;
    if LOADERS.contains(&loader) {
        Ok(())
    } else {
        Err(TargetError::Unsupported {
            field: field.into(),
            reason: "not a loader of SBF programs",
        })
    }
}

fn check_unique<'a>(
    names: impl IntoIterator<Item = &'a String>,
    field: impl Into<String>,
) -> Checked {
    let mut seen = BTreeSet::new();
    ensure(
        names.into_iter().all(|n| is_id(n) && seen.insert(n)),
        field,
        "names must be unique and 1 to 128 visible ASCII characters",
    )
}

// Declaration ------------------------------------------------------------------------------------

impl Type {
    /// Encoded length in bytes. It saturates, so an oversized type stays oversized.
    fn size(&self) -> usize {
        match self {
            Self::Bool | Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 => 4,
            Self::U64 | Self::I64 => 8,
            Self::U128 | Self::I128 => 16,
            Self::Pubkey => 32,
            Self::Bytes(len) => usize::from(*len),
            Self::Struct(fields) => size_of(fields),
        }
    }
}

fn size_of(fields: &[Field]) -> usize {
    fields
        .iter()
        .fold(0, |sum, f| f.ty.size().saturating_add(sum))
}

fn check_fields(fields: &[Field], at: &str) -> Checked {
    check_unique(fields.iter().map(|f| &f.name), at)?;
    for field in fields {
        match &field.ty {
            Type::Struct(inner) => check_fields(inner, at)?,
            Type::Bytes(len) => ensure(*len > 0, at, "a byte array needs a length")?,
            _ => {}
        }
    }
    Ok(())
}

impl InstructionDecl {
    fn discriminator(&self) -> Vec<u8> {
        unhex(&self.discriminator_hex).unwrap_or_default()
    }

    fn check(&self, at: &str) -> Checked {
        ensure(
            unhex(&self.discriminator_hex).is_some_and(|d| d.len() <= MAX_DISCRIMINATOR),
            format!("{at}.discriminator_hex"),
            "expected at most 32 bytes of lowercase hex",
        )?;
        let args = format!("{at}.args");
        check_fields(&self.args, &args)?;
        ensure(
            size_of(&self.args) + self.discriminator().len() <= MAX_INSTRUCTION_DATA,
            args,
            "the data does not fit in a transaction",
        )?;
        let accounts = format!("{at}.accounts");
        check_len(&self.accounts, MAX_ENTRIES, &accounts)?;
        check_unique(self.accounts.iter().map(|a| &a.name), &accounts)?;
        for account in &self.accounts {
            ensure(
                account.address.is_none() || account.pda.is_none(),
                &accounts,
                "an account has a fixed address or a derivation, not both",
            )?;
            for address in account
                .address
                .iter()
                .chain(account.pda.iter().filter_map(|p| p.program.as_ref()))
            {
                check_key(address, &accounts)?;
            }
            for seed in account.pda.iter().flat_map(|p| &p.seeds) {
                let known = match seed {
                    Seed::Const(bytes) => unhex(bytes).is_some(),
                    Seed::Account(name) => self.accounts.iter().any(|a| a.name == *name),
                    Seed::Arg(name) => self.args.iter().any(|f| f.name == *name),
                };
                ensure(
                    known,
                    &accounts,
                    "a seed is not hex, or names no account or argument of the instruction",
                )?;
            }
        }
        Ok(())
    }

    /// Why `ix` does not agree with this declaration, or how many extra accounts it passes.
    fn matches(
        &self,
        ix: &InstructionSpec,
        data: &[u8],
        target: &str,
    ) -> Result<usize, &'static str> {
        let args = &data[self.discriminator().len()..];
        if args.len() != size_of(&self.args) {
            return Err("the data length differs from the declared arguments");
        }
        let extra = ix
            .accounts
            .len()
            .checked_sub(self.accounts.len())
            .ok_or("fewer accounts than declared")?;
        for (decl, passed) in self.accounts.iter().zip(&ix.accounts) {
            if (decl.signer && !passed.signer) || (decl.writable && !passed.writable) {
                return Err("an account lacks a declared signer or writable role");
            }
            if decl.address.as_ref().is_some_and(|a| *a != passed.address) {
                return Err("an account differs from its declared fixed address");
            }
            if let Some(pda) = &decl.pda
                && self.derive(pda, ix, args, target).as_ref() != Some(&passed.address)
            {
                return Err("an account differs from its declared derivation");
            }
        }
        Ok(extra)
    }

    fn derive(&self, pda: &Pda, ix: &InstructionSpec, args: &[u8], target: &str) -> Option<String> {
        let mut seeds = Vec::with_capacity(pda.seeds.len());
        for seed in &pda.seeds {
            seeds.push(match seed {
                Seed::Const(bytes) => unhex(bytes)?,
                Seed::Account(name) => {
                    let at = self.accounts.iter().position(|a| a.name == *name)?;
                    key(&ix.accounts[at].address)?.to_vec()
                }
                Seed::Arg(name) => {
                    let at = self.args.iter().position(|f| f.name == *name)?;
                    let from = size_of(&self.args[..at]);
                    args[from..from + self.args[at].ty.size()].to_vec()
                }
            });
        }
        let seeds: Vec<&[u8]> = seeds.iter().map(Vec::as_slice).collect();
        let program = Pubkey::new_from_array(key(pda.program.as_deref().unwrap_or(target))?);
        Pubkey::try_find_program_address(&seeds, &program).map(|(address, _)| address.to_string())
    }
}

impl Declaration {
    pub(super) fn check(&self, program: &str) -> Checked {
        agree(
            self.program_id == program,
            "declaration.program_id",
            "the interface belongs to another program",
        )?;
        let at = "declaration.instructions";
        check_len(&self.instructions, MAX_ENTRIES, at)?;
        check_len(&self.omitted, MAX_ENTRIES, "declaration.omitted")?;
        ensure(
            !self.instructions.is_empty(),
            at,
            "expected at least one instruction",
        )?;
        check_unique(
            self.instructions
                .iter()
                .map(|i| &i.name)
                .chain(self.omitted.iter().map(|o| &o.name)),
            at,
        )?;
        ensure(
            self.omitted.iter().all(|o| is_text(&o.reason)),
            "declaration.omitted",
            "a reason must be 1 to 512 printable ASCII characters",
        )?;
        for (i, instruction) in self.instructions.iter().enumerate() {
            instruction.check(&format!("{at}[{i}]"))?;
        }
        // Sorted, a prefix comes directly before one of the values it starts.
        let mut discriminators: Vec<_> = self
            .instructions
            .iter()
            .map(InstructionDecl::discriminator)
            .collect();
        discriminators.sort();
        ensure(
            discriminators.windows(2).all(|d| !d[1].starts_with(&d[0])),
            at,
            "ambiguous discriminators: one is equal to another or starts it",
        )?;
        match &self.origin {
            Origin::Manual => Ok(()),
            Origin::AnchorIdl(file) | Origin::CodamaIdl(file) => file.check("declaration.origin"),
        }
    }
}

// Transactions -----------------------------------------------------------------------------------

impl TransactionSpec {
    /// Check the transaction and match its instructions with the declaration.
    fn check(
        &self,
        at: &str,
        program: &str,
        declaration: Option<&Declaration>,
        limitations: &mut Vec<String>,
    ) -> Checked<Vec<Option<String>>> {
        ensure(
            is_id(&self.name),
            at,
            "the name must be 1 to 128 visible ASCII characters",
        )?;
        check_key(&self.payer, format!("{at}.payer"))?;
        check_len(&self.lookup_tables, MAX_ENTRIES, at)?;
        for table in &self.lookup_tables {
            check_key(table, format!("{at}.lookup_tables"))?;
        }
        ensure(
            self.version == TransactionVersion::V0 || self.lookup_tables.is_empty(),
            format!("{at}.lookup_tables"),
            "a legacy transaction has no lookup tables",
        )?;
        ensure(
            (1..=MAX_ENTRIES).contains(&self.instructions.len()),
            format!("{at}.instructions"),
            "expected 1 to 256 instructions",
        )?;
        let mut matched = Vec::with_capacity(self.instructions.len());
        for (i, ix) in self.instructions.iter().enumerate() {
            let at = format!("{at}.instructions[{i}]");
            check_key(&ix.program, format!("{at}.program"))?;
            check_len(&ix.accounts, MAX_ENTRIES, format!("{at}.accounts"))?;
            for account in &ix.accounts {
                check_key(&account.address, format!("{at}.accounts"))?;
            }
            let data = unhex(&ix.data_hex).filter(|d| d.len() <= MAX_INSTRUCTION_DATA);
            let Some(data) = data else {
                return Err(TargetError::Invalid {
                    field: format!("{at}.data_hex"),
                    reason: "expected at most 1232 bytes of lowercase hex",
                });
            };
            matched.push(match declaration {
                Some(declaration) if ix.program == program => {
                    self.match_instruction(ix, &data, declaration, &at, limitations)?
                }
                _ => None,
            });
        }

        let roles = || self.instructions.iter().flat_map(|i| &i.accounts);
        let signs: BTreeSet<&String> = roles()
            .filter(|r| r.signer)
            .map(|r| &r.address)
            .chain([&self.payer])
            .collect();
        ensure(
            self.signers.iter().eq(signs),
            format!("{at}.signers"),
            "expected the payer and every signing account, sorted and once",
        )?;
        match &self.expect {
            Expectation::Rejection(reason) => ensure(
                is_text(reason),
                format!("{at}.expect"),
                "a reason must be 1 to 512 printable ASCII characters",
            )?,
            Expectation::Success(effects) => {
                let at = format!("{at}.expect");
                ensure(
                    ascending(effects.iter().map(|e| &e.address)),
                    &at,
                    "effects must be sorted by address and unique",
                )?;
                for effect in effects {
                    let delta = effect.lamports_delta.as_deref();
                    ensure(
                        delta.is_none_or(is_decimal::<i128>),
                        &at,
                        "a balance change must be a canonical decimal string",
                    )?;
                    ensure(
                        delta.is_some() || effect.data_changed.is_some(),
                        &at,
                        "an effect states nothing",
                    )?;
                    let changes =
                        delta.is_some_and(|d| d != "0") || effect.data_changed == Some(true);
                    let writable = effect.address == self.payer
                        || roles().any(|r| r.address == effect.address && r.writable);
                    let used = writable || roles().any(|r| r.address == effect.address);
                    ensure(
                        used && (writable || !changes),
                        &at,
                        "an effect needs an account of the transaction, writable if it changes",
                    )?;
                }
            }
        }
        Ok(matched)
    }

    fn match_instruction(
        &self,
        ix: &InstructionSpec,
        data: &[u8],
        declaration: &Declaration,
        at: &str,
        limitations: &mut Vec<String>,
    ) -> Checked<Option<String>> {
        let found = declaration
            .instructions
            .iter()
            .find(|d| data.starts_with(&d.discriminator()));
        let reason = match found {
            Some(decl) => match decl.matches(ix, data, &declaration.program_id) {
                Ok(extra) => {
                    if extra > 0 {
                        limitations.push(format!("{at} passes {extra} undeclared accounts."));
                    }
                    return Ok(Some(decl.name.clone()));
                }
                Err(reason) => reason,
            },
            None if !declaration.omitted.is_empty() => {
                limitations.push(format!(
                    "{at} matches no declared instruction, and the declaration is incomplete."
                ));
                return Ok(None);
            }
            None => "no declared instruction has this discriminator",
        };
        // A rejection control may break the interface on purpose.
        match self.expect {
            Expectation::Rejection(_) => Ok(None),
            Expectation::Success(_) => Err(TargetError::IdentityMismatch {
                field: at.into(),
                reason,
            }),
        }
    }
}

fn check_transactions(
    transactions: &[TransactionSpec],
    program: &str,
    declaration: Option<&Declaration>,
    limitations: &mut Vec<String>,
) -> Checked<Vec<Vec<Option<String>>>> {
    check_len(transactions, MAX_TRANSACTIONS, "transactions")?;
    check_unique(transactions.iter().map(|t| &t.name), "transactions")?;
    transactions
        .iter()
        .enumerate()
        .map(|(i, t)| {
            t.check(
                &format!("transactions[{i}]"),
                program,
                declaration,
                limitations,
            )
        })
        .collect()
}

// Files ------------------------------------------------------------------------------------------

impl FileRef {
    fn check(&self, field: &str) -> Checked {
        ensure(
            is_hex(&self.sha256, 64),
            field,
            "expected a lowercase hex SHA-256",
        )?;
        let safe = is_text(&self.file)
            && !self.file.contains(['\\', ':'])
            && self.file.split('/').all(|p| !matches!(p, "" | "." | ".."));
        if safe {
            Ok(())
        } else {
            Err(TargetError::UnsafePath(field.into()))
        }
    }
}

/// Reads referenced files below one directory, within one total size.
struct Files<'a> {
    root: &'a Path,
    left: usize,
}

impl Files<'_> {
    fn read(&mut self, file: &FileRef, field: &str) -> Checked<Vec<u8>> {
        file.check(field)?;
        let mut path = self.root.to_path_buf();
        for part in file.file.split('/') {
            path.push(part);
            // A link swapped in after this check still has to produce the declared digest.
            let kind = std::fs::symlink_metadata(&path)
                .map_err(|_| TargetError::Unreadable(field.into()))?;
            if kind.is_symlink() {
                return Err(TargetError::UnsafePath(field.into()));
            }
        }
        let limit = self.left.min(MAX_FILE_BYTES);
        let bytes = read_bounded(&path, limit, field)?;
        self.left -= bytes.len();
        agree(
            sha(&bytes) == file.sha256,
            field,
            "the file differs from its declared SHA-256",
        )?;
        Ok(bytes)
    }

    fn read_elf(&mut self, file: &FileRef, field: &str) -> Checked<Vec<u8>> {
        let elf = self.read(file, field)?;
        // 64-bit little-endian ELF, machine BPF (247) or SBF (263).
        let sbf = elf.len() >= 64
            && elf.starts_with(b"\x7fELF\x02\x01")
            && matches!(u16::from_le_bytes([elf[18], elf[19]]), 247 | 263);
        ensure(sbf, field, "not an SBF executable")?;
        Ok(elf)
    }
}

fn read_bounded(path: &Path, limit: usize, field: &str) -> Checked<Vec<u8>> {
    let unreadable = |_| TargetError::Unreadable(field.into());
    // Checked before opening: opening a pipe would block.
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(TargetError::Unreadable(field.into()));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() > limit {
        return Err(TargetError::TooLarge(field.into()));
    }
    Ok(bytes)
}

/// Program IDs in `declare_id!("...")` outside line comments.
/// shortcut: block comments and IDs that are not literals are not understood, parse Rust when a
/// target needs it.
fn declared_ids(source: &str) -> Vec<String> {
    let code: String = source
        .lines()
        .map(|line| line.split("//").next().unwrap_or(line))
        .collect();
    code.split("declare_id!")
        .skip(1)
        .filter_map(|rest| {
            let rest = rest.trim_start().strip_prefix('(')?;
            let rest = rest.trim_start().strip_prefix('"')?;
            Some(rest.split_once('"')?.0.to_string())
        })
        .collect()
}

impl SourceRef {
    fn resolve(
        &self,
        program: &str,
        files: &mut Files,
        limitations: &mut Vec<String>,
    ) -> Checked<SourceIdentity> {
        ensure(
            is_text(&self.repository)
                && !(self.repository.contains("://") && self.repository.contains('@')),
            "source.repository",
            "expected printable ASCII text without credentials",
        )?;
        ensure(
            is_hex(&self.revision, 40),
            "source.revision",
            "expected a full lowercase commit hash",
        )?;
        ensure(
            (1..=MAX_ENTRIES).contains(&self.files.len())
                && ascending(self.files.iter().map(|f| &f.file)),
            "source.files",
            "expected 1 to 256 files, sorted by path and unique",
        )?;
        let (mut tree, mut ids) = (Sha256::new(), Vec::new());
        for (i, file) in self.files.iter().enumerate() {
            let field = format!("source.files[{i}]");
            let bytes = files.read(file, &field)?;
            tree.update(format!("{}\0{}\0{}\n", file.file, bytes.len(), file.sha256));
            if file.file.ends_with(".rs") {
                let text = std::str::from_utf8(&bytes).map_err(|_| TargetError::Invalid {
                    field,
                    reason: "a Rust source file is not UTF-8",
                })?;
                ids.extend(declared_ids(text));
            }
        }
        let confirmed = ids.iter().any(|id| id == program);
        agree(
            ids.is_empty() || confirmed,
            "source",
            "declare_id! names another program",
        )?;
        limitations
            .push("The source was not built, so it is not shown to produce the artifact.".into());
        if ids.is_empty() {
            limitations.push("The source files declare no program ID.".into());
        } else if ids.iter().any(|id| id != program) {
            limitations.push("The source also declares other program IDs.".into());
        }
        Ok(SourceIdentity {
            repository: self.repository.clone(),
            revision: self.revision.clone(),
            tree_sha256: hex(&tree.finalize()),
            program_id: if confirmed {
                Evidence::observed(program.into())
            } else {
                Evidence::Absent
            },
        })
    }
}

// Resolution -------------------------------------------------------------------------------------

/// Parse JSON after its schema and version are known to be supported.
fn parse<T: for<'de> Deserialize<'de>>(bytes: &[u8], schema: &str) -> Checked<T> {
    #[derive(Deserialize)]
    struct Header {
        schema: String,
        schema_version: u64,
    }
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(TargetError::TooLarge("the record".into()));
    }
    let malformed = |e: serde_json::Error| {
        TargetError::Malformed(visible(&e.to_string()).chars().take(MAX_TEXT).collect())
    };
    let header: Header = serde_json::from_slice(bytes).map_err(malformed)?;
    if header.schema != schema || header.schema_version != u64::from(TARGET_VERSION) {
        return Err(TargetError::UnsupportedSchema);
    }
    serde_json::from_slice(bytes).map_err(malformed)
}

impl ProgramRef {
    fn check(&self, has_artifact: bool) -> Checked {
        check_key(&self.id, "program.id")?;
        ensure(
            self.loader.is_some() || !has_artifact,
            "program.loader",
            "an artifact needs its loader",
        )?;
        self.loader
            .as_deref()
            .map_or(Ok(()), |l| check_loader(l, "program.loader"))
    }
}

impl TargetSpec {
    /// Read and check a spec. Referenced files are not read.
    pub fn from_json(bytes: &[u8]) -> Checked<Self> {
        let spec: Self = parse(bytes, TARGET_SCHEMA)?;
        spec.check()?;
        Ok(spec)
    }

    fn check(&self) -> Checked {
        ensure(
            is_id(&self.target_id),
            "target_id",
            "expected 1 to 128 visible ASCII characters",
        )?;
        self.program.check(self.artifact.is_some())?;
        if let Some(declaration) = &self.declaration {
            declaration.check(&self.program.id)?;
        }
        check_len(&self.dependencies, MAX_ENTRIES, "dependencies")?;
        for dependency in &self.dependencies {
            check_key(&dependency.id, "dependencies")?;
            check_loader(&dependency.loader, "dependencies")?;
        }
        check_len(&self.accounts, MAX_ENTRIES, "accounts")?;
        for (i, account) in self.accounts.iter().enumerate() {
            let at = format!("accounts[{i}]");
            check_key(&account.address, &at)?;
            check_key(&account.owner, &at)?;
            ensure(
                is_decimal::<u64>(&account.lamports) && is_decimal::<u64>(&account.rent_epoch),
                at,
                "a quantity must be a canonical decimal string",
            )?;
        }
        ensure(
            self.clock.as_ref().is_none_or(|c| {
                is_decimal::<u64>(&c.slot)
                    && is_decimal::<u64>(&c.epoch)
                    && is_decimal::<i64>(&c.unix_timestamp)
            }) && self
                .capture
                .as_ref()
                .is_none_or(|c| is_decimal::<u64>(&c.slot)),
            "clock or capture",
            "a quantity must be a canonical decimal string",
        )?;
        check_transactions(
            &self.transactions,
            &self.program.id,
            self.declaration.as_ref(),
            &mut Vec::new(),
        )
        .map(drop)
    }
}

/// Read a spec file and resolve it. Its files are below the directory that holds it.
pub fn resolve(spec: &Path) -> Checked<ResolvedTarget> {
    let bytes = read_bounded(spec, MAX_RECORD_BYTES, "the target spec")?;
    let parent = spec.parent().filter(|p| !p.as_os_str().is_empty());
    resolve_in(&bytes, parent.unwrap_or(Path::new(".")))
}

/// Resolve spec bytes whose files are below `root`.
pub fn resolve_in(spec_json: &[u8], root: &Path) -> Checked<ResolvedTarget> {
    let spec = TargetSpec::from_json(spec_json)?;
    let program = &spec.program.id;
    let mut files = Files {
        root,
        left: MAX_TOTAL_BYTES,
    };
    let mut limitations = Vec::new();
    if let Some(declaration) = &spec.declaration
        && let Origin::AnchorIdl(file) | Origin::CodamaIdl(file) = &declaration.origin
    {
        // The declared instructions count only if they are what the named file decodes to.
        let idl = files.read(file, "declaration.origin")?;
        let decoded = declarations::decode(declaration.origin.clone(), &idl, program)?;
        agree(
            decoded == *declaration,
            "declaration",
            "it differs from what the IDL file decodes to",
        )?;
        limitations.push("The IDL file is not shown to describe the executable.".into());
        if matches!(declaration.origin, Origin::CodamaIdl(_)) {
            limitations
                .push("A Codama default is read as the required address or derivation.".into());
        }
    }
    let mut blobs = BTreeMap::new();
    let mut store = |digest: &str, bytes: Vec<u8>| {
        let blob = format!("sha256:{digest}");
        blobs.insert(blob.clone(), bytes);
        blob
    };

    let mut programs = Vec::new();
    for (i, dependency) in spec.dependencies.iter().enumerate() {
        let elf = files.read_elf(&dependency.artifact, &format!("dependencies[{i}].artifact"))?;
        let digest = &dependency.artifact.sha256;
        programs.push(json!({
            "address": dependency.id, "loader": dependency.loader,
            "executable_sha256": digest, "blob": store(digest, elf),
        }));
    }
    let mut artifact = None;
    if let Some(file) = &spec.artifact {
        let elf = files.read_elf(file, "artifact")?;
        artifact = Some(ArtifactIdentity {
            sha256: file.sha256.clone(),
            normalized_sha256: sha(trim_elf(&elf)),
            size_bytes: elf.len() as u32,
        });
        programs.push(json!({
            "address": program, "loader": spec.program.loader,
            "executable_sha256": file.sha256, "blob": store(&file.sha256, elf),
        }));
    } else {
        limitations.push("No executable was given, so the program cannot run.".into());
    }
    let source = match &spec.source {
        Some(source) => Some(source.resolve(program, &mut files, &mut limitations)?),
        None => None,
    };
    if spec.declaration.is_none() {
        limitations.push("No interface was given, so instructions are not matched.".into());
    }
    let matched = check_transactions(
        &spec.transactions,
        program,
        spec.declaration.as_ref(),
        &mut limitations,
    )?;

    let mut accounts = Vec::new();
    for (i, account) in spec.accounts.iter().enumerate() {
        let data = match &account.data {
            Some(file) => files.read(file, &format!("accounts[{i}].data"))?,
            None => Vec::new(),
        };
        ensure(
            account.data.is_none() || !data.is_empty(),
            format!("accounts[{i}].data"),
            "an empty account has null data",
        )?;
        let (len, digest) = (data.len(), sha(&data));
        let blob = (len > 0).then(|| store(&digest, data));
        accounts.push((
            &account.address,
            json!({
                "address": account.address, "owner": account.owner, "lamports": account.lamports,
                "rent_epoch": account.rent_epoch, "executable": account.executable,
                "data_len": len, "data_sha256": digest, "blob": blob,
            }),
        ));
    }
    accounts.sort_by_key(|(address, _)| *address);

    // Every address once, as EXEC-1 requires, and what the transactions use without a declaration.
    let listed: Vec<&String> = spec
        .dependencies
        .iter()
        .map(|d| &d.id)
        .chain([program])
        .chain(accounts.iter().map(|(address, _)| *address))
        .collect();
    let present: BTreeSet<&String> = listed.iter().copied().collect();
    ensure(
        present.len() == listed.len(),
        "accounts",
        "an address is listed twice among the program, dependencies and accounts",
    )?;
    for address in spec.declaration.iter().flat_map(declarations::dependencies) {
        if !present.iter().any(|a| *a == address) && !supplied_by_runtime(address) {
            limitations.push(format!(
                "The interface names {address}, which is not in the declared setup."
            ));
        }
    }
    let mut missing: BTreeMap<&String, &str> = spec
        .transactions
        .iter()
        .flat_map(|t| {
            t.instructions
                .iter()
                .flat_map(|i| i.accounts.iter().map(|a| &a.address).chain([&i.program]))
                .chain([&t.payer])
                .chain(&t.lookup_tables)
        })
        .filter(|a| !present.contains(a) && !supplied_by_runtime(a))
        .map(|a| (a, "Not in the declared setup."))
        .collect();
    if spec.artifact.is_none() {
        missing.insert(program, "No executable was given.");
    }
    ensure(
        present.len() + missing.len() <= MAX_ENTRIES,
        "accounts",
        "more than 256 distinct addresses",
    )?;

    let fixture = json!({
        "programs": programs,
        "accounts": accounts.into_iter().map(|(_, a)| a).collect::<Vec<_>>(),
        "clock": spec.clock.as_ref().map_or(Evidence::Unknown, Evidence::observed),
        "sysvars": Evidence::<()>::Unknown,
        "slot": spec.capture.as_ref().map_or(Evidence::Absent, |c| Evidence::observed(&c.slot)),
        "commitment": spec.capture.as_ref().map_or(Evidence::Absent, |c| Evidence::observed(c.commitment)),
        "missing": missing
            .iter()
            .map(|(address, reason)| json!({"address": address, "reason": reason}))
            .collect::<Vec<_>>(),
    });
    let mut manifest = TargetManifest {
        schema: MANIFEST_SCHEMA.into(),
        schema_version: TARGET_VERSION,
        producer: Producer {
            name: "tokenscope-scan".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            revision: Evidence::Unknown,
        },
        target_id: spec.target_id,
        target_sha256: String::new(),
        input_sha256: sha(spec_json),
        program: spec.program,
        artifact,
        source,
        declaration: spec.declaration,
        transactions: spec
            .transactions
            .into_iter()
            .zip(matched)
            .map(|(transaction, matched)| TargetTransaction {
                transaction,
                matched,
            })
            .collect(),
        fixture_sha256: fixture_digest(&fixture),
        fixture,
        limitations,
    };
    manifest.target_sha256 = manifest.target_digest();
    if manifest.to_json().len() > MAX_RECORD_BYTES {
        return Err(TargetError::TooLarge("the manifest".into()));
    }
    Ok(ResolvedTarget { manifest, blobs })
}

fn supplied_by_runtime(address: &str) -> bool {
    BUILTINS.contains(&address)
        || (address.starts_with("Sysvar") && address.ends_with("11111111111111"))
}

/// The digest that an EXEC-1 request binds to: `FixtureManifest::digest`.
fn fixture_digest(fixture: &Value) -> String {
    record_digest("tokenscope.execution.v2/fixture", fixture)
}

impl TargetManifest {
    fn target_digest(&self) -> String {
        record_digest(
            "tokenscope.target.v1/target",
            &json!({
                "program": self.program, "artifact": self.artifact, "source": self.source,
                "declaration": self.declaration,
            }),
        )
    }

    /// Canonical JSON and a newline.
    pub fn to_json(&self) -> Vec<u8> {
        let value = serde_json::to_value(self).expect("a manifest is plain data");
        (canonical_json(&value) + "\n").into_bytes()
    }

    /// Read a saved manifest. This checks its form, digests and matches, not who wrote it. The
    /// fixture's own rules belong to EXEC-1.
    pub fn from_json(bytes: &[u8]) -> Checked<Self> {
        let manifest: Self = parse(bytes, MANIFEST_SCHEMA)?;
        if manifest.to_json() != bytes {
            return Err(TargetError::Malformed("not in canonical form".into()));
        }
        manifest.check()?;
        Ok(manifest)
    }

    fn check(&self) -> Checked {
        let texts = [&self.producer.name, &self.producer.version, &self.target_id];
        ensure(
            texts.into_iter().all(|t| is_id(t))
                && self.producer.revision.value().is_none_or(|r| is_id(r)),
            "producer or target_id",
            "expected 1 to 128 visible ASCII characters",
        )?;
        ensure(
            self.limitations.iter().all(|l| is_text(l))
                && self.source.as_ref().is_none_or(|s| {
                    is_text(&s.repository)
                        && is_hex(&s.revision, 40)
                        && is_hex(&s.tree_sha256, 64)
                        && s.program_id.value().is_none_or(|id| *id == self.program.id)
                })
                && self
                    .artifact
                    .as_ref()
                    .is_none_or(|a| is_hex(&a.sha256, 64) && is_hex(&a.normalized_sha256, 64))
                && is_hex(&self.input_sha256, 64),
            "manifest",
            "a digest, source identity or text has an invalid form",
        )?;
        self.program.check(self.artifact.is_some())?;
        if let Some(declaration) = &self.declaration {
            declaration.check(&self.program.id)?;
        }
        let (transactions, matched): (Vec<_>, Vec<_>) = self
            .transactions
            .iter()
            .map(|t| (t.transaction.clone(), t.matched.clone()))
            .unzip();
        let expected = check_transactions(
            &transactions,
            &self.program.id,
            self.declaration.as_ref(),
            &mut Vec::new(),
        )?;
        agree(
            matched == expected,
            "transactions",
            "the matches do not follow from the declaration",
        )?;
        agree(
            self.fixture_sha256 == fixture_digest(&self.fixture),
            "fixture_sha256",
            "it is not the digest of the fixture",
        )?;
        agree(
            self.target_sha256 == self.target_digest(),
            "target_sha256",
            "it is not the digest of the target",
        )
    }

    /// Human rendering.
    pub fn render(&self) -> String {
        let mut out = format!(
            "Target {}\n  program: {}\n  identity: {}\n",
            self.target_id, self.program.id, self.target_sha256
        );
        let mut line = |name: &str, value: String| out.push_str(&format!("  {name}: {value}\n"));
        line(
            "executable",
            self.artifact.as_ref().map_or("not given".into(), |a| {
                format!("{} ({} bytes)", a.sha256, a.size_bytes)
            }),
        );
        line(
            "source",
            self.source.as_ref().map_or("not given".into(), |s| {
                format!("{} at {}", s.repository, s.revision)
            }),
        );
        line(
            "interface",
            self.declaration.as_ref().map_or("not given".into(), |d| {
                format!(
                    "{} instructions, {} omitted",
                    d.instructions.len(),
                    d.omitted.len()
                )
            }),
        );
        line("fixture", self.fixture_sha256.clone());
        for t in &self.transactions {
            let names: Vec<&str> = t
                .matched
                .iter()
                .map(|m| m.as_deref().unwrap_or("not matched"))
                .collect();
            let expect = match t.transaction.expect {
                Expectation::Success(_) => "success",
                Expectation::Rejection(_) => "rejection",
            };
            line(
                "transaction",
                format!(
                    "{} ({}), expects {expect}",
                    t.transaction.name,
                    names.join(", ")
                ),
            );
        }
        for missing in self.fixture["missing"].as_array().into_iter().flatten() {
            line(
                "missing",
                visible(missing["address"].as_str().unwrap_or("unknown")),
            );
        }
        for limitation in &self.limitations {
            line("limitation", limitation.clone());
        }
        out
    }
}
