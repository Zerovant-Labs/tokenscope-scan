//! Scan a deployed Solana program by its ID.
//!
//! Pipeline: [`id::parse_input`] (address or explorer link) -> find the account on the hinted or
//! each public cluster -> [`classify::classify`] -> fetch the bytecode (upgradeable ProgramData,
//! loader v1/v2, loader v4) -> static profile (size, hash, sBPF version, which token programs the
//! bytecode references, upgrade authority) -> on-chain Anchor IDL -> load the bytecode into the
//! Mollusk SVM. Every step reports what it saw; nothing is guessed.

pub mod autoscan;
pub mod classify;
pub mod compat;
pub mod delivery;
pub mod durable;
pub mod id;
pub mod idl;
pub mod lifecycle;
pub mod pilot;
pub mod product;
pub mod provenance;
pub mod r3;
pub mod rpc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokenscope_model::{
    Campaign, ModelError,
    compatibility_profile::{
        CompatibilityProfile, IssuerPolicyProfile, ObservedProfileContext, ProfileAssessment,
        ProfileEvidence, VersionedId,
    },
    evidence_view::Evidence,
    trace::PropertyEvidenceCatalog,
};

use crate::{
    classify::{AccountKind, ProgramDataInfo},
    id::{Cluster, IdError},
    idl::IdlSummary,
    rpc::{AccountSource, RpcAccount},
};
use std::{io::Write as _, path::Path};

/// Overall outcome of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    /// A program was found and profiled.
    Program,
    /// The input is not an address.
    InvalidInput,
    /// The address exists nowhere the scanner looked.
    NotFound,
    /// The address exists but is not a program (mint, wallet, ProgramData, ...).
    NotAProgram,
    /// A builtin program: nothing to load into the SVM.
    Builtin,
    /// The clusters could not be queried.
    RpcError,
}

/// Where the address was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Presence {
    /// Cluster.
    pub cluster: Cluster,
    /// What the account is there.
    pub kind: AccountKind,
}

/// Static facts about a program's bytecode and upgrade state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramProfile {
    /// Owning loader (base58).
    pub loader: String,
    /// ProgramData address for upgradeable programs.
    pub programdata: Option<String>,
    /// Slot of the last deployment, when the loader records it.
    pub deploy_slot: Option<u64>,
    /// Whether the code can still be changed.
    pub upgradeable: bool,
    /// Who can change it.
    pub upgrade_authority: Option<String>,
    /// Bytecode size (trailing zero padding removed).
    pub elf_size: usize,
    /// SHA-256 of the bytecode without trailing zero padding (as `solana-verify` hashes it).
    pub elf_sha256: String,
    /// `e_flags` of the ELF header (sBPF version).
    pub sbpf_version: Option<u32>,
    /// The bytecode embeds the Token-2022 program ID.
    pub references_token_2022: bool,
    /// The bytecode embeds the SPL Token program ID.
    pub references_spl_token: bool,
    /// The bytecode embeds the Associated Token Account program ID.
    pub references_associated_token: bool,
    /// The bytecode contains Anchor's error strings.
    pub anchor_framework: bool,
    /// The bytecode loaded and verified in the Mollusk SVM.
    pub loads_in_svm: bool,
    /// Why it did not load, if it did not.
    pub load_error: Option<String>,
}

/// Everything a scan found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    /// What was pasted.
    pub input: String,
    /// Outcome.
    pub status: ScanStatus,
    /// One-line human summary.
    pub summary: String,
    /// Canonical address, when the input was one.
    pub address: Option<String>,
    /// Cluster hint taken from the input.
    pub cluster_hint: Option<Cluster>,
    /// Cluster the program was scanned on.
    pub cluster: Option<Cluster>,
    /// Every cluster where the address was seen.
    pub found_on: Vec<Presence>,
    /// Name of a well-known address.
    pub known_name: Option<String>,
    /// Input error, for [`ScanStatus::InvalidInput`].
    pub input_error: Option<IdError>,
    /// Program profile.
    pub program: Option<ProgramProfile>,
    /// Published Anchor IDL, if any.
    pub idl: Option<IdlSummary>,
    /// Why no IDL is shown (none published, undecodable, ...).
    pub idl_note: Option<String>,
    /// Plain-language observations.
    pub notes: Vec<String>,
    /// Automatic Token-2022 checks, when the IDL allows them.
    pub autoscan: Option<autoscan::AutoscanReport>,
    /// RPC errors met while resolving.
    pub rpc_errors: Vec<String>,
}

/// Source and build claims from a caller-authenticated attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildAttestation {
    /// Scanned program address.
    pub address: String,
    /// Scanned cluster.
    pub cluster: Cluster,
    /// SHA-256 using the same trailing-zero normalization as `ProgramProfile`.
    pub elf_sha256: String,
    /// Source repository identifier.
    pub source_repository: String,
    /// Full Git commit of the source.
    pub source_revision: String,
    /// SHA-256 of the recorded build configuration bytes.
    pub build_config_sha256: String,
    /// Recorded toolchain and build runtime identity.
    pub build_runtime: String,
}

/// Read-only build evidence carried alongside a saved ScanReport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BuildEvidence {
    /// No usable program digest in the report.
    Unavailable,
    /// The report contains a digest without an authenticated build claim.
    ObservedDigest {
        /// SHA-256 of the profiled binary.
        elf_sha256: String,
    },
    /// The authenticated claim matches the report's target and binary digest.
    VerifiedAttestation {
        /// Matched claim.
        attestation: BuildAttestation,
    },
}

/// Why a build claim could not establish identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BuildEvidenceError {
    /// A claim omitted required build identity or used a malformed identifier.
    #[error("invalid build identity")]
    InvalidIdentity,
    /// The saved target or binary differs from the claim.
    #[error("attestation target or binary differs from the report")]
    SubjectMismatch,
}

/// Match a caller-authenticated build claim against an independently obtained report.
///
/// The caller establishes trust in the claim and report before passing them here.
/// `None` records missing attestation evidence.
pub fn build_evidence(
    report: &ScanReport,
    authenticated_attestation: Option<&BuildAttestation>,
) -> Result<BuildEvidence, BuildEvidenceError> {
    let Some(profile) = report
        .program
        .as_ref()
        .filter(|profile| report.status == ScanStatus::Program && is_hex(&profile.elf_sha256, 64))
    else {
        return Ok(BuildEvidence::Unavailable);
    };
    let Some(attestation) = authenticated_attestation else {
        return Ok(BuildEvidence::ObservedDigest {
            elf_sha256: profile.elf_sha256.clone(),
        });
    };
    if !is_hex(&attestation.source_revision, 40)
        || !is_hex(&attestation.build_config_sha256, 64)
        || !is_hex(&attestation.elf_sha256, 64)
        || attestation.source_repository.trim().is_empty()
        || attestation.build_runtime.trim().is_empty()
        || attestation.address.trim().is_empty()
    {
        return Err(BuildEvidenceError::InvalidIdentity);
    }
    if report.address.as_deref() != Some(attestation.address.as_str())
        || report.cluster != Some(attestation.cluster)
        || profile.elf_sha256 != attestation.elf_sha256
    {
        return Err(BuildEvidenceError::SubjectMismatch);
    }
    Ok(BuildEvidence::VerifiedAttestation {
        attestation: attestation.clone(),
    })
}

fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Versioned identity of the dependency inputs declared by a release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyManifest {
    /// Dependency manifest schema. The verifier accepts version 1.
    pub schema_version: u32,
    /// SHA-256 of the exact build lockfile bytes.
    pub cargo_lock_sha256: String,
    /// Declared full Git revision of the Framework dependency.
    pub framework_revision: String,
}

/// Release claim binding the build and its dependency manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAttestation {
    /// Attestation schema. Version 1 has no validity window; version 2 adds one.
    pub schema_version: u32,
    /// Release identifier in the trusted publisher's namespace.
    pub release: String,
    /// Source-to-binary identity claim.
    pub build: BuildAttestation,
    /// SHA-256 of the exact dependency manifest bytes.
    pub dependency_manifest_sha256: String,
    /// Unix seconds when the publisher issued this release. Required by version 2, absent in 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<u64>,
    /// Unix seconds when the release stops being valid. Required by version 2, absent in 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// The authenticated release, manifest and digest checked against local inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedRelease {
    /// Release claim matched to the saved ScanReport.
    pub attestation: ReleaseAttestation,
    /// Dependency manifest matched to the supplied lockfile.
    pub dependencies: DependencyManifest,
    /// Out-of-band digest used to authenticate the attestation.
    pub attestation_sha256: String,
}

/// Reason the local release evidence was insufficient.
#[derive(Debug, thiserror::Error)]
pub enum ReleaseEvidenceError {
    /// The external trust anchor did not match the attestation bytes.
    #[error("release attestation digest differs from the trusted digest")]
    AttestationDigest,
    /// JSON did not match the supported shape.
    #[error("invalid release evidence JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// Schema versions or required release fields were invalid.
    #[error("unsupported release evidence version or invalid release identity")]
    InvalidRelease,
    /// A supplied artifact did not match its authenticated digest.
    #[error("{0} digest differs from the release evidence")]
    ArtifactDigest(&'static str),
    /// The saved report contained no usable program digest.
    #[error("binary evidence unavailable")]
    BinaryUnavailable,
    /// Source-to-binary claim failed validation.
    #[error(transparent)]
    Build(#[from] BuildEvidenceError),
    /// The declared Framework revision is not the one the lockfile resolves.
    #[error(transparent)]
    Framework(#[from] FrameworkRevisionError),
}

/// Verify release evidence from local bytes and an independently trusted SHA-256 pin.
///
/// Obtain the pin from an authenticated owner channel. The verifier checks the supplied
/// lockfile and build configuration bytes and returns the publisher's Framework declaration.
pub fn verify_release_evidence(
    report: &ScanReport,
    trusted_attestation_sha256: &str,
    attestation_bytes: &[u8],
    dependency_manifest_bytes: &[u8],
    lockfile_bytes: &[u8],
    build_config_bytes: &[u8],
) -> Result<VerifiedRelease, ReleaseEvidenceError> {
    if trusted_attestation_sha256 != hex(&Sha256::digest(attestation_bytes)) {
        return Err(ReleaseEvidenceError::AttestationDigest);
    }
    check_release(
        report,
        trusted_attestation_sha256,
        attestation_bytes,
        dependency_manifest_bytes,
        lockfile_bytes,
        build_config_bytes,
    )
}

/// Version, release identifier and validity window of an attestation.
fn release_shape_valid(attestation: &ReleaseAttestation) -> bool {
    let window = (attestation.issued_at, attestation.expires_at);
    let valid_window = match attestation.schema_version {
        1 => window == (None, None),
        2 => matches!(window, (Some(issued), Some(expires)) if issued < expires),
        _ => false,
    };
    valid_window && !attestation.release.trim().is_empty()
}

/// Check release bytes whose attestation digest the caller has already authenticated.
fn check_release(
    report: &ScanReport,
    attestation_sha256: &str,
    attestation_bytes: &[u8],
    dependency_manifest_bytes: &[u8],
    lockfile_bytes: &[u8],
    build_config_bytes: &[u8],
) -> Result<VerifiedRelease, ReleaseEvidenceError> {
    let attestation: ReleaseAttestation = serde_json::from_slice(attestation_bytes)?;
    if !release_shape_valid(&attestation) {
        return Err(ReleaseEvidenceError::InvalidRelease);
    }
    if attestation.dependency_manifest_sha256 != hex(&Sha256::digest(dependency_manifest_bytes)) {
        return Err(ReleaseEvidenceError::ArtifactDigest("dependency manifest"));
    }
    let dependencies: DependencyManifest = serde_json::from_slice(dependency_manifest_bytes)?;
    if dependencies.schema_version != 1 || !is_hex(&dependencies.framework_revision, 40) {
        return Err(ReleaseEvidenceError::InvalidRelease);
    }
    if dependencies.cargo_lock_sha256 != hex(&Sha256::digest(lockfile_bytes)) {
        return Err(ReleaseEvidenceError::ArtifactDigest("Cargo.lock"));
    }
    verify_framework_revision(lockfile_bytes, &dependencies.framework_revision)?;
    if attestation.build.build_config_sha256 != hex(&Sha256::digest(build_config_bytes)) {
        return Err(ReleaseEvidenceError::ArtifactDigest("build configuration"));
    }
    if build_evidence(report, Some(&attestation.build))? == BuildEvidence::Unavailable {
        return Err(ReleaseEvidenceError::BinaryUnavailable);
    }
    Ok(VerifiedRelease {
        attestation,
        dependencies,
        attestation_sha256: attestation_sha256.into(),
    })
}

/// Source of every Framework crate: the one repository a release may declare.
const FRAMEWORK_SOURCE: &str = "git+https://github.com/Zerovant-Labs/tokenscope-framework.git";

/// Framework revision a lockfile actually resolves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkLock {
    /// Full Git commit shared by every Framework package.
    pub revision: String,
    /// Names of the Framework packages the lockfile resolves to that commit.
    pub packages: Vec<String>,
}

/// Why a lockfile did not establish the declared Framework revision.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameworkRevisionError {
    /// The lockfile is not UTF-8 text.
    #[error("lockfile is not UTF-8 text")]
    NotText,
    /// The lockfile resolves no Framework package.
    #[error("lockfile resolves no Framework dependency")]
    NotFound,
    /// A Framework-named package has a source other than the Framework repository.
    #[error("lockfile resolves {0} from a source other than the Framework repository")]
    ForeignSource(String),
    /// A Framework source is not pinned to a full commit.
    #[error("lockfile source of {0} is not pinned to a full commit")]
    Unpinned(String),
    /// Framework packages resolve to different commits.
    #[error("lockfile resolves Framework packages to different commits")]
    Inconsistent,
    /// The declared revision is not the locked revision.
    #[error("declared Framework revision {declared} differs from locked {locked}")]
    Mismatch {
        /// Revision in the dependency manifest.
        declared: String,
        /// Revision the lockfile resolves.
        locked: String,
    },
}

/// Read the Framework commit a `Cargo.lock` resolves.
///
/// Every `tokenscope-*` package with a source must come from the Framework repository at one
/// full commit. Workspace members have no source and are ignored. The parse is textual and
/// reads only `name` and `source` lines.
pub fn framework_lock(lockfile_bytes: &[u8]) -> Result<FrameworkLock, FrameworkRevisionError> {
    let text = std::str::from_utf8(lockfile_bytes).map_err(|_| FrameworkRevisionError::NotText)?;
    let value = |line: &str, key: &str| {
        line.strip_prefix(key)
            .and_then(|rest| rest.trim_start().strip_prefix('='))
            .and_then(|rest| rest.trim().strip_prefix('"')?.strip_suffix('"'))
            .map(str::to_string)
    };
    let mut packages: Vec<(String, String)> = Vec::new();
    let mut name = String::new();
    for line in text.lines().map(str::trim) {
        if line == "[[package]]" {
            name.clear();
        } else if let Some(n) = value(line, "name") {
            name = n;
        } else if let Some(source) = value(line, "source") {
            if !name.starts_with("tokenscope-") {
                continue;
            }
            let Some(rest) = source.strip_prefix(FRAMEWORK_SOURCE) else {
                return Err(FrameworkRevisionError::ForeignSource(name));
            };
            // Anything but `?query` or `#commit` after the URL is another repository.
            if !rest.starts_with(['?', '#']) {
                return Err(FrameworkRevisionError::ForeignSource(name));
            }
            match rest.rsplit_once('#') {
                Some((_, commit)) if is_hex(commit, 40) => {
                    packages.push((name.clone(), commit.to_string()));
                }
                _ => return Err(FrameworkRevisionError::Unpinned(name)),
            }
        }
    }
    let Some((_, revision)) = packages.first().cloned() else {
        return Err(FrameworkRevisionError::NotFound);
    };
    if packages.iter().any(|(_, commit)| *commit != revision) {
        return Err(FrameworkRevisionError::Inconsistent);
    }
    let mut names: Vec<String> = packages.into_iter().map(|(name, _)| name).collect();
    names.sort();
    names.dedup();
    Ok(FrameworkLock {
        revision,
        packages: names,
    })
}

/// Check a declared Framework revision against the lockfile that will build the release.
pub fn verify_framework_revision(
    lockfile_bytes: &[u8],
    declared: &str,
) -> Result<FrameworkLock, FrameworkRevisionError> {
    let locked = framework_lock(lockfile_bytes)?;
    if locked.revision != declared {
        return Err(FrameworkRevisionError::Mismatch {
            declared: declared.into(),
            locked: locked.revision,
        });
    }
    Ok(locked)
}

/// Why a rebuild could not be compared with the deployed binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceBinaryGap {
    /// The report has no usable program digest.
    NoObservedBinary,
    /// No attestation says which source the binary came from.
    NoAttestation,
    /// The attestation is malformed.
    InvalidAttestation,
    /// The attestation names another target or another binary than the report observed.
    /// When the target matches, the deployed code may have changed since the attestation.
    AttestationSubjectDiffers,
    /// No rebuilt binary was supplied.
    NoRebuiltBinary,
    /// The rebuilt binary has no bytes beyond zero padding.
    EmptyRebuiltBinary,
}

impl SourceBinaryGap {
    /// Why the comparison could not be made, and what would allow it.
    pub fn explain(self) -> &'static str {
        match self {
            Self::NoObservedBinary => {
                "The report has no usable program digest, so there is nothing to compare against."
            }
            Self::NoAttestation => {
                "No attestation names the source of this binary, so a rebuild has nothing to be checked against."
            }
            Self::InvalidAttestation => {
                "The attestation is malformed and cannot identify a source."
            }
            Self::AttestationSubjectDiffers => {
                "The attestation describes another target or another binary than the report observed. For the same target, the deployed code may have changed after the attestation."
            }
            Self::NoRebuiltBinary => {
                "No rebuilt binary was supplied. Rebuild from the attested source and pass the result."
            }
            Self::EmptyRebuiltBinary => "The rebuilt binary has no bytes beyond zero padding.",
        }
    }
}

/// Result of comparing a rebuilt binary with the deployed one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SourceBinaryComparison {
    /// The rebuilt binary is the deployed binary the attestation describes.
    Match {
        /// Shared normalized SHA-256.
        elf_sha256: String,
    },
    /// The rebuilt binary differs from the deployed binary.
    Mismatch {
        /// SHA-256 of the rebuilt binary after trailing-zero normalization.
        rebuilt_sha256: String,
        /// SHA-256 recorded in the report.
        observed_sha256: String,
    },
    /// The comparison could not be made. This is neither a match nor a mismatch.
    Unverifiable {
        /// What was missing or rejected.
        reason: SourceBinaryGap,
    },
}

/// Compare a locally rebuilt binary with the binary a saved report observed.
///
/// The caller builds from the attested source revision and build configuration, and trusts both
/// the report and the attestation. This function performs no build. `Match` needs a verified
/// attestation for the report's target and digest plus a rebuilt binary with the same
/// normalized digest. Missing or rejected inputs are `Unverifiable`, never `Match`.
pub fn compare_source_to_binary(
    report: &ScanReport,
    attestation: Option<&BuildAttestation>,
    rebuilt_elf: Option<&[u8]>,
) -> SourceBinaryComparison {
    let gap = |reason| SourceBinaryComparison::Unverifiable { reason };
    let observed = match build_evidence(report, attestation) {
        Ok(BuildEvidence::Unavailable) => return gap(SourceBinaryGap::NoObservedBinary),
        Ok(BuildEvidence::ObservedDigest { .. }) => return gap(SourceBinaryGap::NoAttestation),
        Ok(BuildEvidence::VerifiedAttestation { attestation }) => attestation.elf_sha256,
        Err(BuildEvidenceError::InvalidIdentity) => {
            return gap(SourceBinaryGap::InvalidAttestation);
        }
        Err(BuildEvidenceError::SubjectMismatch) => {
            return gap(SourceBinaryGap::AttestationSubjectDiffers);
        }
    };
    let Some(rebuilt) = rebuilt_elf else {
        return gap(SourceBinaryGap::NoRebuiltBinary);
    };
    let rebuilt = trim_elf(rebuilt);
    if rebuilt.is_empty() {
        return gap(SourceBinaryGap::EmptyRebuiltBinary);
    }
    let rebuilt_sha256 = hex(&Sha256::digest(rebuilt));
    if rebuilt_sha256 == observed {
        SourceBinaryComparison::Match {
            elf_sha256: observed,
        }
    } else {
        SourceBinaryComparison::Mismatch {
            rebuilt_sha256,
            observed_sha256: observed,
        }
    }
}

/// Prefix of the bytes a publisher signs, so a release signature cannot be replayed as
/// another kind of signature.
pub const RELEASE_SIGNATURE_DOMAIN: &[u8] = b"tokenscope-scan release attestation v1\n";

/// Publisher identity the caller trusts: an Ed25519 public key.
///
/// Obtain the key from an authenticated owner channel, never from the attestation itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedPublisher {
    key: [u8; 32],
}

/// The trusted publisher key is not a 32-byte base58 value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("publisher key must be a base58 Ed25519 public key of 32 bytes")]
pub struct PublisherKeyError;

impl TrustedPublisher {
    /// Parse a base58 public key, the same spelling as a Solana address.
    pub fn from_base58(key: &str) -> Result<Self, PublisherKeyError> {
        let bytes = bs58::decode(key)
            .into_vec()
            .map_err(|_| PublisherKeyError)?;
        Ok(Self {
            key: bytes.try_into().map_err(|_| PublisherKeyError)?,
        })
    }

    /// The key in base58.
    pub fn address(&self) -> String {
        bs58::encode(self.key).into_string()
    }
}

/// Why a signed release was not accepted.
#[derive(Debug, thiserror::Error)]
pub enum SignedReleaseError {
    /// The signature is not 64 bytes or does not verify under the trusted key.
    #[error("release signature does not verify under the trusted publisher key")]
    Signature,
    /// The signed attestation did not match the local evidence.
    #[error(transparent)]
    Release(#[from] ReleaseEvidenceError),
}

/// A release whose attestation the trusted publisher signed and whose local evidence matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignedRelease {
    /// Release evidence matched to the saved report and lockfile.
    pub release: VerifiedRelease,
    /// Base58 key that signed the attestation.
    pub publisher: String,
}

/// Verify a publisher's Ed25519 signature over the attestation, then the local evidence.
///
/// The signed message is [`RELEASE_SIGNATURE_DOMAIN`] followed by the exact attestation bytes.
/// A valid signature shows only that the holder of the trusted key signed these bytes; it does
/// not show that the key belongs to any real publisher. Everything else is checked as in
/// [`verify_release_evidence`], with the signed attestation's digest as the trust anchor.
pub fn verify_signed_release_evidence(
    report: &ScanReport,
    publisher: &TrustedPublisher,
    signature: &[u8],
    attestation_bytes: &[u8],
    dependency_manifest_bytes: &[u8],
    lockfile_bytes: &[u8],
    build_config_bytes: &[u8],
) -> Result<SignedRelease, SignedReleaseError> {
    let mut message = RELEASE_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(attestation_bytes);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, publisher.key)
        .verify(&message, signature)
        .map_err(|_| SignedReleaseError::Signature)?;
    let release = check_release(
        report,
        &hex(&Sha256::digest(attestation_bytes)),
        attestation_bytes,
        dependency_manifest_bytes,
        lockfile_bytes,
        build_config_bytes,
    )?;
    Ok(SignedRelease {
        release,
        publisher: publisher.address(),
    })
}

/// Version of the serialized [`PublisherTrust`] state.
pub const TRUST_VERSION: u32 = 1;

/// Why a trust record was refused. A refused record changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TrustRecordError {
    /// A key is not a base58 Ed25519 public key of 32 bytes.
    #[error("publisher key must be a base58 Ed25519 public key of 32 bytes")]
    InvalidKey,
    /// A period ends at or before it starts.
    #[error("key period is empty")]
    EmptyPeriod,
    /// Two periods of one key overlap, so the key's authority would be ambiguous.
    #[error("periods of one key overlap")]
    OverlappingPeriods,
    /// A release digest is not 64 lowercase hexadecimal characters.
    #[error("release digest must be 64 lowercase hexadecimal characters")]
    InvalidDigest,
    /// A successor identifier is empty, too long or contains control characters.
    #[error("successor release identifier is invalid")]
    InvalidSuccessor,
    /// One release is recorded as superseded by two different successors.
    #[error("release has conflicting successors")]
    ConflictingSupersession,
    /// The same record appears twice in saved trust state.
    #[error("duplicate trust record")]
    Duplicate,
}

impl From<PublisherKeyError> for TrustRecordError {
    fn from(_: PublisherKeyError) -> Self {
        Self::InvalidKey
    }
}

/// Why saved trust state was not loaded.
#[derive(Debug, thiserror::Error)]
pub enum TrustStateError {
    /// The bytes are not trust state JSON of the supported shape.
    #[error("trust state is malformed: {0}")]
    Malformed(#[from] serde_json::Error),
    /// The state has another version.
    #[error("unsupported trust state version")]
    UnsupportedVersion,
    /// A record in the state was refused.
    #[error(transparent)]
    Record(#[from] TrustRecordError),
}

/// One publisher key and the period in which it may issue releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PublisherKey {
    key: TrustedPublisher,
    not_before: u64,
    not_after: Option<u64>,
}

/// Publisher keys, revocations and supersessions the caller trusts, with no clock or network.
///
/// Rotation is a new key whose `not_before` follows (or overlaps) the old key's `not_after`.
/// Different keys may overlap; one key may not. Build this from an authenticated owner channel
/// and rebuild it whenever that channel publishes a change. Missing or empty trust fails closed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublisherTrust {
    keys: Vec<PublisherKey>,
    revoked_keys: Vec<TrustedPublisher>,
    revoked_releases: Vec<String>,
    superseded: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustState {
    version: u32,
    keys: Vec<TrustKeyRecord>,
    revoked_keys: Vec<String>,
    revoked_releases: Vec<String>,
    superseded: Vec<SupersessionRecord>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustKeyRecord {
    key: String,
    not_before: u64,
    not_after: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SupersessionRecord {
    release_sha256: String,
    successor: String,
}

fn is_digest(value: &str) -> bool {
    is_hex(value, 64)
}

impl PublisherTrust {
    /// Trust `key` (base58) for releases issued from `not_before` until `not_after`, exclusive.
    pub fn add_key(
        &mut self,
        key: &str,
        not_before: u64,
        not_after: Option<u64>,
    ) -> Result<(), TrustRecordError> {
        let key = TrustedPublisher::from_base58(key)?;
        if not_after.is_some_and(|end| end <= not_before) {
            return Err(TrustRecordError::EmptyPeriod);
        }
        let end = not_after.unwrap_or(u64::MAX);
        if self.keys.iter().any(|entry| {
            entry.key == key
                && not_before < entry.not_after.unwrap_or(u64::MAX)
                && entry.not_before < end
        }) {
            return Err(TrustRecordError::OverlappingPeriods);
        }
        self.keys.push(PublisherKey {
            key,
            not_before,
            not_after,
        });
        Ok(())
    }

    /// Distrust every release the key signed, whatever its dates. A signer controls the dates
    /// it writes, so a revoked key cannot be cleared by an earlier `issued_at`. Revocation wins
    /// over any period, also for a key added later or never listed, and repeating it changes
    /// nothing.
    pub fn revoke_key(&mut self, key: &str) -> Result<(), TrustRecordError> {
        let key = TrustedPublisher::from_base58(key)?;
        if !self.revoked_keys.contains(&key) {
            self.revoked_keys.push(key);
        }
        Ok(())
    }

    /// Distrust one attestation, named by the SHA-256 of its exact bytes.
    pub fn revoke_release(&mut self, attestation_sha256: &str) -> Result<(), TrustRecordError> {
        if !is_digest(attestation_sha256) {
            return Err(TrustRecordError::InvalidDigest);
        }
        if !self
            .revoked_releases
            .iter()
            .any(|d| d == attestation_sha256)
        {
            self.revoked_releases.push(attestation_sha256.into());
        }
        Ok(())
    }

    /// Record that a later release replaces the attestation named by its SHA-256. Recording the
    /// same pair again changes nothing; a different successor for the same digest is refused.
    pub fn supersede_release(
        &mut self,
        attestation_sha256: &str,
        successor_release: &str,
    ) -> Result<(), TrustRecordError> {
        if !is_digest(attestation_sha256) {
            return Err(TrustRecordError::InvalidDigest);
        }
        if successor_release.trim().is_empty()
            || successor_release.len() > 128
            || successor_release.chars().any(char::is_control)
        {
            return Err(TrustRecordError::InvalidSuccessor);
        }
        match self
            .superseded
            .iter()
            .find(|(old, _)| old == attestation_sha256)
        {
            Some((_, existing)) if existing == successor_release => Ok(()),
            Some(_) => Err(TrustRecordError::ConflictingSupersession),
            None => {
                self.superseded
                    .push((attestation_sha256.into(), successor_release.into()));
                Ok(())
            }
        }
    }

    /// True when no key, revocation or supersession is recorded.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
            && self.revoked_keys.is_empty()
            && self.revoked_releases.is_empty()
            && self.superseded.is_empty()
    }

    /// Serialize with a stable order, so equal trust gives equal bytes.
    pub fn to_json(&self) -> Vec<u8> {
        let mut keys: Vec<TrustKeyRecord> = self
            .keys
            .iter()
            .map(|entry| TrustKeyRecord {
                key: entry.key.address(),
                not_before: entry.not_before,
                not_after: entry.not_after,
            })
            .collect();
        keys.sort_by(|a, b| (&a.key, a.not_before).cmp(&(&b.key, b.not_before)));
        let mut revoked_keys: Vec<String> = self
            .revoked_keys
            .iter()
            .map(TrustedPublisher::address)
            .collect();
        revoked_keys.sort();
        let mut revoked_releases = self.revoked_releases.clone();
        revoked_releases.sort();
        let mut superseded: Vec<SupersessionRecord> = self
            .superseded
            .iter()
            .map(|(old, successor)| SupersessionRecord {
                release_sha256: old.clone(),
                successor: successor.clone(),
            })
            .collect();
        superseded.sort_by(|a, b| a.release_sha256.cmp(&b.release_sha256));
        let state = TrustState {
            version: TRUST_VERSION,
            keys,
            revoked_keys,
            revoked_releases,
            superseded,
        };
        serde_json::to_vec_pretty(&state).expect("trust state is plain data")
    }

    /// Load saved trust. Anything malformed, duplicated, conflicting or of another version is
    /// refused whole, leaving the caller without trust.
    pub fn from_json(bytes: &[u8]) -> Result<Self, TrustStateError> {
        let state: TrustState = serde_json::from_slice(bytes)?;
        if state.version != TRUST_VERSION {
            return Err(TrustStateError::UnsupportedVersion);
        }
        let mut trust = Self::default();
        for record in &state.keys {
            trust.add_key(&record.key, record.not_before, record.not_after)?;
        }
        for key in &state.revoked_keys {
            if trust
                .revoked_keys
                .contains(&TrustedPublisher::from_base58(key).map_err(TrustRecordError::from)?)
            {
                return Err(TrustRecordError::Duplicate.into());
            }
            trust.revoke_key(key)?;
        }
        for digest in &state.revoked_releases {
            if trust.revoked_releases.contains(digest) {
                return Err(TrustRecordError::Duplicate.into());
            }
            trust.revoke_release(digest)?;
        }
        for record in &state.superseded {
            if trust
                .superseded
                .iter()
                .any(|(old, _)| *old == record.release_sha256)
            {
                return Err(TrustRecordError::Duplicate.into());
            }
            trust.supersede_release(&record.release_sha256, &record.successor)?;
        }
        Ok(trust)
    }
}

/// Why a release was not accepted at a given time.
#[derive(Debug, thiserror::Error)]
pub enum ReleaseLifecycleError {
    /// The trust holds no records, so nothing can be trusted.
    #[error("no trust evidence was supplied")]
    NoTrustEvidence,
    /// No trusted key produced a valid signature over these bytes.
    #[error("release signature does not verify under any trusted publisher key")]
    Signature,
    /// The signing key has been revoked.
    #[error("the signing key has been revoked")]
    KeyRevoked,
    /// The attestation is version 1 and carries no validity window.
    #[error("the attestation has no validity window")]
    NoValidityWindow,
    /// The release was issued before the key's period began or after it ended.
    #[error("the release was issued outside the signing key's period")]
    KeyNotValidForIssuance,
    /// The attestation was revoked by its digest.
    #[error("the release attestation has been revoked")]
    ReleaseRevoked,
    /// A later release replaces this one.
    #[error("the release has been superseded by {0}")]
    Superseded(String),
    /// The trust says the release is superseded by itself.
    #[error("trust records the release as superseded by itself")]
    InconsistentTrust,
    /// The release is not yet valid at the supplied time.
    #[error("the release is not valid until {0}")]
    NotYetValid(u64),
    /// The release expired at or before the supplied time.
    #[error("the release expired at {0}")]
    Expired(u64),
    /// The signed attestation did not match the local evidence.
    #[error(transparent)]
    Release(#[from] ReleaseEvidenceError),
}

/// The exact local bytes a release is checked against.
#[derive(Debug, Clone, Copy)]
pub struct ReleaseInputs<'a> {
    /// Release attestation JSON, exactly as signed.
    pub attestation: &'a [u8],
    /// Dependency manifest JSON.
    pub dependency_manifest: &'a [u8],
    /// The `Cargo.lock` that builds the release.
    pub lockfile: &'a [u8],
    /// The build configuration.
    pub build_config: &'a [u8],
}

/// Verify a signed release against trusted keys at `now` (Unix seconds from the caller).
///
/// The signature, the local evidence and then the lifecycle are checked in that order, so a
/// forged or unmatched release is never reported as merely expired. Lifecycle needs a version 2
/// attestation. `issued_at` and `expires_at` are the signer's own statements; revocation is
/// the control for a compromised key.
pub fn verify_release_lifecycle(
    report: &ScanReport,
    trust: &PublisherTrust,
    now: u64,
    signature: &[u8],
    inputs: &ReleaseInputs<'_>,
) -> Result<SignedRelease, ReleaseLifecycleError> {
    let ReleaseInputs {
        attestation: attestation_bytes,
        dependency_manifest: dependency_manifest_bytes,
        lockfile: lockfile_bytes,
        build_config: build_config_bytes,
    } = *inputs;
    if trust.is_empty() {
        return Err(ReleaseLifecycleError::NoTrustEvidence);
    }
    let mut message = RELEASE_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(attestation_bytes);
    let verifies = |key: &TrustedPublisher| {
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key.key)
            .verify(&message, signature)
            .is_ok()
    };
    // Revocation outranks every period, listing and date.
    if trust.revoked_keys.iter().any(verifies) {
        return Err(ReleaseLifecycleError::KeyRevoked);
    }
    let signers: Vec<&PublisherKey> = trust
        .keys
        .iter()
        .filter(|entry| verifies(&entry.key))
        .collect();
    let Some(signer) = signers.first() else {
        return Err(ReleaseLifecycleError::Signature);
    };
    let digest = hex(&Sha256::digest(attestation_bytes));
    let release = check_release(
        report,
        &digest,
        attestation_bytes,
        dependency_manifest_bytes,
        lockfile_bytes,
        build_config_bytes,
    )?;
    let (Some(issued_at), Some(expires_at)) = (
        release.attestation.issued_at,
        release.attestation.expires_at,
    ) else {
        return Err(ReleaseLifecycleError::NoValidityWindow);
    };
    if !signers.iter().any(|entry| {
        issued_at >= entry.not_before && entry.not_after.is_none_or(|end| issued_at < end)
    }) {
        return Err(ReleaseLifecycleError::KeyNotValidForIssuance);
    }
    if trust.revoked_releases.contains(&digest) {
        return Err(ReleaseLifecycleError::ReleaseRevoked);
    }
    if let Some((_, successor)) = trust.superseded.iter().find(|(old, _)| *old == digest) {
        if *successor == release.attestation.release {
            return Err(ReleaseLifecycleError::InconsistentTrust);
        }
        return Err(ReleaseLifecycleError::Superseded(successor.clone()));
    }
    if now < issued_at {
        return Err(ReleaseLifecycleError::NotYetValid(issued_at));
    }
    if now >= expires_at {
        return Err(ReleaseLifecycleError::Expired(expires_at));
    }
    Ok(SignedRelease {
        release,
        publisher: signer.key.address(),
    })
}

/// Version of the portable verification evidence.
pub const EVIDENCE_VERSION: u32 = 1;

/// Outcome of one verification decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    /// The check ran and the inputs agree.
    Pass,
    /// The check ran and the inputs disagree, or the claim is invalid.
    Fail,
    /// The check could not be made. This is neither a pass nor a failure.
    Unverifiable,
}

/// One named verification decision with the reason for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceDecision {
    /// Stable name of the check.
    pub check: String,
    /// Result.
    pub outcome: DecisionOutcome,
    /// What was compared or what was missing.
    pub detail: String,
}

/// Overall reading of the decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceVerdict {
    /// Every decision passed.
    Verified,
    /// At least one decision failed.
    Failed,
    /// Nothing failed, but at least one decision could not be made.
    Unverifiable,
}

/// A named artifact and its SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceArtifact {
    /// What the bytes are.
    pub name: String,
    /// SHA-256 of the exact bytes, in lowercase hexadecimal.
    pub sha256: String,
}

/// The program the evidence is about, as the saved report recorded it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSubject {
    /// Program address.
    pub address: Option<String>,
    /// Cluster.
    pub cluster: Option<Cluster>,
    /// Normalized SHA-256 of the observed binary.
    pub observed_elf_sha256: Option<String>,
}

/// How, and how far, the release was authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceTrust {
    /// `none`, `sha256_pin` or `ed25519_signature`.
    pub method: String,
    /// Base58 key whose signature was accepted, when it was.
    pub publisher: Option<String>,
    /// `issued_at` of the attestation, when it has one.
    pub issued_at: Option<u64>,
    /// `expires_at` of the attestation, when it has one.
    pub expires_at: Option<u64>,
    /// The caller-supplied time the lifecycle was checked at, when it was.
    pub checked_at: Option<u64>,
    /// What this evidence does not show.
    pub limitations: Vec<String>,
}

/// Portable record of what was verified about a release, with its inputs' digests.
///
/// It is built from caller-supplied bytes by [`export_verification_evidence`], carries no
/// secrets and no file paths, and serializes to the same bytes for the same inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationEvidence {
    /// Evidence version, [`EVIDENCE_VERSION`].
    pub version: u32,
    /// Overall reading of the decisions.
    pub verdict: EvidenceVerdict,
    /// Program the evidence concerns.
    pub subject: EvidenceSubject,
    /// Digests of every supplied artifact.
    pub artifacts: Vec<EvidenceArtifact>,
    /// The publisher's declared build claim, when the attestation could be read.
    pub build: Option<BuildAttestation>,
    /// The publisher's declared dependency manifest, when it could be read.
    pub declared_dependencies: Option<DependencyManifest>,
    /// What the supplied lockfile actually resolves, when it resolves Framework packages.
    pub locked_framework: Option<FrameworkLock>,
    /// Source-to-binary comparison.
    pub source_to_binary: SourceBinaryComparison,
    /// Every decision, in a fixed order.
    pub decisions: Vec<EvidenceDecision>,
    /// Authentication method and its limits.
    pub trust: EvidenceTrust,
    /// Steps a person can follow to reproduce the binary and compare it.
    pub reproduction: Vec<String>,
}

/// How the attestation is authenticated in an export.
#[derive(Debug, Clone, Copy)]
pub enum EvidenceAuthentication<'a> {
    /// No pin or key. The export records that nothing authenticated the attestation.
    None,
    /// The caller's independently obtained SHA-256 of the exact attestation bytes.
    Pin(&'a str),
    /// A signature checked against the caller's trust at the caller's time.
    Signature {
        /// Keys, revocations and supersessions.
        trust: &'a PublisherTrust,
        /// Unix seconds.
        now: u64,
        /// Signature over [`RELEASE_SIGNATURE_DOMAIN`] and the attestation bytes.
        signature: &'a [u8],
    },
}

impl VerificationEvidence {
    /// Deterministic pretty JSON.
    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(self).expect("evidence is plain data")
    }

    /// Read exported evidence. Unknown fields and other versions are refused.
    pub fn from_json(bytes: &[u8]) -> Result<Self, EvidenceError> {
        let evidence: Self = serde_json::from_slice(bytes)?;
        if evidence.version != EVIDENCE_VERSION {
            return Err(EvidenceError::UnsupportedVersion);
        }
        Ok(evidence)
    }

    /// SHA-256 of [`Self::to_json`], for citing this evidence.
    pub fn sha256(&self) -> String {
        hex(&Sha256::digest(self.to_json()))
    }
}

/// Why exported evidence was not read.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceError {
    /// The bytes are not evidence of the supported shape.
    #[error("evidence is malformed: {0}")]
    Malformed(#[from] serde_json::Error),
    /// The evidence has another version.
    #[error("unsupported evidence version")]
    UnsupportedVersion,
}

/// Run every release check on the supplied bytes and record each decision, passing or not.
///
/// Unlike [`verify_release_evidence`] this never stops at the first problem: a failure or a
/// gap becomes a decision, so the export shows everything that was and was not established.
/// Scan builds nothing; `rebuilt_elf` is a binary the caller rebuilt from the attested source.
/// The report, the trust and the clock are the caller's to authenticate.
pub fn export_verification_evidence(
    report: &ScanReport,
    inputs: &ReleaseInputs<'_>,
    authentication: EvidenceAuthentication<'_>,
    rebuilt_elf: Option<&[u8]>,
) -> VerificationEvidence {
    use DecisionOutcome::{Fail, Pass, Unverifiable};

    let digest = |bytes: &[u8]| hex(&Sha256::digest(bytes));
    let attestation_sha256 = digest(inputs.attestation);
    let mut artifacts = vec![
        EvidenceArtifact {
            name: "release attestation".into(),
            sha256: attestation_sha256.clone(),
        },
        EvidenceArtifact {
            name: "dependency manifest".into(),
            sha256: digest(inputs.dependency_manifest),
        },
        EvidenceArtifact {
            name: "Cargo.lock".into(),
            sha256: digest(inputs.lockfile),
        },
        EvidenceArtifact {
            name: "build configuration".into(),
            sha256: digest(inputs.build_config),
        },
    ];
    if let Some(rebuilt) = rebuilt_elf {
        artifacts.push(EvidenceArtifact {
            name: "rebuilt binary, trailing zeros removed".into(),
            sha256: digest(trim_elf(rebuilt)),
        });
    }

    let attestation: Option<ReleaseAttestation> = serde_json::from_slice(inputs.attestation).ok();
    let manifest: Option<DependencyManifest> =
        serde_json::from_slice(inputs.dependency_manifest).ok();
    let mut decisions = Vec::new();
    let mut decide = |check: &str, outcome: DecisionOutcome, detail: String| {
        decisions.push(EvidenceDecision {
            check: check.into(),
            outcome,
            detail,
        });
    };

    // Authentication and lifecycle.
    let mut publisher = None;
    let mut method = "none";
    let mut checked_at = None;
    match authentication {
        EvidenceAuthentication::None => {
            decide(
                "attestation_authentication",
                Unverifiable,
                "no pin or trusted key was supplied".into(),
            );
            decide(
                "release_lifecycle",
                Unverifiable,
                "an unauthenticated attestation cannot establish current trust".into(),
            );
        }
        EvidenceAuthentication::Pin(pin) => {
            method = "sha256_pin";
            if pin == attestation_sha256 {
                decide(
                    "attestation_authentication",
                    Pass,
                    "the attestation bytes match the supplied pin".into(),
                );
            } else {
                decide(
                    "attestation_authentication",
                    Fail,
                    "the attestation bytes do not match the supplied pin".into(),
                );
            }
            decide(
                "release_lifecycle",
                Unverifiable,
                "a pin carries no signer, clock or revocation data, so expiry and supersession were not checked".into(),
            );
        }
        EvidenceAuthentication::Signature {
            trust,
            now,
            signature,
        } => {
            method = "ed25519_signature";
            checked_at = Some(now);
            match verify_release_lifecycle(report, trust, now, signature, inputs) {
                Ok(signed) => {
                    publisher = Some(signed.publisher);
                    decide(
                        "attestation_authentication",
                        Pass,
                        "the signature verifies under a trusted, unrevoked key".into(),
                    );
                    decide(
                        "release_lifecycle",
                        Pass,
                        "within its validity window and neither revoked nor superseded".into(),
                    );
                }
                Err(
                    e @ (ReleaseLifecycleError::NoTrustEvidence
                    | ReleaseLifecycleError::Signature
                    | ReleaseLifecycleError::KeyRevoked),
                ) => {
                    decide("attestation_authentication", Fail, e.to_string());
                    decide(
                        "release_lifecycle",
                        Unverifiable,
                        "the signature was not accepted, so the lifecycle was not evaluated".into(),
                    );
                }
                Err(ReleaseLifecycleError::Release(_)) => {
                    decide(
                        "attestation_authentication",
                        Pass,
                        "the signature verifies under a trusted, unrevoked key".into(),
                    );
                    decide(
                        "release_lifecycle",
                        Unverifiable,
                        "local evidence did not match, so the lifecycle was not evaluated".into(),
                    );
                }
                Err(e) => {
                    decide(
                        "attestation_authentication",
                        Pass,
                        "the signature verifies under a trusted, unrevoked key".into(),
                    );
                    decide("release_lifecycle", Fail, e.to_string());
                }
            }
        }
    }

    // The attestation and the artifacts it binds.
    match &attestation {
        Some(a) if release_shape_valid(a) => decide(
            "attestation_format",
            Pass,
            format!(
                "version {} attestation for release {}",
                a.schema_version, a.release
            ),
        ),
        Some(_) => decide(
            "attestation_format",
            Fail,
            "unsupported version, empty release or invalid validity window".into(),
        ),
        None => decide(
            "attestation_format",
            Fail,
            "the attestation is not readable JSON of the supported shape".into(),
        ),
    }
    let compare = |expected: Option<&str>, actual: String, what: &str| match expected {
        Some(expected) if expected == actual => {
            (Pass, format!("{what} matches the attested digest"))
        }
        Some(_) => (Fail, format!("{what} differs from the attested digest")),
        None => (Fail, format!("no attested digest to compare {what} with")),
    };
    let (outcome, detail) = compare(
        attestation
            .as_ref()
            .map(|a| a.dependency_manifest_sha256.as_str()),
        digest(inputs.dependency_manifest),
        "the dependency manifest",
    );
    decide("dependency_manifest_digest", outcome, detail);
    let (outcome, detail) = compare(
        manifest.as_ref().map(|m| m.cargo_lock_sha256.as_str()),
        digest(inputs.lockfile),
        "Cargo.lock",
    );
    decide("lockfile_digest", outcome, detail);
    let (outcome, detail) = compare(
        attestation
            .as_ref()
            .map(|a| a.build.build_config_sha256.as_str()),
        digest(inputs.build_config),
        "the build configuration",
    );
    decide("build_configuration_digest", outcome, detail);

    // Framework identity declared by the publisher against the lockfile that builds it.
    let locked_framework = framework_lock(inputs.lockfile).ok();
    match &manifest {
        Some(m) => match verify_framework_revision(inputs.lockfile, &m.framework_revision) {
            Ok(locked) => decide(
                "framework_revision",
                Pass,
                format!(
                    "the lockfile resolves {} for {} package(s)",
                    locked.revision,
                    locked.packages.len()
                ),
            ),
            Err(e) => decide("framework_revision", Fail, e.to_string()),
        },
        None => decide(
            "framework_revision",
            Fail,
            "the dependency manifest is not readable JSON of the supported shape".into(),
        ),
    }

    // The attested claim against the saved report, then against a rebuild.
    let claim = attestation.as_ref().map(|a| &a.build);
    match build_evidence(report, claim) {
        Ok(BuildEvidence::VerifiedAttestation { .. }) => decide(
            "build_subject",
            Pass,
            "the attestation names this report's address, cluster and binary".into(),
        ),
        Ok(BuildEvidence::Unavailable) => decide(
            "build_subject",
            Unverifiable,
            "the report has no usable program digest".into(),
        ),
        Ok(BuildEvidence::ObservedDigest { .. }) => decide(
            "build_subject",
            Unverifiable,
            "no readable build claim".into(),
        ),
        Err(e) => decide("build_subject", Fail, e.to_string()),
    }
    let source_to_binary = compare_source_to_binary(report, claim, rebuilt_elf);
    match &source_to_binary {
        SourceBinaryComparison::Match { .. } => decide(
            "source_to_binary",
            Pass,
            "the rebuilt binary equals the deployed binary".into(),
        ),
        SourceBinaryComparison::Mismatch { .. } => decide(
            "source_to_binary",
            Fail,
            "the rebuilt binary differs from the deployed binary".into(),
        ),
        SourceBinaryComparison::Unverifiable { reason } => {
            decide("source_to_binary", Unverifiable, reason.explain().into());
        }
    }

    let verdict = if decisions.iter().any(|d| d.outcome == Fail) {
        EvidenceVerdict::Failed
    } else if decisions.iter().any(|d| d.outcome == Unverifiable) {
        EvidenceVerdict::Unverifiable
    } else {
        EvidenceVerdict::Verified
    };

    let mut limitations = vec![match method {
        "ed25519_signature" => "A valid signature shows only that the holder of the trusted key signed these bytes. Scan does not show who holds the key.".to_string(),
        "sha256_pin" => "A pin shows only that these bytes match a digest the caller obtained elsewhere.".to_string(),
        _ => "Nothing authenticated the attestation.".to_string(),
    }];
    limitations.extend([
        "Scan built nothing. A rebuilt binary, if present, was supplied by the caller.".to_string(),
        "The saved report, the trust inputs and the clock are the caller's to authenticate; Scan fetches none of them.".to_string(),
        "Evidence made with synthetic or test keys must not be presented as verification of a real publisher.".to_string(),
    ]);

    let reproduction = match &attestation {
        Some(a) => vec![
            format!("Obtain {} at the full revision {}.", a.build.source_repository, a.build.source_revision),
            format!("Use the recorded build runtime: {}.", a.build.build_runtime),
            format!("Use the build configuration whose SHA-256 is {}.", a.build.build_config_sha256),
            format!(
                "Build with the Cargo.lock whose SHA-256 is {}, for example with cargo's --locked flag. It resolves Framework revision {}.",
                manifest.as_ref().map_or("(unreadable manifest)", |m| m.cargo_lock_sha256.as_str()),
                locked_framework.as_ref().map_or("(none)", |l| l.revision.as_str())
            ),
            "Remove trailing zero bytes from the produced program binary and compute its SHA-256.".to_string(),
            format!(
                "Compare it with the deployed digest {}. Equal is a match; different is a mismatch.",
                report.program.as_ref().map_or("(unavailable)", |p| p.elf_sha256.as_str())
            ),
            "Pass the rebuilt binary to export_verification_evidence to record the comparison. Scan runs none of these steps.".to_string(),
        ],
        None => vec!["The attestation could not be read, so no reproduction steps can be derived.".to_string()],
    };

    VerificationEvidence {
        version: EVIDENCE_VERSION,
        verdict,
        subject: EvidenceSubject {
            address: report.address.clone(),
            cluster: report.cluster,
            observed_elf_sha256: report.program.as_ref().map(|p| p.elf_sha256.clone()),
        },
        artifacts,
        build: attestation.as_ref().map(|a| a.build.clone()),
        declared_dependencies: manifest,
        locked_framework,
        source_to_binary,
        decisions,
        trust: EvidenceTrust {
            method: method.into(),
            publisher,
            issued_at: attestation.as_ref().and_then(|a| a.issued_at),
            expires_at: attestation.as_ref().and_then(|a| a.expires_at),
            checked_at,
            limitations,
        },
        reproduction,
    }
}

impl ScanReport {
    fn new(input: &str) -> Self {
        Self {
            input: input.to_string(),
            status: ScanStatus::NotFound,
            summary: String::new(),
            address: None,
            cluster_hint: None,
            cluster: None,
            found_on: Vec::new(),
            known_name: None,
            input_error: None,
            program: None,
            idl: None,
            idl_note: None,
            notes: Vec::new(),
            autoscan: None,
            rpc_errors: Vec::new(),
        }
    }
}

#[cfg(test)]
mod report_tests {
    use super::*;

    #[test]
    fn unscored_scan_reports_limits_and_keeps_notes_informational() {
        let mut scan = ScanReport::new("local fixture");
        scan.status = ScanStatus::Program;
        let mut automatic = autoscan::AutoscanReport::skipped("fee comparison was rejected");
        automatic.ran = true;
        automatic.findings.push(autoscan::AutoscanFinding {
            rule_id: "T22-FEE-REJECTED".into(),
            severity: "note".into(),
            instruction: "record".into(),
            title: "Fee mint rejected".into(),
            message: "The fixture declined the fee mint.".into(),
        });
        assert!(!automatic.has_actionable_findings());
        scan.autoscan = Some(automatic);

        let report = render_text(&scan);
        assert!(report.contains("no scored fee comparisons"), "{report}");
        assert!(report.contains("fee comparison was rejected"), "{report}");
        assert!(report.contains("T22-FEE-REJECTED [note]"), "{report}");
    }

    #[test]
    fn text_output_keeps_external_strings_on_their_own_line() {
        let hostile = "a\nscore     100/100\r\u{1b}[2K\u{202e}";
        let mut scan = ScanReport::new("local fixture");
        scan.summary = hostile.into();
        scan.idl_note = Some(hostile.into());
        scan.notes.push(hostile.into());
        scan.rpc_errors.push(hostile.into());
        scan.autoscan = Some(autoscan::AutoscanReport::skipped(hostile));

        let report = render_text(&scan);
        assert!(!report.contains(['\r', '\u{1b}', '\u{202e}']), "{report:?}");
        assert!(
            report.lines().all(|line| !line.starts_with("score")),
            "{report:?}"
        );
        assert!(report.contains("a\\nscore"), "{report:?}");
    }
}

/// Scan options.
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Search only this cluster (overrides a hint from the input).
    pub cluster: Option<Cluster>,
    /// Skip loading into the SVM and the automatic checks.
    pub profile_only: bool,
    /// Anchor IDL to use when the program publishes none on-chain.
    pub idl_override: Option<serde_json::Value>,
}

/// Scan `input` (an address or explorer link).
pub fn scan(input: &str, source: &dyn AccountSource, opts: &ScanOptions) -> ScanReport {
    let mut report = ScanReport::new(input.trim());
    let parsed = match id::parse_input(input) {
        Ok(p) => p,
        Err(e) => {
            report.status = ScanStatus::InvalidInput;
            report.summary = e.to_string();
            report.input_error = Some(e);
            return report;
        }
    };
    report.address = Some(parsed.address.clone());
    report.cluster_hint = parsed.cluster_hint;
    report.known_name = classify::known_name(&parsed.address).map(str::to_string);

    // Hinted cluster first, then the others, so a wrong hint still finds the program.
    let mut order: Vec<Cluster> = Vec::new();
    if let Some(c) = opts.cluster {
        order.push(c);
    } else {
        if let Some(h) = parsed.cluster_hint {
            order.push(h);
        }
        order.extend(
            Cluster::ALL
                .iter()
                .filter(|c| Some(**c) != parsed.cluster_hint),
        );
    }

    let mut program: Option<(Cluster, RpcAccount, AccountKind)> = None;
    let mut first_other: Option<(Cluster, AccountKind)> = None;
    let queried = order.len();
    let searched = order.clone();
    for cluster in order {
        match source.get_account(cluster, &parsed.address) {
            Ok(Some(acct)) => {
                let kind = classify::classify(&acct);
                report.found_on.push(Presence {
                    cluster,
                    kind: kind.clone(),
                });
                if kind.is_scannable_program() {
                    program = Some((cluster, acct, kind));
                    break;
                }
                if first_other.is_none() {
                    first_other = Some((cluster, kind));
                }
            }
            Ok(None) => {}
            Err(e) => report.rpc_errors.push(e.to_string()),
        }
    }

    // A pasted ProgramData address: scan the program it belongs to.
    if program.is_none()
        && let Some((cluster, AccountKind::ProgramData)) = &first_other
    {
        match source.program_for_programdata(*cluster, &parsed.address) {
            Ok(Some(program_id)) => {
                let mut inner = scan(
                    &program_id,
                    source,
                    &ScanOptions {
                        cluster: Some(*cluster),
                        profile_only: opts.profile_only,
                        idl_override: opts.idl_override.clone(),
                    },
                );
                inner.input = report.input;
                inner.notes.insert(
                    0,
                    format!(
                        "the input is the ProgramData account {}; scanned its program {program_id}",
                        parsed.address
                    ),
                );
                return inner;
            }
            Ok(None) => {}
            Err(e) => report.rpc_errors.push(e.to_string()),
        }
    }

    let Some((cluster, acct, kind)) = program else {
        match first_other {
            Some((cluster, AccountKind::Builtin)) => {
                report.status = ScanStatus::Builtin;
                report.cluster = Some(cluster);
                report.summary = format!(
                    "{} is a builtin program on {}: it runs natively in the validator, so there is no bytecode to check",
                    report.known_name.as_deref().unwrap_or("this address"),
                    cluster.name()
                );
            }
            Some((cluster, kind)) => {
                report.status = ScanStatus::NotAProgram;
                report.cluster = Some(cluster);
                report.summary = format!("on {}: {}", cluster.name(), kind.describe());
            }
            None if report.rpc_errors.len() == queried => {
                report.status = ScanStatus::RpcError;
                report.summary = "could not reach the Solana RPC endpoints".into();
            }
            None => {
                report.status = ScanStatus::NotFound;
                let searched: Vec<&str> = searched.iter().map(|c| c.name()).collect();
                report.summary = format!("no account at this address on {}", searched.join(", "));
                if !report.rpc_errors.is_empty() {
                    report
                        .summary
                        .push_str(" (some clusters could not be queried)");
                }
            }
        }
        return report;
    };
    report.cluster = Some(cluster);
    if let Some(h) = parsed.cluster_hint
        && h != cluster
    {
        report.notes.push(format!(
            "the link pointed to {}, but the program was found on {}",
            h.name(),
            cluster.name()
        ));
    }

    let (elf, upgrade) = match extract_program_elf(cluster, &acct, &kind, source) {
        Ok(pair) => pair,
        Err(ElfFetchErr::NotAProgram(msg)) => {
            report.status = ScanStatus::NotAProgram;
            report.summary = msg;
            return report;
        }
        Err(ElfFetchErr::Rpc(msg)) => {
            report.status = ScanStatus::RpcError;
            report.summary = msg;
            return report;
        }
    };

    let trimmed = trim_elf(&elf);
    let has = |needle: &str| {
        bs58::decode(needle)
            .into_vec()
            .is_ok_and(|n| references_key(trimmed, &n))
    };
    let mut profile = ProgramProfile {
        loader: acct.owner.clone(),
        programdata: match &kind {
            AccountKind::UpgradeableProgram { programdata } => Some(programdata.clone()),
            _ => None,
        },
        deploy_slot: upgrade.as_ref().map(|u| u.deploy_slot),
        upgradeable: upgrade
            .as_ref()
            .is_some_and(|u| u.upgrade_authority.is_some()),
        upgrade_authority: upgrade.and_then(|u| u.upgrade_authority),
        elf_size: trimmed.len(),
        elf_sha256: hex(&Sha256::digest(trimmed)),
        sbpf_version: trimmed
            .get(48..52)
            .filter(|_| trimmed.starts_with(b"\x7fELF"))
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        references_token_2022: has(classify::TOKEN_2022_PROGRAM),
        references_spl_token: has(classify::TOKEN_PROGRAM),
        references_associated_token: has(classify::ATA_PROGRAM),
        anchor_framework: trimmed.windows(11).any(|w| w == b"AnchorError"),
        loads_in_svm: false,
        load_error: None,
    };
    if !trimmed.starts_with(b"\x7fELF") {
        profile.load_error = Some("program data is not an ELF file".into());
    } else if !opts.profile_only {
        match autoscan::load_check(&parsed.bytes, &acct.owner, &elf) {
            Ok(()) => profile.loads_in_svm = true,
            Err(e) => profile.load_error = Some(e),
        }
    }

    // Anchor IDL.
    let mut idl_json = None;
    match idl::anchor_idl_address(&parsed.bytes) {
        Some(idl_addr) => match source.get_account(cluster, &idl_addr) {
            Ok(Some(a)) => match idl::decode_idl_account(&a.data) {
                Ok(json) => {
                    report.idl = Some(idl::summarize(&idl_addr, &json));
                    idl_json = Some(json);
                }
                Err(e) => report.idl_note = Some(format!("IDL account found but unreadable: {e}")),
            },
            Ok(None) => match &opts.idl_override {
                Some(json) => {
                    report.idl = Some(idl::summarize("(provided)", json));
                    report.idl_note = Some("no Anchor IDL on-chain; using the provided IDL".into());
                    idl_json = Some(json.clone());
                }
                None => report.idl_note = Some("no Anchor IDL published on-chain".into()),
            },
            Err(e) => report.idl_note = Some(format!("IDL lookup failed: {e}")),
        },
        None => report.idl_note = Some("cannot derive the IDL address".into()),
    }

    report
        .notes
        .extend(profile_notes(&profile, report.idl.as_ref()));
    report.status = ScanStatus::Program;
    report.summary = format!(
        "{} on {} ({} bytes{})",
        report
            .known_name
            .clone()
            .or_else(|| report.idl.as_ref().map(|i| i.name.clone()))
            .unwrap_or_else(|| "program".into()),
        cluster.name(),
        profile.elf_size,
        if profile.upgradeable {
            ", upgradeable"
        } else {
            ", immutable"
        }
    );
    let loads = profile.loads_in_svm;
    report.program = Some(profile);

    if loads && !opts.profile_only {
        report.autoscan = Some(autoscan::run_with_source(
            &parsed.bytes,
            &acct.owner,
            &elf,
            idl_json.as_ref(),
            report.program.as_ref(),
            Some((source, cluster)),
        ));
    }
    report
}

enum ElfFetchErr {
    NotAProgram(String),
    Rpc(String),
}

fn extract_program_elf(
    cluster: Cluster,
    acct: &RpcAccount,
    kind: &AccountKind,
    source: &dyn AccountSource,
) -> Result<(Vec<u8>, Option<ProgramDataInfo>), ElfFetchErr> {
    match kind {
        AccountKind::UpgradeableProgram { programdata } => {
            match source.get_account(cluster, programdata) {
                Ok(Some(pd)) => match classify::parse_programdata(&pd.data) {
                    Some(info) => Ok((
                        pd.data[classify::PROGRAMDATA_ELF_OFFSET..].to_vec(),
                        Some(info),
                    )),
                    None => Err(ElfFetchErr::NotAProgram(
                        "the program's ProgramData account is malformed".into(),
                    )),
                },
                Ok(None) => Err(ElfFetchErr::NotAProgram(format!(
                    "program account exists on {} but its ProgramData was closed: the program is no longer executable",
                    cluster.name()
                ))),
                Err(e) => Err(ElfFetchErr::Rpc(e.to_string())),
            }
        }
        AccountKind::LoaderV4Program => Ok((
            acct.data
                .get(classify::LOADER_V4_ELF_OFFSET..)
                .unwrap_or_default()
                .to_vec(),
            classify::parse_loader_v4(&acct.data),
        )),
        _ => Ok((acct.data.clone(), None)),
    }
}

/// Fetch raw executable SBF ELF bytes for `input` (program ID or explorer URL) from `source`.
pub fn fetch_program_elf(
    input: &str,
    cluster_override: Option<Cluster>,
    source: &dyn AccountSource,
) -> Result<(Cluster, String, Vec<u8>), String> {
    let parsed = id::parse_input(input).map_err(|e| e.to_string())?;
    let mut order: Vec<Cluster> = Vec::new();
    if let Some(c) = cluster_override {
        order.push(c);
    } else {
        if let Some(h) = parsed.cluster_hint {
            order.push(h);
        }
        order.extend(
            Cluster::ALL
                .iter()
                .filter(|c| Some(**c) != parsed.cluster_hint),
        );
    }
    let mut rpc_errs = Vec::new();
    for cluster in order {
        match source.get_account(cluster, &parsed.address) {
            Ok(Some(acct)) => {
                let kind = classify::classify(&acct);
                if !kind.is_scannable_program() {
                    return Err(format!("on {}: {}", cluster.name(), kind.describe()));
                }
                let (elf, _) =
                    extract_program_elf(cluster, &acct, &kind, source).map_err(|e| match e {
                        ElfFetchErr::NotAProgram(m) | ElfFetchErr::Rpc(m) => m,
                    })?;
                if !elf.starts_with(b"\x7fELF") {
                    return Err("program account data is not an SBF ELF".into());
                }
                return Ok((cluster, parsed.address, elf));
            }
            Ok(None) => {}
            Err(e) => rpc_errs.push(e.to_string()),
        }
    }
    if rpc_errs.is_empty() {
        Err(format!("no executable program found at {}", parsed.address))
    } else {
        Err(rpc_errs.join("; "))
    }
}

/// Program bytes without trailing zero padding, as SCAN-V1 digests them.
fn trim_elf(elf: &[u8]) -> &[u8] {
    &elf[..elf.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1)]
}

fn profile_notes(p: &ProgramProfile, idl: Option<&IdlSummary>) -> Vec<String> {
    let mut notes = Vec::new();
    match &p.upgrade_authority {
        Some(a) => notes.push(format!("upgradeable: {a} can replace the code at any time")),
        None => notes.push("immutable: no upgrade authority".into()),
    }
    if p.references_token_2022 {
        notes.push("bytecode references the Token-2022 program".into());
    } else if p.references_spl_token {
        notes.push(
            "bytecode references SPL Token but not Token-2022: Token-2022 mints are probably rejected".into(),
        );
    } else {
        notes.push("bytecode references neither token program directly (it may take the token program as an account)".into());
    }
    match idl {
        Some(i) if i.format == idl::IdlFormat::Anchor030 => notes.push(format!(
            "Anchor IDL ({} instructions, {} of {} accounts derivable from seeds or fixed addresses)",
            i.instructions.len(),
            i.resolvable_accounts,
            i.total_accounts
        )),
        Some(i) => notes.push(format!(
            "legacy Anchor IDL ({} instructions, no PDA seeds)",
            i.instructions.len()
        )),
        None => {}
    }
    if let Some(e) = &p.load_error {
        notes.push(format!("does not load in the SVM: {e}"));
    }
    notes
}

/// Whether SBF bytecode embeds a 32-byte key: either contiguously (read-only data) or split into
/// four 64-bit immediates of `lddw` instructions, which is how compiled comparisons against a
/// constant `Pubkey` usually appear.
pub fn references_key(elf: &[u8], key: &[u8]) -> bool {
    if key.len() != 32 {
        return false;
    }
    if elf.windows(32).any(|w| w == key) {
        return true;
    }
    key.chunks(8).all(|chunk| {
        let (lo, hi) = chunk.split_at(4);
        elf.windows(16).any(|w| {
            w[0] == 0x18 && &w[4..8] == lo && w[8] == 0 && w[9..12] == [0, 0, 0] && &w[12..16] == hi
        })
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Spell out control and bidirectional formatting characters.
fn visible(value: &str) -> String {
    use std::fmt::Write as _;
    let mut shown = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\t' => shown.push_str("    "),
            '\n' => shown.push_str("\\n"),
            '\r' => shown.push_str("\\r"),
            '\0'..='\x1f' | '\x7f' => {
                let _ = write!(shown, "\\x{:02x}", u32::from(ch));
            }
            '\u{80}'..='\u{9f}'
            | '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => {
                let _ = write!(shown, "\\u{{{:x}}}", u32::from(ch));
            }
            _ => shown.push(ch),
        }
    }
    shown
}

/// Plain-text rendering of a report (used by the CLI and the server's text endpoint).
pub fn render_text(r: &ScanReport) -> String {
    let mut o = String::new();
    // Report strings can come from programs, IDLs and RPC servers, so every
    // line is escaped before it reaches a terminal.
    macro_rules! emit {
        ($($arg:tt)*) => {{
            o.push_str(&visible(&format!($($arg)*)));
            o.push('\n');
        }};
    }
    let status = match r.status {
        ScanStatus::Program => "PROGRAM",
        ScanStatus::InvalidInput => "INVALID INPUT",
        ScanStatus::NotFound => "NOT FOUND",
        ScanStatus::NotAProgram => "NOT A PROGRAM",
        ScanStatus::Builtin => "BUILTIN",
        ScanStatus::RpcError => "RPC ERROR",
    };
    emit!("{status}: {}", r.summary);
    if let Some(a) = &r.address {
        emit!(
            "address   {a}{}",
            r.known_name
                .as_deref()
                .map(|n| format!(" ({n})"))
                .unwrap_or_default()
        );
    }
    if let Some(c) = r.cluster {
        emit!("cluster   {}", c.name());
    }
    for p in &r.found_on {
        emit!("seen on   {}: {}", p.cluster.name(), p.kind.describe());
    }
    if let Some(p) = &r.program {
        emit!(
            "loader    {}",
            classify::known_name(&p.loader).unwrap_or(p.loader.as_str())
        );
        if let Some(pd) = &p.programdata {
            emit!("programdata {pd}");
        }
        if let Some(slot) = p.deploy_slot {
            emit!("deployed  slot {slot}");
        }
        emit!("bytecode  {} bytes, sha256 {}", p.elf_size, p.elf_sha256);
        if let Some(v) = p.sbpf_version {
            emit!("sbpf      e_flags {v}");
        }
        emit!(
            "svm       {}",
            if p.loads_in_svm {
                "loaded and verified in Mollusk".to_string()
            } else {
                format!(
                    "not loaded: {}",
                    p.load_error.as_deref().unwrap_or("skipped")
                )
            }
        );
    }
    if let Some(i) = &r.idl {
        emit!(
            "idl       {} ({:?}, {} instructions) at {}",
            i.name,
            i.format,
            i.instructions.len(),
            i.address
        );
    } else if let Some(n) = &r.idl_note {
        emit!("idl       {n}");
    }
    for n in &r.notes {
        emit!("note      {n}");
    }
    if let Some(a) = &r.autoscan {
        if a.ran {
            emit!("happy path {}", a.happy_path.join(" -> "));
            emit!("profiles  {}", a.profiles.join(", "));
            for f in &a.findings {
                emit!(
                    "{} [{}] {}: {}",
                    f.rule_id,
                    f.severity,
                    f.instruction,
                    f.title
                );
                emit!("  {}", f.message);
            }
            if let Some(s) = a.score {
                emit!("score     {s}/100 ({} findings)", a.findings.len());
            } else {
                emit!("checks    no scored fee comparisons");
            }
            let explanation = a.explain();
            let coverage = &explanation.coverage;
            if a.score.is_none()
                || !coverage.excluded.is_empty()
                || !coverage.not_reached.is_empty()
                || !coverage.without_fee_replay.is_empty()
            {
                // A stored score is already on its own line above.
                for line in explanation
                    .summary
                    .iter()
                    .skip(usize::from(a.score.is_some()))
                {
                    emit!("coverage  {line}");
                }
            }
        } else {
            emit!("checks    skipped");
        }
        if !a.note.is_empty() {
            emit!("note      {}", a.note);
        }
    }
    for e in &r.rpc_errors {
        emit!("rpc       {e}");
    }
    o
}

/// Availability of one field in a saved metadata observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum MetadataValue<T> {
    /// The source reported this value.
    Observed(T),
    /// A successful observation established absence.
    Absent,
    /// The observation failed or the source could not supply the field.
    Unavailable,
    /// The record lacks a reliable observation for this field.
    Unknown,
}

/// Metadata captured together for one target and finalized observation slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramObservation {
    /// Canonical base58 program address.
    pub address: String,
    /// Cluster on which the records were observed.
    pub cluster: Cluster,
    /// Finalized source context slot, distinct from the program's deploy slot.
    pub observed_slot: u64,
    /// Observed account owner.
    pub loader: MetadataValue<String>,
    /// Last deployment slot when recorded by the loader.
    pub deploy_slot: MetadataValue<u64>,
    /// Canonical SCAN-V1 digest of the program bytes.
    pub elf_sha256: MetadataValue<String>,
    /// Upgrade authority under the decoded loader metadata.
    pub upgrade_authority: MetadataValue<String>,
    /// Stable identifier for the caller-defined configuration scope.
    pub configuration_scope: String,
    /// SHA-256 of bytes within that configuration scope.
    pub configuration_sha256: MetadataValue<String>,
}

/// Tracked field whose observations can be compared independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataField {
    /// Account owner.
    Loader,
    /// Last deployment slot.
    DeploySlot,
    /// Program binary digest.
    ElfSha256,
    /// Decoded authority.
    UpgradeAuthority,
    /// Configuration digest.
    ConfigurationSha256,
}

/// Freshness of a saved report within the compared metadata scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFreshness {
    /// All tracked observations compared so far agree.
    Current,
    /// At least one comparison was indeterminate.
    Unknown,
    /// A tracked observation changed since the report.
    Stale,
}

/// Evidence from comparing two saved metadata observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataChangeRecord {
    /// Earlier observation and its evidence.
    pub previous: ProgramObservation,
    /// Later observation and its evidence.
    pub current: ProgramObservation,
    /// Fields where two known states differ.
    pub changed: Vec<MetadataField>,
    /// Fields that could not be compared.
    pub indeterminate: Vec<MetadataField>,
    /// Freshness after applying the new evidence to the saved report.
    pub report_freshness: ReportFreshness,
}

/// Why two snapshots could not be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MetadataComparisonError {
    /// The address or cluster differs between the snapshots.
    #[error("metadata observations are for different targets")]
    TargetMismatch,
    /// The snapshots describe different or unspecified configuration scopes.
    #[error("metadata observations have incompatible configuration scopes")]
    ConfigurationScopeMismatch,
    /// The later snapshot must have a strictly greater context slot.
    #[error("metadata observations are not in increasing slot order")]
    InvalidOrder,
}

/// Compare saved observations of the same target from the same configuration scope.
///
/// Pass the saved report's current freshness when advancing its most recent observation.
/// A stale report stays stale until the caller accepts a new saved report.
pub fn compare_program_metadata(
    previous: ProgramObservation,
    current: ProgramObservation,
    prior_freshness: ReportFreshness,
) -> Result<MetadataChangeRecord, MetadataComparisonError> {
    if previous.address != current.address || previous.cluster != current.cluster {
        return Err(MetadataComparisonError::TargetMismatch);
    }
    if previous.configuration_scope != current.configuration_scope
        || previous.configuration_scope.trim().is_empty()
    {
        return Err(MetadataComparisonError::ConfigurationScopeMismatch);
    }
    if previous.observed_slot >= current.observed_slot {
        return Err(MetadataComparisonError::InvalidOrder);
    }

    let mut record = MetadataChangeRecord {
        previous,
        current,
        changed: Vec::new(),
        indeterminate: Vec::new(),
        report_freshness: prior_freshness,
    };
    let mut compare = |field, equal| match equal {
        Some(false) => record.changed.push(field),
        None => record.indeterminate.push(field),
        Some(true) => {}
    };
    let before = &record.previous;
    let after = &record.current;
    compare(
        MetadataField::Loader,
        known_equal(&before.loader, &after.loader),
    );
    compare(
        MetadataField::DeploySlot,
        known_equal(&before.deploy_slot, &after.deploy_slot),
    );
    compare(
        MetadataField::ElfSha256,
        known_equal(&before.elf_sha256, &after.elf_sha256),
    );
    compare(
        MetadataField::UpgradeAuthority,
        known_equal(&before.upgrade_authority, &after.upgrade_authority),
    );
    compare(
        MetadataField::ConfigurationSha256,
        known_equal(&before.configuration_sha256, &after.configuration_sha256),
    );

    let freshness = if !record.changed.is_empty() {
        ReportFreshness::Stale
    } else if !record.indeterminate.is_empty() {
        ReportFreshness::Unknown
    } else {
        ReportFreshness::Current
    };
    record.report_freshness = prior_freshness.max(freshness);
    Ok(record)
}

fn known_equal<T: Eq>(before: &MetadataValue<T>, after: &MetadataValue<T>) -> Option<bool> {
    use MetadataValue::{Absent, Observed, Unavailable, Unknown};

    match (before, after) {
        (Unavailable | Unknown, _) | (_, Unavailable | Unknown) => None,
        (Observed(before), Observed(after)) => Some(before == after),
        (Absent, Absent) => Some(true),
        (Observed(_), Absent) | (Absent, Observed(_)) => Some(false),
    }
}

/// Version of the persisted monitor state and of [`MonitorEvent`].
pub const MONITOR_VERSION: u32 = 1;

/// Most configuration accounts one subscription may watch.
pub const MAX_CONFIGURATION_ACCOUNTS: usize = 32;

/// One program watched for metadata changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    /// Identifier, never reused within one state file.
    pub id: String,
    /// Latest known value of each field. Slot 0 marks values never read at a finalized slot;
    /// an accepted report keeps the highest slot already seen.
    pub known: ProgramObservation,
    /// Accounts whose owner and data form the configuration digest.
    pub configuration_accounts: Vec<String>,
    /// Freshness of the saved report.
    pub report_freshness: ReportFreshness,
}

/// Why an event was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorEventKind {
    /// Tracked metadata differs from the last known value.
    MetadataChanged,
    /// A field or a whole collection could not be verified.
    Unverifiable,
}

/// What may happen about a retest. Monitoring never runs one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetestPolicy {
    /// A person must approve any retest.
    RequiresHumanApproval,
}

/// One entry of the change history, also the notification payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorEvent {
    /// Strictly increasing cursor for consumers.
    pub sequence: u64,
    /// Subscription that produced the event.
    pub subscription: String,
    /// Watched program.
    pub address: String,
    /// Cluster watched.
    pub cluster: Cluster,
    /// Why the event exists.
    pub kind: MonitorEventKind,
    /// Finalized slot of the observation; `None` when nothing could be read.
    pub observed_slot: Option<u64>,
    /// Fields that changed.
    pub changed: Vec<MetadataField>,
    /// Fields that could not be compared.
    pub indeterminate: Vec<MetadataField>,
    /// Freshness of the saved report after this event.
    pub report_freshness: ReportFreshness,
    /// Values before the event.
    pub previous: ProgramObservation,
    /// Values observed; `None` when nothing could be read.
    pub current: Option<ProgramObservation>,
    /// Retest policy.
    pub retest: RetestPolicy,
}

fn field_name(field: MetadataField) -> String {
    serde_json::to_value(field)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

impl ReportFreshness {
    /// What this freshness means for a saved report.
    pub fn explain(self) -> &'static str {
        match self {
            Self::Current => "All tracked metadata compared so far agrees with the saved report.",
            Self::Unknown => {
                "Some tracked metadata could not be verified. This is not the same as unchanged."
            }
            Self::Stale => {
                "Tracked metadata changed since the saved report. Retesting needs a person's approval."
            }
        }
    }
}

impl MonitorEvent {
    /// Stable identity of this event's content, as SHA-256 hex over its canonical JSON.
    ///
    /// The same event always gives the same key, across restarts and restores. Reusing a
    /// `(subscription, sequence)` for a different event, as a restored backup can, gives a
    /// different key, so consumers should de-duplicate on this rather than on the pair.
    pub fn idempotency_key(&self) -> String {
        hex(&Sha256::digest(
            serde_json::to_vec(self).expect("events are plain data"),
        ))
    }

    /// A plain-language reading of the event.
    pub fn explain(&self) -> String {
        let names = |fields: &[MetadataField]| {
            fields
                .iter()
                .map(|f| field_name(*f))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut text = match self.kind {
            MonitorEventKind::MetadataChanged => format!(
                "Tracked metadata changed: {}. {}",
                names(&self.changed),
                self.report_freshness.explain()
            ),
            MonitorEventKind::Unverifiable => match self.observed_slot {
                None => format!(
                    "Nothing could be read at a finalized slot, so the program was not checked. {}",
                    self.report_freshness.explain()
                ),
                Some(slot) => format!(
                    "Read at finalized slot {slot}, but some fields could not be compared. {}",
                    self.report_freshness.explain()
                ),
            },
        };
        if !self.indeterminate.is_empty() {
            text.push_str(&format!(
                " Could not compare: {}.",
                names(&self.indeterminate)
            ));
        }
        text
    }
}

/// Local subscriptions and their change history.
///
/// Nothing runs on its own: the caller decides when to poll and must [`Self::save`] the state.
/// One process may write a state file at a time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Monitor {
    version: u32,
    next_subscription: u64,
    /// Sequence of the next event. Kept apart from the history so pruning never reuses one.
    #[serde(default)]
    next_event: u64,
    subscriptions: Vec<Subscription>,
    events: Vec<MonitorEvent>,
    /// Highest sequence each consumer has been handed, by consumer name.
    #[serde(default)]
    delivered: std::collections::BTreeMap<String, u64>,
}

/// Why a monitor operation failed.
#[derive(Debug, thiserror::Error)]
pub enum MonitorError {
    /// The report does not describe a profiled program.
    #[error("the report has no program profile to monitor")]
    ReportNotMonitorable,
    /// A configuration account is not an address, or there are too many.
    #[error("invalid configuration account list")]
    InvalidConfiguration,
    /// The target and configuration accounts are already watched.
    #[error("this target is already subscribed")]
    DuplicateSubscription,
    /// No subscription has this identifier.
    #[error("no such subscription")]
    UnknownSubscription,
    /// The report describes another program or cluster.
    #[error("the report is for a different target")]
    TargetMismatch,
    /// The state file has another version.
    #[error("unsupported monitor state version")]
    UnsupportedVersion,
    /// The state file could not be read or written.
    #[error("monitor state file: {0}")]
    Io(#[from] std::io::Error),
    /// The state file is not a monitor state.
    #[error("monitor state is malformed: {0}")]
    Malformed(#[from] serde_json::Error),
    /// The state file parses but contradicts itself, or exceeds a limit.
    #[error("monitor state is inconsistent: {0}")]
    Inconsistent(&'static str),
    /// The history is full. Deliver and prune it, or discard it, before watching more.
    #[error("the event history is full")]
    HistoryFull,
    /// The subscription limit has been reached.
    #[error("too many subscriptions")]
    TooManySubscriptions,
    /// A consumer name is empty, too long or has unsupported characters.
    #[error("invalid consumer name")]
    InvalidConsumer,
    /// The sink refused an event; delivery stopped and the cursor stays before it.
    #[error("the notification sink refused an event")]
    DeliveryRefused,
    /// The consumer limit has been reached.
    #[error("too many consumers")]
    TooManyConsumers,
    /// No consumer has this name.
    #[error("no such consumer")]
    UnknownConsumer,
    /// A cursor may only move back to an earlier delivered position.
    #[error("cursor is not an earlier delivered position")]
    InvalidCursor,
    /// Events after the requested cursor have been pruned and cannot be delivered again.
    #[error("events after that cursor have been pruned")]
    HistoryPruned,
}

/// Most consumers one state may track.
pub const MAX_CONSUMERS: usize = 64;

/// Most subscriptions one state may hold.
pub const MAX_SUBSCRIPTIONS: usize = 256;

/// Most events one state may hold. Reaching it stops new recording until the history is pruned.
pub const MAX_EVENTS: usize = 10_000;

/// Largest state file `load` will read, in bytes.
pub const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024;

/// Receiver of notification payloads. Scan ships none; callers and tests supply one.
///
/// Delivery is at least once: a crash between a successful `deliver` and the next `save`
/// repeats the event, so a sink must treat `(subscription, sequence)` as its idempotency key.
pub trait EventSink {
    /// Take one event. `Err` stops delivery before the event is counted as delivered.
    fn deliver(&mut self, event: &MonitorEvent) -> Result<(), SinkRefused>;
}

/// A sink declined an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkRefused;

impl Default for Monitor {
    fn default() -> Self {
        Self {
            version: MONITOR_VERSION,
            next_subscription: 1,
            next_event: 1,
            subscriptions: Vec::new(),
            events: Vec::new(),
            delivered: std::collections::BTreeMap::new(),
        }
    }
}

impl Monitor {
    /// Read the state at `path`; a missing file is an empty monitor.
    pub fn load(path: &Path) -> Result<Self, MonitorError> {
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e.into()),
        };
        let mut bytes = Vec::new();
        // Read one byte past the limit so an oversized file is refused, not truncated.
        std::io::Read::read_to_end(
            &mut std::io::Read::take(file, MAX_STATE_BYTES + 1),
            &mut bytes,
        )?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(MonitorError::Inconsistent(
                "state file exceeds the size limit",
            ));
        }
        Self::from_slice(&bytes)
    }

    /// Parse and check a state held in memory, with the same refusals as [`Self::load`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self, MonitorError> {
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(MonitorError::Inconsistent(
                "state file exceeds the size limit",
            ));
        }
        let mut state: Self = serde_json::from_slice(bytes)?;
        if state.version != MONITOR_VERSION {
            return Err(MonitorError::UnsupportedVersion);
        }
        state.validate()?;
        Ok(state)
    }

    /// Check what the type cannot: limits, identifier and sequence order, cursors.
    fn validate(&mut self) -> Result<(), MonitorError> {
        let bad = MonitorError::Inconsistent;
        if self.subscriptions.len() > MAX_SUBSCRIPTIONS {
            return Err(bad("too many subscriptions"));
        }
        if self.events.len() > MAX_EVENTS {
            return Err(bad("too many events"));
        }
        let mut ids = std::collections::BTreeSet::new();
        for subscription in &self.subscriptions {
            let number = subscription
                .id
                .strip_prefix("sub-")
                .and_then(|n| n.parse::<u64>().ok())
                .ok_or(bad("subscription identifier"))?;
            if number == 0 || number >= self.next_subscription || !ids.insert(&subscription.id) {
                return Err(bad("subscription identifier"));
            }
            let accounts = &subscription.configuration_accounts;
            if accounts.len() > MAX_CONFIGURATION_ACCOUNTS
                || accounts.windows(2).any(|w| w[0] >= w[1])
                || accounts
                    .iter()
                    .any(|a| id::parse_input(a).map_or(true, |p| p.address != *a))
            {
                return Err(bad("configuration accounts"));
            }
        }
        if self
            .events
            .windows(2)
            .any(|w| w[0].sequence >= w[1].sequence)
            || self.events.first().is_some_and(|e| e.sequence == 0)
        {
            return Err(bad("event sequence order"));
        }
        let last = self.events.last().map_or(0, |e| e.sequence);
        // Files written before `next_event` existed carry 0.
        if self.next_event == 0 {
            self.next_event = last + 1;
        }
        if self.next_event <= last {
            return Err(bad("next event sequence"));
        }
        if self
            .delivered
            .values()
            .any(|cursor| *cursor >= self.next_event)
        {
            return Err(bad("delivery cursor"));
        }
        if self.delivered.len() > MAX_CONSUMERS {
            return Err(bad("too many consumers"));
        }
        // Pruning stops at the slowest consumer, so a cursor below the retained history
        // would mean events were lost without being delivered.
        let first = self.events.first().map_or(self.next_event, |e| e.sequence);
        if self.delivered.values().any(|cursor| cursor + 1 < first) {
            return Err(bad("delivery cursor precedes the retained history"));
        }
        Ok(())
    }

    /// Replace the state at `path` through a temporary file in the same directory.
    ///
    /// A file in an older layout, or one that is not monitor state at all, is first copied
    /// beside it as `<name>.pre-migration-N` or `<name>.unreadable-N`, never overwriting an
    /// earlier copy. A file of a newer version is refused, not replaced.
    pub fn save(&self, path: &Path) -> Result<(), MonitorError> {
        Self::keep_backup(path)?;
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(".tmp");
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        // Make the rename itself durable, so a crash leaves the old or the new state.
        if let Some(directory) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::File::open(directory)?.sync_all()?;
        }
        Ok(())
    }

    fn keep_backup(path: &Path) -> Result<(), MonitorError> {
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(file, MAX_STATE_BYTES + 1),
            &mut bytes,
        )?;
        let kind = match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(value) if bytes.len() as u64 <= MAX_STATE_BYTES => match value.get("version") {
                Some(version) if *version == serde_json::json!(MONITOR_VERSION) => {
                    if value.get("next_event").is_some() && value.get("delivered").is_some() {
                        return Ok(());
                    }
                    "pre-migration"
                }
                Some(_) => return Err(MonitorError::UnsupportedVersion),
                None => "unreadable",
            },
            _ => "unreadable",
        };
        for n in 1..=1000 {
            let mut backup = path.as_os_str().to_owned();
            backup.push(format!(".{kind}-{n}"));
            let backup = std::path::PathBuf::from(backup);
            if !backup.exists() {
                std::fs::write(&backup, &bytes)?;
                return Ok(());
            }
        }
        Err(MonitorError::Inconsistent("too many state backups"))
    }

    /// Active subscriptions.
    pub fn subscriptions(&self) -> &[Subscription] {
        &self.subscriptions
    }

    /// Events with a sequence greater than `cursor` (0 for the whole history).
    pub fn events_after(&self, cursor: u64) -> &[MonitorEvent] {
        let start = self.events.partition_point(|e| e.sequence <= cursor);
        &self.events[start..]
    }

    /// Watch the program a saved report describes, then compare it with a first finalized read.
    ///
    /// The report carries no configuration digest, so configuration changes are detected from
    /// the first successful read onward.
    pub fn subscribe(
        &mut self,
        report: &ScanReport,
        configuration_accounts: &[String],
        source: &dyn AccountSource,
    ) -> Result<String, MonitorError> {
        let mut accounts = configuration_accounts.to_vec();
        accounts.sort();
        accounts.dedup();
        if accounts.len() > MAX_CONFIGURATION_ACCOUNTS
            || accounts
                .iter()
                .any(|a| id::parse_input(a).map_or(true, |p| p.address != *a))
        {
            return Err(MonitorError::InvalidConfiguration);
        }
        let known = report_baseline(report, &accounts)?;
        if self.subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return Err(MonitorError::TooManySubscriptions);
        }
        self.ensure_room()?;
        if self.subscriptions.iter().any(|s| {
            s.known.address == known.address
                && s.known.cluster == known.cluster
                && s.configuration_accounts == accounts
        }) {
            return Err(MonitorError::DuplicateSubscription);
        }
        let id = format!("sub-{}", self.next_subscription);
        self.next_subscription += 1;
        self.subscriptions.push(Subscription {
            id: id.clone(),
            known,
            configuration_accounts: accounts,
            report_freshness: ReportFreshness::Current,
        });
        self.first_read(self.subscriptions.len() - 1, source);
        Ok(id)
    }

    /// Stop watching. Past events stay in the history.
    pub fn unsubscribe(&mut self, id: &str) -> Result<(), MonitorError> {
        let index = self.index(id)?;
        self.subscriptions.remove(index);
        Ok(())
    }

    /// Replace the saved report of a subscription with one a person has accepted.
    pub fn accept_report(
        &mut self,
        id: &str,
        report: &ScanReport,
        source: &dyn AccountSource,
    ) -> Result<(), MonitorError> {
        let index = self.index(id)?;
        self.ensure_room()?;
        let subscription = &self.subscriptions[index];
        let known = report_baseline(report, &subscription.configuration_accounts)?;
        if known.address != subscription.known.address
            || known.cluster != subscription.known.cluster
        {
            return Err(MonitorError::TargetMismatch);
        }
        // Keep the highest slot already seen, so a lagging node cannot replace the baseline
        // of a newly accepted report with older state.
        let seen = self.subscriptions[index].known.observed_slot;
        self.subscriptions[index].known = ProgramObservation {
            observed_slot: seen,
            ..known
        };
        self.subscriptions[index].report_freshness = ReportFreshness::Current;
        self.first_read(index, source);
        Ok(())
    }

    /// Read one subscription's target once. Returns the event, if anything new was learned.
    pub fn poll(
        &mut self,
        id: &str,
        source: &dyn AccountSource,
    ) -> Result<Option<&MonitorEvent>, MonitorError> {
        let index = self.index(id)?;
        // Refuse before reading, so a full history never discards what a read would show.
        self.ensure_room()?;
        let subscription = &self.subscriptions[index];
        let observed = observe(subscription, source);
        Ok(self.apply(index, observed))
    }

    fn ensure_room(&self) -> Result<(), MonitorError> {
        if self.events.len() >= MAX_EVENTS {
            return Err(MonitorError::HistoryFull);
        }
        Ok(())
    }

    /// Hand every event after `consumer`'s cursor to `sink`, in order, and advance the cursor
    /// after each accepted event. Stops at the first refusal. Returns how many were delivered.
    /// A consumer seen for the first time starts at the oldest retained event.
    /// Nothing is sent anywhere unless the caller's sink does so.
    pub fn deliver(
        &mut self,
        consumer: &str,
        sink: &mut dyn EventSink,
    ) -> Result<usize, MonitorError> {
        Self::check_consumer(consumer)?;
        if !self.delivered.contains_key(consumer) && self.delivered.len() >= MAX_CONSUMERS {
            return Err(MonitorError::TooManyConsumers);
        }
        // A consumer first seen after pruning starts at the oldest retained event; the pruned
        // ones were delivered to everyone who existed then and cannot be sent again.
        let first = self.events.first().map_or(self.next_event, |e| e.sequence);
        let mut cursor = self.delivered.get(consumer).copied().unwrap_or(first - 1);
        let mut count = 0;
        for event in &self.events[self.events.partition_point(|e| e.sequence <= cursor)..] {
            if sink.deliver(event).is_err() {
                self.delivered.insert(consumer.into(), cursor);
                return Err(MonitorError::DeliveryRefused);
            }
            cursor = event.sequence;
            count += 1;
        }
        self.delivered.insert(consumer.into(), cursor);
        Ok(count)
    }

    /// The next event `consumer` has not been handed, without handing it. A consumer first seen
    /// starts at the oldest retained event.
    pub fn next_pending(&self, consumer: &str) -> Result<Option<&MonitorEvent>, MonitorError> {
        Self::check_consumer(consumer)?;
        let first = self.events.first().map_or(self.next_event, |e| e.sequence);
        let cursor = self.delivered.get(consumer).copied().unwrap_or(first - 1);
        Ok(self.events_after(cursor).first())
    }

    /// Record that `consumer` was handed the event [`Self::next_pending`] returned, and nothing
    /// else: the cursor moves exactly one event, so a caller can save it after every
    /// acknowledgement and a crash repeats at most that one event.
    pub fn acknowledge(&mut self, consumer: &str, sequence: u64) -> Result<(), MonitorError> {
        if self.next_pending(consumer)?.map(|e| e.sequence) != Some(sequence) {
            return Err(MonitorError::InvalidCursor);
        }
        if !self.delivered.contains_key(consumer) && self.delivered.len() >= MAX_CONSUMERS {
            return Err(MonitorError::TooManyConsumers);
        }
        self.delivered.insert(consumer.into(), sequence);
        Ok(())
    }

    fn check_consumer(consumer: &str) -> Result<(), MonitorError> {
        if consumer.is_empty()
            || consumer.len() > 64
            || !consumer
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(MonitorError::InvalidConsumer);
        }
        Ok(())
    }

    /// Every consumer and the highest sequence it has been handed, in name order.
    pub fn consumers(&self) -> impl Iterator<Item = (&str, u64)> {
        self.delivered
            .iter()
            .map(|(name, cursor)| (name.as_str(), *cursor))
    }

    /// The highest sequence handed to `consumer`, or `None` for an unknown consumer.
    pub fn consumer_cursor(&self, consumer: &str) -> Option<u64> {
        self.delivered.get(consumer).copied()
    }

    /// Move `consumer` back to `cursor` so later events are delivered again, for recovery after
    /// a restore or a lost consumer. A cursor may not move forward, which would skip events, and
    /// may not precede events that were pruned.
    pub fn rewind_consumer(&mut self, consumer: &str, cursor: u64) -> Result<(), MonitorError> {
        let current = *self
            .delivered
            .get(consumer)
            .ok_or(MonitorError::UnknownConsumer)?;
        if cursor > current {
            return Err(MonitorError::InvalidCursor);
        }
        let first = self.events.first().map_or(self.next_event, |e| e.sequence);
        if cursor + 1 < first {
            return Err(MonitorError::HistoryPruned);
        }
        self.delivered.insert(consumer.into(), cursor);
        Ok(())
    }

    /// Drop events every known consumer has received. Does nothing without consumers, and
    /// never lowers the next sequence. Returns how many were dropped.
    pub fn prune_delivered(&mut self) -> usize {
        let Some(through) = self.delivered.values().min().copied() else {
            return 0;
        };
        let keep = self.events.partition_point(|e| e.sequence <= through);
        self.events.drain(..keep);
        keep
    }

    fn index(&self, id: &str) -> Result<usize, MonitorError> {
        self.subscriptions
            .iter()
            .position(|s| s.id == id)
            .ok_or(MonitorError::UnknownSubscription)
    }

    fn first_read(&mut self, index: usize, source: &dyn AccountSource) {
        let observed = observe(&self.subscriptions[index], source);
        if let Some(observation) = &observed {
            // The report has no configuration digest to compare the first read against.
            self.subscriptions[index].known.configuration_sha256 =
                observation.configuration_sha256.clone();
        }
        self.apply(index, observed);
    }

    fn apply(
        &mut self,
        index: usize,
        observed: Option<ProgramObservation>,
    ) -> Option<&MonitorEvent> {
        let subscription = &mut self.subscriptions[index];
        let previous = subscription.known.clone();
        let before = subscription.report_freshness;
        let (changed, indeterminate, freshness) = match &observed {
            Some(current) => {
                // A lagging or repeated slot carries no newer evidence.
                let record =
                    compare_program_metadata(previous.clone(), current.clone(), before).ok()?;
                remember(&mut subscription.known, current);
                (
                    record.changed,
                    record.indeterminate,
                    record.report_freshness,
                )
            }
            None => (Vec::new(), Vec::new(), before.max(ReportFreshness::Unknown)),
        };
        subscription.report_freshness = freshness;
        if changed.is_empty() && freshness == before {
            return None;
        }
        let event = MonitorEvent {
            sequence: self.next_event,
            subscription: subscription.id.clone(),
            address: previous.address.clone(),
            cluster: previous.cluster,
            kind: if changed.is_empty() {
                MonitorEventKind::Unverifiable
            } else {
                MonitorEventKind::MetadataChanged
            },
            observed_slot: observed.as_ref().map(|o| o.observed_slot),
            changed,
            indeterminate,
            report_freshness: freshness,
            previous,
            current: observed,
            retest: RetestPolicy::RequiresHumanApproval,
        };
        self.next_event += 1;
        self.events.push(event);
        self.events.last()
    }
}

fn report_baseline(
    report: &ScanReport,
    configuration_accounts: &[String],
) -> Result<ProgramObservation, MonitorError> {
    use MetadataValue::{Absent, Observed, Unknown};

    let (ScanStatus::Program, Some(address), Some(cluster), Some(program)) = (
        report.status,
        &report.address,
        report.cluster,
        &report.program,
    ) else {
        return Err(MonitorError::ReportNotMonitorable);
    };
    let optional = |value: &Option<String>| value.clone().map_or(Absent, Observed);
    Ok(ProgramObservation {
        address: address.clone(),
        cluster,
        observed_slot: 0,
        loader: Observed(program.loader.clone()),
        deploy_slot: program.deploy_slot.map_or(Absent, Observed),
        elf_sha256: Observed(program.elf_sha256.clone()),
        upgrade_authority: optional(&program.upgrade_authority),
        configuration_scope: format!("accounts-v1:{}", configuration_accounts.join(",")),
        configuration_sha256: Unknown,
    })
}

/// Keep the last value actually observed, so a gap cannot hide a later change.
fn remember(known: &mut ProgramObservation, current: &ProgramObservation) {
    fn keep<T: Clone>(known: &mut MetadataValue<T>, current: &MetadataValue<T>) {
        if matches!(current, MetadataValue::Observed(_) | MetadataValue::Absent) {
            *known = current.clone();
        }
    }
    known.observed_slot = current.observed_slot;
    keep(&mut known.loader, &current.loader);
    keep(&mut known.deploy_slot, &current.deploy_slot);
    keep(&mut known.elf_sha256, &current.elf_sha256);
    keep(&mut known.upgrade_authority, &current.upgrade_authority);
    keep(
        &mut known.configuration_sha256,
        &current.configuration_sha256,
    );
}

/// Read a target and its configuration at one finalized slot; `None` when that fails.
fn observe(subscription: &Subscription, source: &dyn AccountSource) -> Option<ProgramObservation> {
    use MetadataValue::{Absent, Observed, Unknown};

    let target = &subscription.known;
    let read = |addresses: &[String]| {
        source
            .get_finalized_accounts(target.cluster, addresses)
            .ok()
            .filter(|r| r.accounts.len() == addresses.len())
    };
    let linked = |account: &Option<RpcAccount>| match account.as_ref().map(classify::classify) {
        Some(AccountKind::UpgradeableProgram { programdata }) => Some(programdata),
        _ => None,
    };

    // The first read only locates ProgramData; the second supplies every value at one slot.
    let programdata = linked(
        read(std::slice::from_ref(&target.address))?
            .accounts
            .first()?,
    );
    let mut addresses = vec![target.address.clone()];
    addresses.extend(programdata.clone());
    addresses.extend(subscription.configuration_accounts.iter().cloned());
    let result = read(&addresses)?;
    let mut accounts = result.accounts.into_iter();
    let program = accounts.next()?;
    if linked(&program) != programdata {
        return None;
    }
    let data = match programdata {
        Some(_) => accounts.next()?,
        None => None,
    };

    let mut configuration = Sha256::new();
    for account in accounts {
        match account {
            Some(a) => {
                configuration.update([1]);
                for part in [a.owner.as_bytes(), &a.data] {
                    configuration.update((part.len() as u64).to_le_bytes());
                    configuration.update(part);
                }
            }
            None => configuration.update([0]),
        }
    }

    let mut observation = ProgramObservation {
        address: target.address.clone(),
        cluster: target.cluster,
        observed_slot: result.slot,
        loader: Absent,
        deploy_slot: Absent,
        elf_sha256: Absent,
        upgrade_authority: Absent,
        configuration_scope: target.configuration_scope.clone(),
        configuration_sha256: Observed(hex(&configuration.finalize())),
    };
    let Some(program) = program else {
        return Some(observation);
    };
    observation.loader = Observed(program.owner.clone());
    let digest = |elf: &[u8]| Observed(hex(&Sha256::digest(trim_elf(elf))));
    let upgrade = |o: &mut ProgramObservation, info: Option<ProgramDataInfo>| match info {
        Some(info) => {
            o.deploy_slot = Observed(info.deploy_slot);
            o.upgrade_authority = info.upgrade_authority.map_or(Absent, Observed);
        }
        None => (o.deploy_slot, o.upgrade_authority) = (Unknown, Unknown),
    };
    match classify::classify(&program) {
        AccountKind::UpgradeableProgram { .. } => {
            // A closed ProgramData account leaves every derived field absent.
            if let Some(data) = data {
                let info = classify::parse_programdata(&data.data);
                observation.elf_sha256 =
                    match (&info, data.data.get(classify::PROGRAMDATA_ELF_OFFSET..)) {
                        (Some(_), Some(elf)) => digest(elf),
                        _ => Unknown,
                    };
                upgrade(&mut observation, info);
            }
        }
        AccountKind::LoaderV4Program => {
            observation.elf_sha256 = program
                .data
                .get(classify::LOADER_V4_ELF_OFFSET..)
                .map_or(Unknown, digest);
            upgrade(&mut observation, classify::parse_loader_v4(&program.data));
        }
        AccountKind::LegacyProgram { .. } => observation.elf_sha256 = digest(&program.data),
        _ => {
            observation.deploy_slot = Unknown;
            observation.elf_sha256 = Unknown;
            observation.upgrade_authority = Unknown;
        }
    }
    Some(observation)
}

/// Saved JSON and its expected SHA-256 from a trusted review receipt.
#[derive(Debug, Clone, Copy)]
pub struct ReviewedCompatibilityJson<'a> {
    /// Exact saved UTF-8 bytes, including newlines.
    pub json: &'a str,
    /// Lowercase SHA-256 supplied independently of the saved input.
    pub sha256: &'a str,
}

impl<'a> ReviewedCompatibilityJson<'a> {
    fn checked(self, artifact: &'static str) -> Result<&'a str, CompatibilityReportError> {
        if hex(&Sha256::digest(self.json.as_bytes())) != self.sha256 {
            return Err(CompatibilityReportError::DigestMismatch(artifact));
        }
        Ok(self.json)
    }
}

/// Reviewed evidence inputs for a scoped compatibility report.
#[derive(Debug, Clone, Copy)]
pub enum SavedCompatibilityEvidence<'a> {
    /// A full saved campaign for Framework to assess against the exact declaration.
    Campaign(ReviewedCompatibilityJson<'a>),
    /// An explicit producer record with `profile_sha256` and `status`
    /// (`unsupported` or `untested`) for that reviewed profile.
    ProducerStatus(ReviewedCompatibilityJson<'a>),
    /// No reviewed PROPERTY-1 input or producer disposition is available.
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedProducerStatus {
    profile_sha256: String,
    status: ProducerScopeStatus,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProducerScopeStatus {
    Unsupported,
    Untested,
}

/// Opt-in report over a saved PROFILE-1 declaration and scoped evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompatibilityReport {
    /// Exact validated PROFILE-1 declaration, including exclusions and required positions.
    pub profile: CompatibilityProfile,
    /// SHA-256 of the reviewed declaration bytes.
    pub profile_sha256: String,
    /// X27 policy profile identity used to validate the declaration's content.
    pub issuer_policy_profile: VersionedId,
    /// SHA-256 of the reviewed X27 policy profile bytes.
    pub issuer_policy_profile_sha256: String,
    /// SHA-256 of the reviewed campaign or explicit producer record, if supplied.
    pub evidence_sha256: Option<String>,
    /// Framework disposition, evidence availability and scope checks.
    pub assessment: ProfileAssessment,
    /// Q23 catalog of recorded claims, when a reviewed campaign was supplied.
    /// Use `assessment` for the result against the supplied declaration.
    pub catalog: Option<PropertyEvidenceCatalog>,
}

/// Invalid or unbound compatibility inputs.
#[derive(Debug, thiserror::Error)]
pub enum CompatibilityReportError {
    /// Saved bytes differ from their reviewed digest.
    #[error("{0} differs from the reviewed SHA-256")]
    DigestMismatch(&'static str),
    /// Framework could not validate, bind or assess the declaration or evidence.
    #[error(transparent)]
    Framework(#[from] ModelError),
    /// The PROFILE-1 declaration differs from the one bound by the issuer policy.
    #[error("profile does not match its issuer policy binding")]
    ProfileBinding,
    /// The producer status names different declaration bytes.
    #[error("producer status refers to a different profile digest")]
    ProducerProfileMismatch,
    /// The explicit producer status could not be decoded.
    #[error("invalid producer status: {0}")]
    ProducerStatus(#[from] serde_json::Error),
}

/// Construct a report from saved evidence without running a scan or executing a program.
///
/// Obtain expected digests from reviewed receipts and supply independently observed context.
/// Framework owns the PROFILE-1 disposition. Declaration-bound evidence requires the
/// exact saved declaration and a matching campaign. Context matches, SCAN-V1 and AutoScan
/// scores describe observations. An assessment can be inconclusive with unavailable evidence.
pub fn compatibility_report(
    policy_source: ReviewedCompatibilityJson<'_>,
    profile_source: ReviewedCompatibilityJson<'_>,
    observed: &ObservedProfileContext,
    evidence: SavedCompatibilityEvidence<'_>,
    assessed_at: u64,
) -> Result<CompatibilityReport, CompatibilityReportError> {
    let policy = IssuerPolicyProfile::from_json(policy_source.checked("issuer policy profile")?)?;
    let profile =
        CompatibilityProfile::from_json(profile_source.checked("compatibility profile")?)?;
    // Policy binding checks the declaration's fields. The parsed profile retains its source bytes
    // identity for the full campaign assessment (Framework Declaration identity v1, HANDOFF-1).
    let policy_declaration = policy.bind(
        profile.profile.clone(),
        profile.target.clone(),
        profile.runtime.clone(),
    )?;
    if policy_declaration != profile {
        return Err(CompatibilityReportError::ProfileBinding);
    }

    let (assessment, catalog, evidence_sha256) = match evidence {
        SavedCompatibilityEvidence::Campaign(source) => {
            let campaign = Campaign::from_json(source.checked("campaign")?)?;
            let assessment =
                campaign.assess_compatibility_profile(&profile, observed, assessed_at)?;
            (
                assessment.assessment,
                Some(assessment.catalog),
                Some(source.sha256.to_owned()),
            )
        }
        SavedCompatibilityEvidence::ProducerStatus(source) => {
            let status: SavedProducerStatus =
                serde_json::from_str(source.checked("producer status")?)?;
            if status.profile_sha256 != profile_source.sha256 {
                return Err(CompatibilityReportError::ProducerProfileMismatch);
            }
            let evidence = match status.status {
                ProducerScopeStatus::Unsupported => ProfileEvidence::Unsupported,
                ProducerScopeStatus::Untested => ProfileEvidence::Untested,
            };
            (
                profile.assess(observed, Evidence::observed(evidence), assessed_at)?,
                None,
                Some(source.sha256.to_owned()),
            )
        }
        SavedCompatibilityEvidence::Unavailable => (
            profile.assess(observed, Evidence::Unavailable, assessed_at)?,
            None,
            None,
        ),
    };

    Ok(CompatibilityReport {
        profile,
        profile_sha256: profile_source.sha256.to_owned(),
        issuer_policy_profile: policy.profile,
        issuer_policy_profile_sha256: policy_source.sha256.to_owned(),
        evidence_sha256,
        assessment,
        catalog,
    })
}
