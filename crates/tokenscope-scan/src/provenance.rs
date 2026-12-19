//! Report provenance and signatures: `tokenscope-scan.signed-report.v1`.
//!
//! A signed report wraps any saved report document (the pilot report v1 document stays valid and
//! unchanged inside it) with a provenance block and an Ed25519 signature. The signature covers
//! the canonical JSON of the envelope without its `signature` field: object keys sorted, no
//! whitespace, UTF-8, integers only. Keys are resolved by id from a signers file, which also
//! carries rotation periods and revocations. Nothing here reads a clock or opens a network
//! connection: the verifier passes `now`.
//!
//! A valid signature shows that the holder of a listed key signed these bytes. It does not show
//! that the key belongs to any real publisher, and it says nothing about whether the report is
//! right. Every verification yields exactly one of `authenticated`, `unauthenticated` (nothing to
//! check) or `rejected` (something was present and did not check out).

use std::collections::BTreeSet;

use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::hex;

/// Schema of the signed envelope.
pub const SIGNED_REPORT_SCHEMA: &str = "tokenscope-scan.signed-report.v1";
/// Schema of the signers file.
pub const SIGNERS_SCHEMA: &str = "tokenscope-scan.signers.v1";
/// The only signature algorithm.
pub const ALGORITHM: &str = "ed25519";
/// Producer name recorded in provenance.
pub const PRODUCER: &str = "tokenscope-scan";

/// What is known about who vouches for a report. Present in every report document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Authentication {
    /// A signature from a listed, unrevoked key in its period verified.
    Authenticated {
        /// Key id from the signers file.
        key_id: String,
        /// Signer label from the signers file.
        signer: String,
        /// Time claimed by the signer, in seconds since the Unix epoch.
        signed_at: u64,
    },
    /// Nothing was signed, so nothing vouches for this document.
    Unauthenticated {
        /// Why.
        reason: &'static str,
    },
    /// A signature or provenance was present and failed a check.
    Rejected {
        /// Why.
        reason: RejectReason,
    },
}

impl Authentication {
    /// The value carried by an unsigned report document.
    pub const fn unsigned() -> Self {
        Self::Unauthenticated {
            reason: "the document carries no signature",
        }
    }
}

/// Why a signed report was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// Not a signed-report envelope or a field is missing or malformed.
    MalformedEnvelope,
    /// An envelope or provenance version this reader does not know.
    UnsupportedVersion,
    /// An algorithm other than `ed25519`.
    UnsupportedAlgorithm,
    /// The key id is not in the signers file.
    UnknownKey,
    /// The key is revoked. Revocation outranks every date, because a signer can claim any time.
    RevokedKey,
    /// The claimed signing time is outside the key's period, or is in the future.
    OutsideKeyPeriod,
    /// The payload does not match the digest in provenance.
    PayloadDigestMismatch,
    /// The signature does not verify: the report was altered or signed by another key.
    BadSignature,
}

/// One signer key in the signers file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerKey {
    /// Identifier referenced from provenance.
    pub key_id: String,
    /// Label of the publisher the key belongs to.
    pub signer: String,
    /// Raw 32-byte Ed25519 public key, lowercase hex.
    pub public_key: String,
    /// First second at which the key may sign.
    pub not_before: u64,
    /// Last second at which the key may sign. Absent means open-ended.
    pub not_after: Option<u64>,
    /// Set when the key is revoked. Any value rejects every report signed with the key.
    pub revoked_at: Option<u64>,
}

/// The signers file: key ids, periods and revocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signers {
    /// [`SIGNERS_SCHEMA`].
    pub schema: String,
    /// True for a file holding only synthetic identities.
    pub synthetic: bool,
    /// Keys. Rotation is a new key with a later `not_before` and the old key's `not_after`.
    pub keys: Vec<SignerKey>,
}

/// A signers file that cannot be used.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SignersError {
    /// Not valid JSON for the schema.
    #[error("invalid signers file: {0}")]
    Malformed(String),
    /// Wrong schema identifier.
    #[error("unsupported signers schema")]
    Schema,
    /// Two keys share an id.
    #[error("duplicate key id {0}")]
    DuplicateKey(String),
    /// A public key is not 32 bytes of lowercase hex.
    #[error("key {0} has an invalid public key")]
    BadPublicKey(String),
    /// `not_after` is before `not_before`.
    #[error("key {0} has an inverted period")]
    BadPeriod(String),
}

impl Signers {
    /// Parse and validate a signers file.
    pub fn from_json(bytes: &[u8]) -> Result<Self, SignersError> {
        let signers: Self =
            serde_json::from_slice(bytes).map_err(|e| SignersError::Malformed(e.to_string()))?;
        if signers.schema != SIGNERS_SCHEMA {
            return Err(SignersError::Schema);
        }
        let mut seen = BTreeSet::new();
        for key in &signers.keys {
            if !seen.insert(key.key_id.as_str()) {
                return Err(SignersError::DuplicateKey(key.key_id.clone()));
            }
            if decode_hex(&key.public_key).is_none_or(|b| b.len() != 32) {
                return Err(SignersError::BadPublicKey(key.key_id.clone()));
            }
            if key.not_after.is_some_and(|after| after < key.not_before) {
                return Err(SignersError::BadPeriod(key.key_id.clone()));
            }
        }
        Ok(signers)
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Canonical JSON: sorted keys, no whitespace, integers only. Returns `None` for a document with
/// a non-integer number, which has no canonical form here.
pub fn canonical_json(value: &Value) -> Option<Vec<u8>> {
    fn check(value: &Value) -> bool {
        match value {
            Value::Number(n) => n.is_i64() || n.is_u64(),
            Value::Array(items) => items.iter().all(check),
            Value::Object(map) => map.values().all(check),
            _ => true,
        }
    }
    // serde_json keeps object keys in sorted order (no `preserve_order`), and the compact form
    // has no whitespace.
    check(value).then(|| serde_json::to_vec(value).unwrap_or_default())
}

fn signing_bytes(envelope: &Map<String, Value>) -> Option<Vec<u8>> {
    let mut unsigned = envelope.clone();
    unsigned.remove("signature");
    canonical_json(&Value::Object(unsigned))
}

/// Why a report could not be signed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SignError {
    /// The payload has a number with no canonical form.
    #[error("the payload is not canonicalizable (non-integer number)")]
    NotCanonical,
    /// The seed is not 32 bytes.
    #[error("the signing seed must be 32 bytes of hex")]
    BadSeed,
    /// The payload is not a JSON object with a string `schema`.
    #[error("the payload must be a JSON object with a schema")]
    BadPayload,
}

/// Sign a report document with a 32-byte seed (hex). The key id must be in the signers file the
/// verifier uses. For synthetic identities only in this repository.
pub fn sign_report(
    payload: Value,
    key_id: &str,
    seed_hex: &str,
    signed_at: u64,
) -> Result<Value, SignError> {
    let payload_schema = payload
        .get("schema")
        .and_then(Value::as_str)
        .ok_or(SignError::BadPayload)?
        .to_owned();
    let seed = decode_hex(seed_hex.trim())
        .filter(|s| s.len() == 32)
        .ok_or(SignError::BadSeed)?;
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| SignError::BadSeed)?;
    let payload_sha256 = hex(&Sha256::digest(
        canonical_json(&payload).ok_or(SignError::NotCanonical)?,
    ));
    let mut envelope = Map::new();
    envelope.insert("schema".into(), SIGNED_REPORT_SCHEMA.into());
    envelope.insert("payload".into(), payload);
    envelope.insert(
        "provenance".into(),
        serde_json::json!({
            "version": 1,
            "producer": PRODUCER,
            "producer_version": env!("CARGO_PKG_VERSION"),
            "payload_schema": payload_schema,
            "payload_sha256": payload_sha256,
            "algorithm": ALGORITHM,
            "key_id": key_id,
            "signed_at": signed_at,
        }),
    );
    let bytes = signing_bytes(&envelope).ok_or(SignError::NotCanonical)?;
    envelope.insert("signature".into(), hex(pair.sign(&bytes).as_ref()).into());
    Ok(Value::Object(envelope))
}

/// Result of checking a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verification {
    /// The outcome.
    pub authentication: Authentication,
    /// The payload, handed back only when authenticated.
    #[serde(skip)]
    pub payload: Option<Value>,
}

/// Check a document. A document that is not a signed-report envelope at all is `unauthenticated`
/// (it carries no signature); one that claims to be an envelope and fails any check is `rejected`.
pub fn verify_report(document: &Value, signers: &Signers, now: u64) -> Verification {
    let reject = |reason| Verification {
        authentication: Authentication::Rejected { reason },
        payload: None,
    };
    let Some(envelope) = document.as_object() else {
        return reject(RejectReason::MalformedEnvelope);
    };
    let schema = envelope.get("schema").and_then(Value::as_str);
    if schema != Some(SIGNED_REPORT_SCHEMA) {
        let claims_signature =
            envelope.contains_key("signature") || envelope.contains_key("provenance");
        return if schema.is_some_and(|s| s.starts_with("tokenscope-scan.signed-report.")) {
            reject(RejectReason::UnsupportedVersion)
        } else if claims_signature {
            reject(RejectReason::MalformedEnvelope)
        } else {
            Verification {
                authentication: Authentication::unsigned(),
                payload: None,
            }
        };
    }
    let (Some(payload), Some(provenance), Some(signature)) = (
        envelope.get("payload"),
        envelope.get("provenance").and_then(Value::as_object),
        envelope.get("signature").and_then(Value::as_str),
    ) else {
        return reject(RejectReason::MalformedEnvelope);
    };
    if provenance.get("version").and_then(Value::as_u64) != Some(1) {
        return reject(RejectReason::UnsupportedVersion);
    }
    if provenance.get("algorithm").and_then(Value::as_str) != Some(ALGORITHM) {
        return reject(RejectReason::UnsupportedAlgorithm);
    }
    let (Some(key_id), Some(signed_at)) = (
        provenance.get("key_id").and_then(Value::as_str),
        provenance.get("signed_at").and_then(Value::as_u64),
    ) else {
        return reject(RejectReason::MalformedEnvelope);
    };
    let Some(key) = signers.keys.iter().find(|k| k.key_id == key_id) else {
        return reject(RejectReason::UnknownKey);
    };
    if key.revoked_at.is_some() {
        return reject(RejectReason::RevokedKey);
    }
    if signed_at < key.not_before || key.not_after.is_some_and(|a| signed_at > a) || signed_at > now
    {
        return reject(RejectReason::OutsideKeyPeriod);
    }
    let Some(digest) = canonical_json(payload).map(|b| hex(&Sha256::digest(b))) else {
        return reject(RejectReason::MalformedEnvelope);
    };
    if provenance.get("payload_sha256").and_then(Value::as_str) != Some(digest.as_str()) {
        return reject(RejectReason::PayloadDigestMismatch);
    }
    let (Some(message), Some(sig), Some(public)) = (
        signing_bytes(envelope),
        decode_hex(signature),
        decode_hex(&key.public_key),
    ) else {
        return reject(RejectReason::MalformedEnvelope);
    };
    if UnparsedPublicKey::new(&ED25519, public)
        .verify(&message, &sig)
        .is_err()
    {
        return reject(RejectReason::BadSignature);
    }
    Verification {
        authentication: Authentication::Authenticated {
            key_id: key.key_id.clone(),
            signer: key.signer.clone(),
            signed_at,
        },
        payload: Some(payload.clone()),
    }
}

/// The public key (hex) for a seed, for building a synthetic signers file.
pub fn public_key_hex(seed_hex: &str) -> Option<String> {
    let seed = decode_hex(seed_hex.trim()).filter(|s| s.len() == 32)?;
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed).ok()?;
    Some(hex(pair.public_key().as_ref()))
}

/// Schema of a verification result document.
pub const VERIFICATION_SCHEMA: &str = "tokenscope-scan.verification.v1";

impl Authentication {
    /// One plain sentence.
    pub fn render(&self) -> String {
        match self {
            Self::Authenticated {
                key_id,
                signer,
                signed_at,
            } => crate::visible(&format!(
                "authenticated: signed with key {key_id} ({signer}) at {signed_at}. This shows the key signed these bytes, not that the report is right."
            )),
            Self::Unauthenticated { reason } => format!("unauthenticated: {reason}."),
            Self::Rejected { reason } => format!(
                "REJECTED: {}. Do not rely on this document.",
                serde_json::to_value(reason)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
            ),
        }
    }
}

impl Verification {
    /// `{schema, authentication, rendered}`. The payload is not repeated.
    pub fn to_json(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "schema": VERIFICATION_SCHEMA,
            "authentication": self.authentication,
            "rendered": self.authentication.render(),
        }))
        .unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}

/// Read a development signing seed: first line `SYNTHETIC`, second line 64 lowercase hex
/// characters. Refuses anything else, so a seed file that is not marked synthetic can never sign.
pub fn read_synthetic_seed(path: &std::path::Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut lines = text.lines();
    if lines.next() != Some("SYNTHETIC") {
        return Err("refused: the seed file is not marked SYNTHETIC".into());
    }
    Ok(lines.next().unwrap_or_default().trim().to_owned())
}
