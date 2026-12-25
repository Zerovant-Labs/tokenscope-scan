//! A resolved TARGET-1 target as EXEC-1 records for a Framework execution backend. Nothing runs
//! here: the caller owns the backend, its session, its limits and the results.

use tokenscope_executor::r3::mollusk::FixtureBlobs;
use tokenscope_model::r3::{
    ContractError, DecimalU64, HexBytes, Id, Key32,
    execution_v2::{
        AccountRole, CapabilityId, ExecutionBackend, ExecutionRequest, FixtureManifest,
        InstructionSpec, SignerRef, TransactionInput, TransactionLifetime, TransactionVersion,
    },
};

use super::target::{self, ResolvedTarget, TransactionSpec};

fn key(text: &str) -> Result<Key32, ContractError> {
    Key32::try_from(text)
}

/// The EXEC-1 fixture of `target` and the bytes that it refers to. The fixture must follow the
/// EXEC-1 rules and have the digest that the manifest declares.
pub fn fixture(target: &ResolvedTarget) -> Result<(FixtureManifest, FixtureBlobs), ContractError> {
    let invalid = |field, reason: String| ContractError::Invalid { field, reason };
    let fixture: FixtureManifest = serde_json::from_value(target.manifest.fixture.clone())
        .map_err(|e| invalid("fixture", e.to_string()))?;
    fixture.validate()?;
    if fixture.digest().as_str() != target.manifest.fixture_sha256 {
        return Err(invalid(
            "fixture_sha256",
            "it is not the digest of the fixture".into(),
        ));
    }
    let blobs = target
        .blobs
        .iter()
        .map(|(id, bytes)| Ok((Id::try_from(id.as_str())?, bytes.clone())))
        .collect::<Result<_, ContractError>>()?;
    Ok((fixture, blobs))
}

/// One transaction of a target as a request for `backend`. A target declares no runtime, lifetime
/// or compute limit, so they come from the run. No blockhash is set.
///
/// The request is not a verdict: the backend refuses a transaction that uses an address in
/// `fixture.missing` or a capability that it does not have, and `transaction.expect` is not
/// compared with anything.
pub fn request(
    backend: &dyn ExecutionBackend,
    fixture: &FixtureManifest,
    transaction: &TransactionSpec,
    compute_unit_limit: u64,
) -> Result<ExecutionRequest, ContractError> {
    let instructions = transaction
        .instructions
        .iter()
        .map(|instruction| {
            Ok(InstructionSpec {
                program: key(&instruction.program)?,
                accounts: instruction
                    .accounts
                    .iter()
                    .map(|role| {
                        Ok(AccountRole {
                            address: key(&role.address)?,
                            signer: role.signer,
                            writable: role.writable,
                        })
                    })
                    .collect::<Result<_, ContractError>>()?,
                data_hex: HexBytes::try_from(instruction.data_hex.as_str())?,
            })
        })
        .collect::<Result<_, ContractError>>()?;
    let (version, capability) = match transaction.version {
        target::TransactionVersion::Legacy => {
            (TransactionVersion::Legacy, CapabilityId::TransactionLegacy)
        }
        target::TransactionVersion::V0 => (TransactionVersion::V0, CapabilityId::TransactionV0),
    };
    let mut required_capabilities = vec![capability];
    if !transaction.lookup_tables.is_empty() {
        required_capabilities.push(CapabilityId::LookupTables);
    }
    // TARGET-1 holds the signers sorted, and `Key32` orders by the same text.
    let signers = transaction
        .signers
        .iter()
        .map(|address| {
            Ok(SignerRef {
                address: key(address)?,
                key_ref: Id::try_from("fixture")?,
            })
        })
        .collect::<Result<_, ContractError>>()?;
    Ok(ExecutionRequest {
        case_id: Id::try_from(transaction.name.as_str())?,
        fixture_sha256: fixture.digest(),
        runtime_sha256: backend.identity().digest(),
        capabilities_sha256: backend.capabilities().digest(),
        version,
        transaction: TransactionInput::Declared { instructions },
        payer: key(&transaction.payer)?,
        signers,
        lifetime: TransactionLifetime::NotEnforced,
        lookup_tables: transaction
            .lookup_tables
            .iter()
            .map(|table| key(table))
            .collect::<Result<_, _>>()?,
        compute_unit_limit: DecimalU64(compute_unit_limit),
        required_capabilities,
    })
}
