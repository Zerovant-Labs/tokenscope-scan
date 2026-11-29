//! What an on-chain account is, and how to get a program's bytecode out of it.

use serde::{Deserialize, Serialize};

use crate::rpc::RpcAccount;

/// Upgradeable BPF loader (most deployed programs).
pub const BPF_LOADER_UPGRADEABLE: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
/// BPF loader v2 (immutable programs, e.g. SPL Token).
pub const BPF_LOADER_2: &str = "BPFLoader2111111111111111111111111111111111";
/// BPF loader v1 (deprecated).
pub const BPF_LOADER_1: &str = "BPFLoader1111111111111111111111111111111111";
/// Loader v4.
pub const LOADER_V4: &str = "LoaderV411111111111111111111111111111111111";
/// Native loader (builtin programs).
pub const NATIVE_LOADER: &str = "NativeLoader1111111111111111111111111111111";
/// System program.
pub const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";
/// SPL Token.
pub const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
/// SPL Token-2022.
pub const TOKEN_2022_PROGRAM: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
/// SPL Associated Token Account.
pub const ATA_PROGRAM: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
/// Sysvar owner.
pub const SYSVAR_OWNER: &str = "Sysvar1111111111111111111111111111111111111";

/// Offset of the ELF inside an upgradeable `ProgramData` account.
pub const PROGRAMDATA_ELF_OFFSET: usize = 45;
/// Offset of the ELF inside a loader-v4 program account.
pub const LOADER_V4_ELF_OFFSET: usize = 48;

/// Human name of a well-known address.
pub fn known_name(address: &str) -> Option<&'static str> {
    Some(match address {
        SYSTEM_PROGRAM => "System Program",
        TOKEN_PROGRAM => "SPL Token",
        TOKEN_2022_PROGRAM => "SPL Token-2022",
        ATA_PROGRAM => "SPL Associated Token Account",
        "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr" => "SPL Memo",
        "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo" => "SPL Memo (v1)",
        "ComputeBudget111111111111111111111111111111" => "Compute Budget Program",
        "Stake11111111111111111111111111111111111111" => "Stake Program",
        "Vote111111111111111111111111111111111111111" => "Vote Program",
        "AddressLookupTab1e1111111111111111111111111" => "Address Lookup Table Program",
        "Config1111111111111111111111111111111111111" => "Config Program",
        "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s" => "Metaplex Token Metadata",
        BPF_LOADER_UPGRADEABLE => "BPF Upgradeable Loader",
        BPF_LOADER_2 => "BPF Loader v2",
        BPF_LOADER_1 => "BPF Loader v1",
        LOADER_V4 => "Loader v4",
        NATIVE_LOADER => "Native Loader",
        "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" => "USDC mint",
        "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB" => "USDT mint",
        "So11111111111111111111111111111111111111112" => "Wrapped SOL mint",
        "BYNHabimxQiTqDbRwvjMxvdQsHZfEq2Em8A1BcMah258" => "TokenScope Demo Escrow (vulnerable)",
        "AcYw1BmDMimEN7Simi8urSatz9YRvJrBBBwyD5mvwWUj" => "TokenScope Demo Escrow (corrected)",
        _ => return None,
    })
}

/// How the scanner sees an address on one cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccountKind {
    /// An upgradeable program; the bytecode is in `programdata`.
    UpgradeableProgram {
        /// ProgramData account address.
        programdata: String,
    },
    /// A program owned by BPF loader v1/v2: the bytecode is the account data.
    LegacyProgram {
        /// Owning loader.
        loader: String,
    },
    /// A loader-v4 program.
    LoaderV4Program,
    /// A builtin (native) program with no bytecode to execute in the SVM.
    Builtin,
    /// The ProgramData account of an upgradeable program (not the program ID itself).
    ProgramData,
    /// An upgradeable-loader buffer (bytecode being deployed).
    Buffer,
    /// A token mint (SPL Token or Token-2022).
    TokenMint {
        /// Owning token program.
        token_program: String,
    },
    /// A token account (SPL Token or Token-2022).
    TokenAccount {
        /// Owning token program.
        token_program: String,
    },
    /// A system-owned account without data: a wallet.
    Wallet,
    /// A sysvar.
    Sysvar,
    /// Any other data account.
    DataAccount {
        /// Owning program.
        owner: String,
    },
}

impl AccountKind {
    /// Whether this is a program the scanner can load into the SVM.
    pub fn is_scannable_program(&self) -> bool {
        matches!(
            self,
            AccountKind::UpgradeableProgram { .. }
                | AccountKind::LegacyProgram { .. }
                | AccountKind::LoaderV4Program
        )
    }

    /// One-line explanation for people who pasted something that is not a program.
    pub fn describe(&self) -> String {
        match self {
            AccountKind::UpgradeableProgram { .. } => "upgradeable program".into(),
            AccountKind::LegacyProgram { .. } => "immutable program (BPF loader v1/v2)".into(),
            AccountKind::LoaderV4Program => "program (loader v4)".into(),
            AccountKind::Builtin => {
                "builtin (native) program: it has no bytecode to run in the SVM".into()
            }
            AccountKind::ProgramData => {
                "ProgramData account of an upgradeable program, not the program ID: paste the program address".into()
            }
            AccountKind::Buffer => "upgradeable-loader buffer, not a deployed program".into(),
            AccountKind::TokenMint { token_program } => format!(
                "token mint owned by {}, not a program",
                known_name(token_program).unwrap_or(token_program.as_str())
            ),
            AccountKind::TokenAccount { token_program } => format!(
                "token account owned by {}, not a program",
                known_name(token_program).unwrap_or(token_program.as_str())
            ),
            AccountKind::Wallet => "wallet (system account), not a program".into(),
            AccountKind::Sysvar => "sysvar, not a program".into(),
            AccountKind::DataAccount { owner } => format!(
                "data account owned by {}, not a program",
                known_name(owner).unwrap_or(owner.as_str())
            ),
        }
    }
}

/// Classify an existing account.
pub fn classify(acct: &RpcAccount) -> AccountKind {
    let tag = acct
        .data
        .get(..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    match acct.owner.as_str() {
        NATIVE_LOADER => AccountKind::Builtin,
        BPF_LOADER_UPGRADEABLE => match tag {
            Some(2) if acct.data.len() >= 36 => AccountKind::UpgradeableProgram {
                programdata: bs58::encode(&acct.data[4..36]).into_string(),
            },
            Some(3) => AccountKind::ProgramData,
            Some(1) => AccountKind::Buffer,
            _ => AccountKind::DataAccount {
                owner: acct.owner.clone(),
            },
        },
        BPF_LOADER_2 | BPF_LOADER_1 if acct.executable => AccountKind::LegacyProgram {
            loader: acct.owner.clone(),
        },
        LOADER_V4 if acct.executable || acct.data.len() > LOADER_V4_ELF_OFFSET => {
            AccountKind::LoaderV4Program
        }
        TOKEN_PROGRAM | TOKEN_2022_PROGRAM => {
            let token_program = acct.owner.clone();
            match acct.data.len() {
                82 => AccountKind::TokenMint { token_program },
                165 => AccountKind::TokenAccount { token_program },
                n if n > 165 && acct.data[165] == 1 => AccountKind::TokenMint { token_program },
                n if n > 165 && acct.data[165] == 2 => AccountKind::TokenAccount { token_program },
                _ => AccountKind::DataAccount {
                    owner: token_program,
                },
            }
        }
        SYSTEM_PROGRAM if acct.data.is_empty() => AccountKind::Wallet,
        SYSVAR_OWNER => AccountKind::Sysvar,
        owner => AccountKind::DataAccount {
            owner: owner.to_string(),
        },
    }
}

/// Upgrade metadata of a `ProgramData` account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramDataInfo {
    /// Slot of the last deployment.
    pub deploy_slot: u64,
    /// Upgrade authority; `None` means the program is immutable.
    pub upgrade_authority: Option<String>,
}

/// Parse the 45-byte `ProgramData` header.
pub fn parse_programdata(data: &[u8]) -> Option<ProgramDataInfo> {
    if data.len() < PROGRAMDATA_ELF_OFFSET || data[..4] != [3, 0, 0, 0] {
        return None;
    }
    let slot = u64::from_le_bytes(data[4..12].try_into().ok()?);
    let upgrade_authority = (data[12] == 1).then(|| bs58::encode(&data[13..45]).into_string());
    Some(ProgramDataInfo {
        deploy_slot: slot,
        upgrade_authority,
    })
}

/// Loader-v4 header: deploy slot and authority (or next version once finalized).
pub fn parse_loader_v4(data: &[u8]) -> Option<ProgramDataInfo> {
    if data.len() < LOADER_V4_ELF_OFFSET {
        return None;
    }
    let slot = u64::from_le_bytes(data[0..8].try_into().ok()?);
    let status = u64::from_le_bytes(data[40..48].try_into().ok()?);
    // 2 = Finalized: no authority can change it.
    let upgrade_authority = (status != 2).then(|| bs58::encode(&data[8..40]).into_string());
    Some(ProgramDataInfo {
        deploy_slot: slot,
        upgrade_authority,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acct(owner: &str, executable: bool, data: Vec<u8>) -> RpcAccount {
        RpcAccount {
            owner: owner.into(),
            executable,
            lamports: 1,
            data,
        }
    }

    #[test]
    fn upgradeable_program_points_to_programdata() {
        let mut data = vec![2, 0, 0, 0];
        data.extend([7u8; 32]);
        let kind = classify(&acct(BPF_LOADER_UPGRADEABLE, true, data));
        assert_eq!(
            kind,
            AccountKind::UpgradeableProgram {
                programdata: bs58::encode([7u8; 32]).into_string()
            }
        );
        assert!(kind.is_scannable_program());
    }

    #[test]
    fn programdata_header_and_authority() {
        let mut data = vec![3, 0, 0, 0];
        data.extend(42u64.to_le_bytes());
        data.push(1);
        data.extend([9u8; 32]);
        data.extend(b"\x7fELF");
        assert_eq!(
            classify(&acct(BPF_LOADER_UPGRADEABLE, false, data.clone())),
            AccountKind::ProgramData
        );
        let info = parse_programdata(&data).unwrap();
        assert_eq!(info.deploy_slot, 42);
        assert_eq!(
            info.upgrade_authority,
            Some(bs58::encode([9u8; 32]).into_string())
        );
        data[12] = 0;
        assert_eq!(parse_programdata(&data).unwrap().upgrade_authority, None);
    }

    #[test]
    fn non_programs() {
        assert_eq!(
            classify(&acct(SYSTEM_PROGRAM, false, vec![])),
            AccountKind::Wallet
        );
        assert_eq!(
            classify(&acct(NATIVE_LOADER, true, b"system_program".to_vec())),
            AccountKind::Builtin
        );
        assert_eq!(
            classify(&acct(TOKEN_PROGRAM, false, vec![0; 82])),
            AccountKind::TokenMint {
                token_program: TOKEN_PROGRAM.into()
            }
        );
        let mut ext_mint = vec![0; 200];
        ext_mint[165] = 1;
        assert_eq!(
            classify(&acct(TOKEN_2022_PROGRAM, false, ext_mint)),
            AccountKind::TokenMint {
                token_program: TOKEN_2022_PROGRAM.into()
            }
        );
        let mut ext_acct = vec![0; 170];
        ext_acct[165] = 2;
        assert_eq!(
            classify(&acct(TOKEN_2022_PROGRAM, false, ext_acct)),
            AccountKind::TokenAccount {
                token_program: TOKEN_2022_PROGRAM.into()
            }
        );
        assert!(!classify(&acct(TOKEN_PROGRAM, false, vec![0; 165])).is_scannable_program());
    }
}
