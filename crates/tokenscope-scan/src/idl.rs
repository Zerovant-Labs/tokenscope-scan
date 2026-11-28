//! Anchor IDL published on-chain: address derivation, decoding and a summary.
//!
//! `anchor idl init` stores the IDL at `create_with_seed(find_program_address([], program), "anchor:idl",
//! program)`. Layout: 8-byte discriminator, 32-byte authority, `u32` length, zlib-compressed JSON.

use std::io::Read;

use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;

/// Address of a program's Anchor IDL account.
pub fn anchor_idl_address(program_id: &[u8; 32]) -> Option<String> {
    let program = Pubkey::new_from_array(*program_id);
    let (base, _) = Pubkey::find_program_address(&[], &program);
    Pubkey::create_with_seed(&base, "anchor:idl", &program)
        .ok()
        .map(|p| p.to_string())
}

/// Decode the IDL JSON from an IDL account's data.
pub fn decode_idl_account(data: &[u8]) -> Result<serde_json::Value, String> {
    let len_bytes = data
        .get(40..44)
        .ok_or("IDL account shorter than its header")?;
    let len = u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    let compressed = data
        .get(44..44 + len)
        .ok_or("IDL length exceeds account data")?;
    let mut json = Vec::new();
    flate2::read::ZlibDecoder::new(compressed)
        .take(16 * 1024 * 1024)
        .read_to_end(&mut json)
        .map_err(|e| format!("IDL is not zlib data: {e}"))?;
    serde_json::from_slice(&json).map_err(|e| format!("IDL is not JSON: {e}"))
}

/// IDL dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdlFormat {
    /// Anchor 0.30+ (`address`, `metadata.spec`, discriminators, PDA seeds).
    Anchor030,
    /// Pre-0.30 Anchor (instruction names only; discriminators derived from names, no seeds).
    Legacy,
}

/// What the scanner learned from an IDL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdlSummary {
    /// IDL account address.
    pub address: String,
    /// Program name from the IDL.
    pub name: String,
    /// Dialect.
    pub format: IdlFormat,
    /// Instruction names.
    pub instructions: Vec<String>,
    /// Number of instruction accounts the IDL can resolve by itself (PDA seeds or fixed address).
    pub resolvable_accounts: usize,
    /// Total number of instruction accounts.
    pub total_accounts: usize,
}

/// Summarize a decoded IDL.
pub fn summarize(address: &str, idl: &serde_json::Value) -> IdlSummary {
    let format = if idl.get("address").is_some() && idl.pointer("/metadata/spec").is_some() {
        IdlFormat::Anchor030
    } else {
        IdlFormat::Legacy
    };
    let name = idl
        .pointer("/metadata/name")
        .or_else(|| idl.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let mut instructions = Vec::new();
    let mut resolvable = 0;
    let mut total = 0;
    for ix in idl["instructions"].as_array().into_iter().flatten() {
        instructions.push(ix["name"].as_str().unwrap_or("?").to_string());
        for acc in flat_accounts(&ix["accounts"]) {
            total += 1;
            if acc.get("pda").is_some() || acc.get("address").is_some() {
                resolvable += 1;
            }
        }
    }
    IdlSummary {
        address: address.to_string(),
        name,
        format,
        instructions,
        resolvable_accounts: resolvable,
        total_accounts: total,
    }
}

/// Instruction accounts with nested account groups flattened.
pub fn flat_accounts(accounts: &serde_json::Value) -> Vec<&serde_json::Value> {
    let mut out = Vec::new();
    for a in accounts.as_array().into_iter().flatten() {
        if a.get("accounts").is_some() {
            out.extend(flat_accounts(&a["accounts"]));
        } else {
            out.push(a);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn idl_address_matches_anchor_derivation() {
        // Recorded from mainnet: the Whirlpool and Meteora DLMM IDL accounts exist at these addresses.
        for (program, idl) in [
            (
                "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc",
                "2KFqE4RWoPVbvodo8vbggCFeHPS8TDvgpwp79ALMrcyn",
            ),
            (
                "LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo",
                "7UZRobkzaKVm1RbCH5WdFaYCGzCRjnu3prziHAsYiSyr",
            ),
        ] {
            let pid = Pubkey::from_str(program).unwrap().to_bytes();
            assert_eq!(anchor_idl_address(&pid).unwrap(), idl);
        }
    }

    #[test]
    fn decode_roundtrip_and_summary() {
        use std::io::Write;
        let idl = serde_json::json!({
            "address": "x", "metadata": {"name": "demo", "spec": "0.1.0"},
            "instructions": [{"name": "make", "accounts": [
                {"name": "a", "signer": true},
                {"name": "b", "pda": {"seeds": []}},
                {"name": "grp", "accounts": [{"name": "c", "address": "11111111111111111111111111111111"}]}
            ]}]
        });
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(idl.to_string().as_bytes()).unwrap();
        let z = enc.finish().unwrap();
        let mut data = vec![0u8; 40];
        data.extend((z.len() as u32).to_le_bytes());
        data.extend(&z);
        let decoded = decode_idl_account(&data).unwrap();
        let s = summarize("addr", &decoded);
        assert_eq!(s.format, IdlFormat::Anchor030);
        assert_eq!(s.name, "demo");
        assert_eq!(s.instructions, vec!["make"]);
        assert_eq!((s.resolvable_accounts, s.total_accounts), (2, 3));
        assert!(decode_idl_account(&data[..30]).is_err());
    }
}
