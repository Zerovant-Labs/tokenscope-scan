//! Minimal Solana JSON-RPC access: one call, `getAccountInfo`, behind a trait so the scanner can
//! be tested against recorded accounts.

use std::{collections::HashMap, time::Duration};

use serde_json::json;
use thiserror::Error;

use crate::id::Cluster;

/// One on-chain account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcAccount {
    /// Owning program (base58).
    pub owner: String,
    /// Executable flag.
    pub executable: bool,
    /// Lamport balance.
    pub lamports: u64,
    /// Raw account data.
    pub data: Vec<u8>,
}

/// On-chain account paired with its Base58 public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyedRpcAccount {
    /// Base58 account address.
    pub pubkey: String,
    /// Account contents.
    pub account: RpcAccount,
}

/// RPC failure (network, HTTP or response shape). "Account does not exist" is not an error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{cluster} RPC: {detail}")]
pub struct RpcError {
    /// Cluster name.
    pub cluster: String,
    /// What went wrong.
    pub detail: String,
}

/// Accounts read together at one finalized context slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedAccounts {
    /// Context slot shared by every entry.
    pub slot: u64,
    /// One entry per requested address, in request order; `None` when it does not exist.
    pub accounts: Vec<Option<RpcAccount>>,
}

/// Account source.
pub trait AccountSource {
    /// Fetch an account; `Ok(None)` when it does not exist on `cluster`.
    fn get_account(&self, cluster: Cluster, address: &str) -> Result<Option<RpcAccount>, RpcError>;

    /// Read `addresses` at one finalized slot. Sources that cannot guarantee finality keep the
    /// default, which fails.
    fn get_finalized_accounts(
        &self,
        cluster: Cluster,
        _addresses: &[String],
    ) -> Result<FinalizedAccounts, RpcError> {
        Err(RpcError {
            cluster: cluster.name().to_string(),
            detail: "this source does not support finalized reads".into(),
        })
    }

    /// Find the upgradeable program whose ProgramData account is `programdata`.
    fn program_for_programdata(
        &self,
        _cluster: Cluster,
        _programdata: &str,
    ) -> Result<Option<String>, RpcError> {
        Ok(None)
    }

    /// Find accounts owned by `program` starting with `discriminator` (and optionally matching
    /// `data_size`), capped at `limit` entries. Used to hydrate small protocol configs when zero-state
    /// exploration hits `AccountOwnedByWrongProgram`.
    fn find_program_accounts_by_disc(
        &self,
        _cluster: Cluster,
        _program: &str,
        _discriminator: [u8; 8],
        _data_size: Option<usize>,
        _limit: usize,
    ) -> Result<Vec<KeyedRpcAccount>, RpcError> {
        Ok(Vec::new())
    }
}

/// HTTP JSON-RPC client. Endpoints default to the public clusters and can be overridden with
/// `TOKENSCOPE_RPC_MAINNET`, `TOKENSCOPE_RPC_DEVNET` and `TOKENSCOPE_RPC_TESTNET`.
pub struct HttpRpc {
    agent: ureq::Agent,
    endpoints: HashMap<Cluster, String>,
}

impl Default for HttpRpc {
    fn default() -> Self {
        Self::from_env()
    }
}

impl HttpRpc {
    /// Endpoints from the environment, falling back to the public RPC servers.
    pub fn from_env() -> Self {
        let pick = |var: &str, default: &str| {
            std::env::var(var)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| default.to_string())
        };
        let mut endpoints = HashMap::new();
        endpoints.insert(
            Cluster::Mainnet,
            pick(
                "TOKENSCOPE_RPC_MAINNET",
                "https://api.mainnet-beta.solana.com",
            ),
        );
        endpoints.insert(
            Cluster::Devnet,
            pick("TOKENSCOPE_RPC_DEVNET", "https://api.devnet.solana.com"),
        );
        endpoints.insert(
            Cluster::Testnet,
            pick("TOKENSCOPE_RPC_TESTNET", "https://api.testnet.solana.com"),
        );
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .build()
            .into();
        Self { agent, endpoints }
    }

    /// Endpoints from the environment, with `cluster` sent to `url` instead.
    pub fn with_endpoint(cluster: Cluster, url: impl Into<String>) -> Self {
        let mut rpc = Self::from_env();
        rpc.endpoints.insert(cluster, url.into());
        rpc
    }

    fn err(cluster: Cluster, detail: impl Into<String>) -> RpcError {
        RpcError {
            cluster: cluster.name().to_string(),
            detail: detail.into(),
        }
    }
}

impl HttpRpc {
    fn call(
        &self,
        cluster: Cluster,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let url = self
            .endpoints
            .get(&cluster)
            .ok_or_else(|| Self::err(cluster, "no endpoint configured"))?;
        let mut last = String::new();
        // Public endpoints rate-limit; retry a few times with backoff.
        for attempt in 0..3u64 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(400 * attempt));
            }
            let mut resp = match self.agent.post(url).send_json(body) {
                Ok(r) => r,
                Err(e) => {
                    last = e.to_string();
                    continue;
                }
            };
            let status = resp.status().as_u16();
            if status == 429 || status >= 500 {
                last = format!("HTTP {status}");
                continue;
            }
            if status != 200 {
                return Err(Self::err(cluster, format!("HTTP {status}")));
            }
            // Large programs (an extended ProgramData of several MB) exceed ureq's 10 MB default
            // once base64-encoded in JSON.
            let v: serde_json::Value = resp
                .body_mut()
                .with_config()
                .limit(96 * 1024 * 1024)
                .read_json()
                .map_err(|e| Self::err(cluster, format!("bad JSON: {e}")))?;
            if let Some(e) = v.get("error") {
                return Err(Self::err(cluster, e.to_string()));
            }
            return Ok(v["result"].clone());
        }
        Err(Self::err(cluster, last))
    }
}

impl AccountSource for HttpRpc {
    fn get_finalized_accounts(
        &self,
        cluster: Cluster,
        addresses: &[String],
    ) -> Result<FinalizedAccounts, RpcError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getMultipleAccounts",
            "params": [addresses, {"encoding": "base64", "commitment": "finalized"}],
        });
        let result = self.call(cluster, &body)?;
        parse_finalized_accounts(&result, addresses.len())
            .map_err(|detail| Self::err(cluster, detail))
    }

    fn program_for_programdata(
        &self,
        cluster: Cluster,
        programdata: &str,
    ) -> Result<Option<String>, RpcError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getProgramAccounts",
            "params": [crate::classify::BPF_LOADER_UPGRADEABLE, {
                "encoding": "base64",
                "dataSlice": {"offset": 0, "length": 0},
                "filters": [{"dataSize": 36}, {"memcmp": {"offset": 4, "bytes": programdata}}],
            }],
        });
        let result = self.call(cluster, &body)?;
        Ok(result
            .as_array()
            .and_then(|a| a.first())
            .and_then(|e| e["pubkey"].as_str())
            .map(str::to_string))
    }

    fn get_account(&self, cluster: Cluster, address: &str) -> Result<Option<RpcAccount>, RpcError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getAccountInfo",
            "params": [address, {"encoding": "base64", "commitment": "confirmed"}],
        });
        let result = self.call(cluster, &body)?;
        parse_account_value(&result["value"]).map_err(|detail| Self::err(cluster, detail))
    }

    fn find_program_accounts_by_disc(
        &self,
        cluster: Cluster,
        program: &str,
        discriminator: [u8; 8],
        data_size: Option<usize>,
        limit: usize,
    ) -> Result<Vec<KeyedRpcAccount>, RpcError> {
        let disc_b58 = bs58::encode(discriminator).into_string();
        let mut filters = vec![json!({"memcmp": {"offset": 0, "bytes": disc_b58}})];
        if let Some(sz) = data_size {
            filters.push(json!({"dataSize": sz}));
        }
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getProgramAccounts",
            "params": [program, {
                "encoding": "base64",
                "commitment": "confirmed",
                "filters": filters,
            }],
        });
        let result = self.call(cluster, &body)?;
        let Some(arr) = result.as_array() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(arr.len().min(limit));
        for entry in arr.iter().take(limit) {
            let Some(pubkey) = entry["pubkey"].as_str() else {
                continue;
            };
            if let Ok(Some(account)) = parse_account_value(&entry["account"]) {
                out.push(KeyedRpcAccount {
                    pubkey: pubkey.to_string(),
                    account,
                });
            }
        }
        Ok(out)
    }
}

/// Parse a `getMultipleAccounts` `result` expected to hold `count` entries.
pub fn parse_finalized_accounts(
    result: &serde_json::Value,
    count: usize,
) -> Result<FinalizedAccounts, String> {
    let slot = result["context"]["slot"]
        .as_u64()
        .ok_or("missing context slot")?;
    let values = result["value"].as_array().ok_or("missing account list")?;
    if values.len() != count {
        return Err("account list does not match the request".into());
    }
    let accounts = values
        .iter()
        .map(parse_account_value)
        .collect::<Result<_, _>>()?;
    Ok(FinalizedAccounts { slot, accounts })
}

/// Parse a `getAccountInfo` `result.value` (base64 encoding).
pub fn parse_account_value(value: &serde_json::Value) -> Result<Option<RpcAccount>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let owner = value["owner"].as_str().ok_or("missing owner")?.to_string();
    let executable = value["executable"].as_bool().unwrap_or(false);
    let lamports = value["lamports"].as_u64().unwrap_or(0);
    let b64 = value["data"][0].as_str().ok_or("missing data")?;
    let data = base64_decode(b64).ok_or("bad base64 data")?;
    Ok(Some(RpcAccount {
        owner,
        executable,
        lamports,
        data,
    }))
}

/// Standard base64 decoding (RFC 4648, padding optional).
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let bytes: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= val(c)? << (18 - 6 * i);
        }
        let n = match chunk.len() {
            4 => 3,
            3 => 2,
            2 => 1,
            _ => return None,
        };
        out.extend_from_slice(&acc.to_be_bytes()[1..1 + n]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_samples() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVsbG8").unwrap(), b"hello");
        assert_eq!(base64_decode("").unwrap(), b"");
        assert!(base64_decode("a").is_none());
        assert!(base64_decode("a$==").is_none());
    }

    #[test]
    fn null_value_is_missing_account() {
        assert_eq!(parse_account_value(&serde_json::Value::Null), Ok(None));
    }
}
