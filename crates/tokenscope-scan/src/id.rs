//! Turning what a person pastes into a program address and an optional cluster hint.
//!
//! Accepted: a bare base58 address, optionally quoted or surrounded by whitespace, or a link from
//! Solana Explorer, Solscan, SolanaFM or Orb (the `cluster` query parameter becomes the hint).
//! Rejected with a specific reason: empty input, characters outside the base58 alphabet, a
//! transaction signature (64 bytes) or transaction link, and any other decoded length.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A Solana cluster the scanner can query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Cluster {
    /// mainnet-beta.
    Mainnet,
    /// devnet.
    Devnet,
    /// testnet.
    Testnet,
}

impl Cluster {
    /// All clusters, in the order they are searched when no hint is given.
    pub const ALL: [Cluster; 3] = [Cluster::Mainnet, Cluster::Devnet, Cluster::Testnet];

    /// Short lowercase name (`mainnet`, `devnet`, `testnet`).
    pub fn name(self) -> &'static str {
        match self {
            Cluster::Mainnet => "mainnet",
            Cluster::Devnet => "devnet",
            Cluster::Testnet => "testnet",
        }
    }

    /// Parse a cluster name as used by explorers (`mainnet-beta`, `devnet-solana`, ...).
    pub fn from_hint(s: &str) -> Option<Cluster> {
        let s = s.to_ascii_lowercase();
        if s.contains("devnet") {
            Some(Cluster::Devnet)
        } else if s.contains("testnet") {
            Some(Cluster::Testnet)
        } else if s.contains("mainnet") {
            Some(Cluster::Mainnet)
        } else {
            None
        }
    }
}

/// A recognized address plus where the input said to look for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedId {
    /// Canonical base58 form of the 32-byte address.
    pub address: String,
    /// The raw 32 bytes.
    #[serde(skip)]
    pub bytes: [u8; 32],
    /// Cluster named by the input (from a link's `cluster` parameter), if any.
    pub cluster_hint: Option<Cluster>,
}

/// Why an input is not a program address.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IdError {
    /// Nothing was pasted.
    #[error("empty input: paste a program ID or an explorer link")]
    Empty,
    /// A character outside the base58 alphabet.
    #[error(
        "`{character}` at position {position} is not a base58 character (base58 has no 0, O, I or l)"
    )]
    InvalidCharacter {
        /// The offending character.
        character: char,
        /// 1-based position in the address.
        position: usize,
    },
    /// 64 bytes: a transaction signature, not an address.
    #[error("this is a transaction signature, not a program ID")]
    TransactionSignature,
    /// A transaction link.
    #[error("this is a transaction link, not a program ID")]
    TransactionLink,
    /// Base58 that does not decode to 32 bytes.
    #[error("decodes to {bytes} bytes; a Solana address is 32 bytes (usually 32 to 44 characters)")]
    WrongLength {
        /// Decoded byte length.
        bytes: usize,
    },
    /// A link without anything that looks like an address.
    #[error("no address found in this link")]
    NoAddressInLink,
}

/// Parse a pasted value into a program address and an optional cluster hint.
pub fn parse_input(raw: &str) -> Result<ParsedId, IdError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}'))
        .collect();
    let s = cleaned
        .trim()
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '<' | '>'))
        .trim();
    if s.is_empty() {
        return Err(IdError::Empty);
    }
    if s.contains("://") || s.contains('/') || s.contains('?') {
        return parse_link(s);
    }
    let (address, bytes) = decode_address(s)?;
    Ok(ParsedId {
        address,
        bytes,
        cluster_hint: None,
    })
}

fn decode_address(s: &str) -> Result<(String, [u8; 32]), IdError> {
    let decoded = bs58::decode(s).into_vec().map_err(|e| match e {
        bs58::decode::Error::InvalidCharacter { character, index } => IdError::InvalidCharacter {
            character,
            position: index + 1,
        },
        bs58::decode::Error::NonAsciiCharacter { index } => IdError::InvalidCharacter {
            character: s[index..].chars().next().unwrap_or('?'),
            position: s[..index].chars().count() + 1,
        },
        _ => IdError::WrongLength { bytes: 0 },
    })?;
    match decoded.len() {
        32 => {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&decoded);
            Ok((bs58::encode(bytes).into_string(), bytes))
        }
        64 => Err(IdError::TransactionSignature),
        n => Err(IdError::WrongLength { bytes: n }),
    }
}

fn parse_link(s: &str) -> Result<ParsedId, IdError> {
    let without_scheme = s.split_once("://").map_or(s, |(_, rest)| rest);
    let (path, query) = without_scheme
        .split_once('?')
        .map_or((without_scheme, ""), |(p, q)| (p, q));
    let path = path.split('#').next().unwrap_or(path);
    let query = query.split('#').next().unwrap_or(query);

    let cluster_hint = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| k.eq_ignore_ascii_case("cluster"))
        .and_then(|(_, v)| Cluster::from_hint(v));

    let segments: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if segments
        .iter()
        .any(|p| p.eq_ignore_ascii_case("tx") || p.eq_ignore_ascii_case("transaction"))
    {
        return Err(IdError::TransactionLink);
    }
    // The segment after a known keyword wins; otherwise the first segment that decodes to 32 bytes.
    let keyword = segments.iter().position(|p| {
        ["address", "account", "token", "program", "programs"]
            .iter()
            .any(|k| p.eq_ignore_ascii_case(k))
    });
    if let Some(candidate) = keyword.and_then(|i| segments.get(i + 1)) {
        let (address, bytes) = decode_address(candidate)?;
        return Ok(ParsedId {
            address,
            bytes,
            cluster_hint,
        });
    }
    segments
        .iter()
        .skip(1) // the host
        .find_map(|seg| decode_address(seg).ok())
        .map(|(address, bytes)| ParsedId {
            address,
            bytes,
            cluster_hint,
        })
        .ok_or(IdError::NoAddressInLink)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN22: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

    #[test]
    fn bare_address_with_noise() {
        for raw in [
            TOKEN22,
            "  TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb\n",
            "\"TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb\"",
            "`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`",
            "\u{200b}TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
        ] {
            let p = parse_input(raw).unwrap();
            assert_eq!(p.address, TOKEN22);
            assert_eq!(p.cluster_hint, None);
        }
    }

    #[test]
    fn system_program_all_ones_is_32_zero_bytes() {
        let p = parse_input("11111111111111111111111111111111").unwrap();
        assert_eq!(p.bytes, [0u8; 32]);
    }

    #[test]
    fn explorer_links_with_cluster() {
        let cases = [
            (
                "https://explorer.solana.com/address/TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb?cluster=devnet",
                Some(Cluster::Devnet),
            ),
            (
                "https://explorer.solana.com/address/TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb/anchor-program?cluster=testnet",
                Some(Cluster::Testnet),
            ),
            (
                "https://solscan.io/account/TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
                None,
            ),
            (
                "solscan.io/account/TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb?cluster=devnet#anchor",
                Some(Cluster::Devnet),
            ),
            (
                "https://solana.fm/address/TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb?cluster=devnet-solana",
                Some(Cluster::Devnet),
            ),
            (
                "https://solana.fm/address/TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb?cluster=mainnet-alpha",
                Some(Cluster::Mainnet),
            ),
            (
                "https://orb.helius.dev/address/TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb/history?cluster=devnet",
                Some(Cluster::Devnet),
            ),
        ];
        for (raw, hint) in cases {
            let p = parse_input(raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            assert_eq!(p.address, TOKEN22, "{raw}");
            assert_eq!(p.cluster_hint, hint, "{raw}");
        }
    }

    #[test]
    fn rejections_are_specific() {
        assert_eq!(parse_input("   "), Err(IdError::Empty));
        assert_eq!(
            parse_input("Tokenz0dBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"),
            Err(IdError::InvalidCharacter {
                character: '0',
                position: 7
            })
        );
        assert!(matches!(
            parse_input("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEbé"),
            Err(IdError::InvalidCharacter { .. })
        ));
        let sig = "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW";
        assert_eq!(parse_input(sig), Err(IdError::TransactionSignature));
        assert_eq!(
            parse_input(&format!(
                "https://explorer.solana.com/tx/{sig}?cluster=devnet"
            )),
            Err(IdError::TransactionLink)
        );
        assert_eq!(
            parse_input("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBq"),
            Err(IdError::WrongLength { bytes: 25 })
        );
        assert_eq!(
            parse_input("https://explorer.solana.com/"),
            Err(IdError::NoAddressInLink)
        );
    }
}
