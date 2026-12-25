//! Anchor and Codama IDL files to TARGET-1 declarations.
//!
//! An instruction that TARGET-1 cannot express goes to `omitted` with a reason. Nothing is guessed:
//! a native or Pinocchio program without an IDL needs a manual declaration.

use std::collections::BTreeSet;

use serde_json::Value;
use sha2::{Digest, Sha256};
use solana_pubkey::Pubkey;

use super::target::{
    AccountDecl, Declaration, Field, InstructionDecl, MAX_ENTRIES, MAX_FILE_BYTES,
    MAX_INSTRUCTION_DATA, Omission, Origin, Pda, Seed, TargetError, Type, key, unhex,
};
use crate::hex;

/// Deepest nesting of one argument type. It also ends a type that contains itself.
const MAX_DEPTH: usize = 16;
const TOO_LARGE: &str = "An argument type is too large or contains itself.";
const BAD_TYPE: &str = "An argument type has no supported fixed encoding.";
const BAD_SEED: &str = "A seed is not a constant, a fixed argument or an account address.";
const BAD_PROGRAM: &str = "The deriving program is not a fixed address.";
const NO_DISCRIMINATOR: &str = "No leading discriminator is stated.";
const OPTIONAL: &str = "An account is optional.";
const NO_ROLE: &str = "An account does not state its signer and writable roles.";
const NO_LIST: &str = "The argument or account list is missing.";

/// Why one instruction cannot be expressed.
type Decoded<T> = Result<T, &'static str>;

struct Instruction {
    name: String,
    discriminator: Decoded<Vec<u8>>,
    body: Decoded<(Vec<Field>, Vec<AccountDecl>)>,
}

/// Decode `idl`, the file that `origin` names, into the interface of `program`.
///
/// A target spec with this origin must carry exactly the result.
pub fn decode(origin: Origin, idl: &[u8], program: &str) -> Result<Declaration, TargetError> {
    if idl.len() > MAX_FILE_BYTES {
        return Err(TargetError::TooLarge("declaration.origin".into()));
    }
    let root: Value = serde_json::from_slice(idl)
        .map_err(|_| TargetError::Malformed("the IDL is not JSON".into()))?;
    let decoded = match &origin {
        Origin::AnchorIdl(_) => anchor(&root, program)?,
        Origin::CodamaIdl(_) => codama(&root, program)?,
        Origin::Manual => return Err(unsupported("a manual declaration has no IDL")),
    };

    // An omitted instruction also counts: its data must not be read as a decoded one.
    let mut all: Vec<&Vec<u8>> = decoded
        .iter()
        .filter_map(|i| i.discriminator.as_ref().ok())
        .collect();
    all.sort();
    if all.windows(2).any(|d| d[1].starts_with(d[0])) {
        return Err(unsupported(
            "ambiguous discriminators, use a manual declaration",
        ));
    }
    let (mut instructions, mut omitted) = (Vec::new(), Vec::new());
    for Instruction {
        name,
        discriminator,
        body,
    } in decoded
    {
        match discriminator.and_then(|d| Ok((d, body?))) {
            Ok((discriminator, (args, accounts))) => instructions.push(InstructionDecl {
                name,
                discriminator_hex: hex(&discriminator),
                args,
                accounts,
            }),
            Err(reason) => omitted.push(Omission {
                name,
                reason: reason.into(),
            }),
        }
    }
    if instructions.is_empty() {
        return Err(unsupported(
            "no instruction can be decoded, use a manual declaration",
        ));
    }
    let declaration = Declaration {
        program_id: program.into(),
        origin,
        instructions,
        omitted,
    };
    declaration.check(program)?;
    Ok(declaration)
}

/// Fixed addresses and deriving programs that the interface names: what a setup may have to supply.
pub fn dependencies(declaration: &Declaration) -> BTreeSet<&str> {
    declaration
        .instructions
        .iter()
        .flat_map(|i| &i.accounts)
        .flat_map(|a| {
            a.address
                .iter()
                .chain(a.pda.iter().filter_map(|p| p.program.as_ref()))
        })
        .map(String::as_str)
        .collect()
}

fn unsupported(reason: &'static str) -> TargetError {
    TargetError::Unsupported {
        field: "declaration.origin".into(),
        reason,
    }
}

fn same_program(found: &Value, program: &str) -> Result<(), TargetError> {
    if found.as_str() == Some(program) {
        Ok(())
    } else {
        Err(TargetError::IdentityMismatch {
            field: "declaration.origin".into(),
            reason: "the IDL names another program",
        })
    }
}

/// The instructions of a program node or an Anchor IDL, each with its name.
fn named(list: &Value) -> Result<Vec<(&str, &Value)>, TargetError> {
    let list = list
        .as_array()
        .ok_or_else(|| unsupported("the IDL has no instruction list"))?;
    if list.len() > MAX_ENTRIES {
        return Err(TargetError::TooLarge("declaration.instructions".into()));
    }
    list.iter()
        .map(|ix| match ix["name"].as_str() {
            Some(name) => Ok((name, ix)),
            None => Err(unsupported("an instruction has no name")),
        })
        .collect()
}

fn snake(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::new();
    for (i, c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            let before = chars[i - 1];
            let lower_next = chars.get(i + 1).is_some_and(char::is_ascii_lowercase);
            if before.is_ascii_lowercase()
                || before.is_ascii_digit()
                || (before.is_ascii_uppercase() && lower_next)
            {
                out.push('_');
            }
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn byte_list(value: &Value) -> Option<Vec<u8>> {
    value
        .as_array()?
        .iter()
        .map(|b| u8::try_from(b.as_u64()?).ok())
        .collect()
}

fn int_type(name: &str) -> Option<Type> {
    Some(match name {
        "u8" => Type::U8,
        "u16" => Type::U16,
        "u32" => Type::U32,
        "u64" => Type::U64,
        "u128" => Type::U128,
        "i8" => Type::I8,
        "i16" => Type::I16,
        "i32" => Type::I32,
        "i64" => Type::I64,
        "i128" => Type::I128,
        _ => return None,
    })
}

/// Little-endian bytes of an unsigned constant.
fn number_bytes(value: &Value, ty: &Type) -> Option<Vec<u8>> {
    let width = match ty {
        Type::U8 => 1,
        Type::U16 => 2,
        Type::U32 => 4,
        Type::U64 => 8,
        _ => return None,
    };
    let bytes = value.as_u64()?.to_le_bytes();
    bytes[width..]
        .iter()
        .all(|b| *b == 0)
        .then(|| bytes[..width].to_vec())
}

/// Counts type nodes, so that shared definitions cannot expand without end.
fn spend(depth: usize, budget: &mut usize) -> Decoded<()> {
    if depth > MAX_DEPTH || *budget == 0 {
        return Err(TOO_LARGE);
    }
    *budget -= 1;
    Ok(())
}

// Anchor -----------------------------------------------------------------------------------------

struct Anchor<'a> {
    /// The form before 0.30: camelCase names and no stated discriminators.
    legacy: bool,
    types: &'a Value,
    program: &'a str,
}

fn anchor(root: &Value, program: &str) -> Result<Vec<Instruction>, TargetError> {
    let legacy = match &root["metadata"]["spec"] {
        Value::Null => true,
        Value::String(spec) if spec == "0.1.0" => false,
        _ => return Err(unsupported("unknown Anchor IDL specification")),
    };
    let list = named(&root["instructions"])?;
    if legacy {
        // Shank and hand-written IDLs look alike, and their discriminators are not Anchor's.
        let anchor_form = root["version"].is_string()
            && root["name"].is_string()
            && root["metadata"]["origin"].is_null()
            && root["state"].is_null()
            && list
                .iter()
                .all(|(_, ix)| ix["discriminant"].is_null() && ix["discriminator"].is_null());
        if !anchor_form {
            return Err(unsupported(
                "not a supported Anchor IDL, use a manual declaration",
            ));
        }
        if let Some(found) = root["metadata"].get("address") {
            same_program(found, program)?;
        }
    } else {
        same_program(&root["address"], program)?;
    }
    let anchor = Anchor {
        legacy,
        types: &root["types"],
        program,
    };
    Ok(list
        .into_iter()
        .map(|(raw, ix)| {
            let name = anchor.name(raw);
            let discriminator = if !legacy {
                byte_list(&ix["discriminator"])
                    .filter(|d| !d.is_empty())
                    .ok_or(NO_DISCRIMINATOR)
            } else if raw.bytes().any(|b| b.is_ascii_digit()) && !raw.contains('_') {
                Err("The discriminator cannot be derived from a camelCase name with digits.")
            } else {
                Ok(Sha256::digest(format!("global:{name}"))[..8].to_vec())
            };
            let body = anchor.body(ix);
            Instruction {
                name,
                discriminator,
                body,
            }
        })
        .collect())
}

impl Anchor<'_> {
    fn name(&self, raw: &str) -> String {
        if self.legacy { snake(raw) } else { raw.into() }
    }

    fn fields(&self, list: &Value, depth: usize, budget: &mut usize) -> Decoded<Vec<Field>> {
        list.as_array()
            .ok_or(NO_LIST)?
            .iter()
            .map(|field| {
                Ok(Field {
                    name: self.name(field["name"].as_str().ok_or(BAD_TYPE)?),
                    ty: self.ty(&field["type"], depth, budget)?,
                })
            })
            .collect()
    }

    fn ty(&self, ty: &Value, depth: usize, budget: &mut usize) -> Decoded<Type> {
        spend(depth, budget)?;
        if let Some(name) = ty.as_str() {
            return match name {
                "bool" => Ok(Type::Bool),
                "pubkey" | "publicKey" => Ok(Type::Pubkey),
                _ => int_type(name).ok_or(BAD_TYPE),
            };
        }
        if let Some([item, length]) = ty["array"].as_array().map(Vec::as_slice) {
            let length = length.as_u64().and_then(|n| u16::try_from(n).ok());
            return match length {
                Some(length) if length > 0 && item == "u8" => Ok(Type::Bytes(length)),
                _ => Err(BAD_TYPE),
            };
        }
        let defined = &ty["defined"];
        let name = defined
            .as_str()
            .or_else(|| defined["name"].as_str())
            .ok_or(BAD_TYPE)?;
        let found = self
            .types
            .as_array()
            .and_then(|types| types.iter().find(|t| t["name"] == name))
            .ok_or("An argument type is not defined in the IDL.")?;
        let generic = |v: &Value| v["generics"].as_array().is_some_and(|g| !g.is_empty());
        let borsh = found["serialization"].is_null() || found["serialization"] == "borsh";
        if generic(defined) || generic(found) || !borsh || found["type"]["kind"] != "struct" {
            return Err(BAD_TYPE);
        }
        Ok(Type::Struct(self.fields(
            &found["type"]["fields"],
            depth + 1,
            budget,
        )?))
    }

    /// Accounts with their group prefix, groups flattened.
    fn flatten<'v>(
        &self,
        list: &'v Value,
        prefix: &str,
        out: &mut Vec<(String, String, &'v Value)>,
    ) -> Decoded<()> {
        for account in list.as_array().ok_or(NO_LIST)? {
            let name = self.name(account["name"].as_str().ok_or(NO_LIST)?);
            let full = format!("{prefix}{name}");
            if account.get("accounts").is_some() {
                self.flatten(&account["accounts"], &format!("{full}."), out)?;
            } else {
                out.push((prefix.into(), full, account));
            }
        }
        Ok(())
    }

    fn body(&self, ix: &Value) -> Decoded<(Vec<Field>, Vec<AccountDecl>)> {
        let mut budget = MAX_INSTRUCTION_DATA;
        let args = self.fields(&ix["args"], 0, &mut budget)?;
        let mut flat = Vec::new();
        self.flatten(&ix["accounts"], "", &mut flat)?;
        if flat.len() > MAX_ENTRIES {
            return Err("There are too many accounts.");
        }
        let (signer, writable, optional) = if self.legacy {
            ("isSigner", "isMut", "isOptional")
        } else {
            ("signer", "writable", "optional")
        };
        let accounts = flat
            .iter()
            .map(|(prefix, name, account)| {
                if account[optional] == true {
                    return Err(OPTIONAL);
                }
                // 0.30 leaves out a false flag, the older form states both.
                let flag = |key| match account.get(key) {
                    Some(value) => value.as_bool().ok_or(NO_ROLE),
                    None if !self.legacy => Ok(false),
                    None => Err(NO_ROLE),
                };
                let address = account["address"].as_str().map(String::from);
                let pda = match &account["pda"] {
                    Value::Null => None,
                    _ if address.is_some() => None,
                    pda => Some(self.pda(pda, prefix, &args, &flat)?),
                };
                Ok(AccountDecl {
                    name: name.clone(),
                    signer: flag(signer)?,
                    writable: flag(writable)?,
                    address,
                    pda,
                })
            })
            .collect::<Decoded<_>>()?;
        Ok((args, accounts))
    }

    fn pda(
        &self,
        pda: &Value,
        prefix: &str,
        args: &[Field],
        flat: &[(String, String, &Value)],
    ) -> Decoded<Pda> {
        let account = |path: &Value| {
            let path = self.name(path.as_str()?);
            let grouped = format!("{prefix}{path}");
            flat.iter()
                .find(|a| a.1 == grouped)
                .or_else(|| flat.iter().find(|a| a.1 == path))
        };
        let constant = |seed: &Value| {
            let value = &seed["value"];
            byte_list(value).or_else(|| match seed["type"].as_str()? {
                "string" => Some(value.as_str()?.as_bytes().to_vec()),
                "publicKey" => Some(key(value.as_str()?)?.to_vec()),
                name => number_bytes(value, &int_type(name)?),
            })
        };
        let seeds = pda["seeds"]
            .as_array()
            .ok_or(BAD_SEED)?
            .iter()
            .map(|seed| match seed["kind"].as_str() {
                Some("const") => Ok(Seed::Const(hex(&constant(seed).ok_or(BAD_SEED)?))),
                Some("arg") => {
                    let name = self.name(seed["path"].as_str().ok_or(BAD_SEED)?);
                    args.iter()
                        .any(|f| f.name == name)
                        .then_some(Seed::Arg(name))
                        .ok_or(BAD_SEED)
                }
                Some("account") => account(&seed["path"])
                    .map(|a| Seed::Account(a.1.clone()))
                    .ok_or(BAD_SEED),
                _ => Err(BAD_SEED),
            })
            .collect::<Decoded<_>>()?;
        let program = &pda[if self.legacy { "programId" } else { "program" }];
        let program = match program["kind"].as_str() {
            None if program.is_null() => None,
            Some("const") => {
                let bytes = constant(program).ok_or(BAD_PROGRAM)?;
                let bytes: [u8; 32] = bytes.try_into().map_err(|_| BAD_PROGRAM)?;
                Some(Pubkey::new_from_array(bytes).to_string())
            }
            Some("account") => Some(
                account(&program["path"])
                    .and_then(|a| a.2["address"].as_str())
                    .ok_or(BAD_PROGRAM)?
                    .into(),
            ),
            _ => return Err(BAD_PROGRAM),
        };
        Ok(Pda {
            program: program.filter(|p| p != self.program),
            seeds,
        })
    }
}

// Codama -----------------------------------------------------------------------------------------

struct Codama<'a> {
    node: &'a Value,
    program: &'a str,
}

fn codama(root: &Value, program: &str) -> Result<Vec<Instruction>, TargetError> {
    let version_1 = root["version"]
        .as_str()
        .is_some_and(|v| v.starts_with("1."));
    if root["kind"] != "rootNode" || root["standard"] != "codama" || !version_1 {
        return Err(unsupported("not a Codama 1.x root node"));
    }
    let codama = Codama {
        node: &root["program"],
        program,
    };
    same_program(&codama.node["publicKey"], program)?;
    Ok(named(&codama.node["instructions"])?
        .into_iter()
        .map(|(raw, ix)| codama.instruction(raw, ix))
        .collect())
}

/// The entry of `list` with this name.
fn find<'v>(list: &'v Value, name: &Value) -> Option<&'v Value> {
    name.as_str()?;
    list.as_array()?.iter().find(|n| n["name"] == *name)
}

impl Codama<'_> {
    fn instruction(&self, raw: &str, ix: &Value) -> Instruction {
        let leading = self.discriminator(ix);
        // The discriminator is the first argument in Codama and no argument in TARGET-1.
        let skip = usize::from(leading.is_ok());
        let body = self.body(ix, skip);
        Instruction {
            name: snake(raw),
            discriminator: leading,
            body,
        }
    }

    fn discriminator(&self, ix: &Value) -> Decoded<Vec<u8>> {
        let stated: Vec<&Value> = ix["discriminators"]
            .as_array()
            .ok_or(NO_DISCRIMINATOR)?
            .iter()
            .filter(|d| d["kind"] != "sizeDiscriminatorNode")
            .collect();
        let first = &ix["arguments"][0];
        let [only] = stated[..] else {
            return Err(NO_DISCRIMINATOR);
        };
        if only["kind"] != "fieldDiscriminatorNode"
            || only["offset"] != 0
            || first["name"].is_null()
            || only["name"] != first["name"]
        {
            return Err(NO_DISCRIMINATOR);
        }
        let ty = self.ty(&first["type"], 0, &mut { MAX_INSTRUCTION_DATA })?;
        let value = &first["defaultValue"];
        let bytes = match (value["kind"].as_str(), &ty) {
            (Some("numberValueNode"), ty) => number_bytes(&value["number"], ty),
            (Some("bytesValueNode"), Type::Bytes(len)) => self
                .bytes(value)
                .ok()
                .filter(|b| b.len() == usize::from(*len)),
            _ => None,
        };
        bytes.filter(|b| !b.is_empty()).ok_or(NO_DISCRIMINATOR)
    }

    fn fields(&self, list: &[Value], depth: usize, budget: &mut usize) -> Decoded<Vec<Field>> {
        list.iter()
            .map(|field| {
                Ok(Field {
                    name: snake(field["name"].as_str().ok_or(BAD_TYPE)?),
                    ty: self.ty(&field["type"], depth, budget)?,
                })
            })
            .collect()
    }

    fn ty(&self, ty: &Value, depth: usize, budget: &mut usize) -> Decoded<Type> {
        spend(depth, budget)?;
        let number = |ty: &Value| {
            let little = ty["kind"] == "numberTypeNode" && ty["endian"] == "le";
            little.then(|| int_type(ty["format"].as_str()?)).flatten()
        };
        match ty["kind"].as_str() {
            Some("numberTypeNode") => number(ty).ok_or(BAD_TYPE),
            Some("booleanTypeNode") if number(&ty["size"]) == Some(Type::U8) => Ok(Type::Bool),
            Some("publicKeyTypeNode") => Ok(Type::Pubkey),
            Some("fixedSizeTypeNode") if ty["type"]["kind"] == "bytesTypeNode" => ty["size"]
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| *n > 0)
                .map(Type::Bytes)
                .ok_or(BAD_TYPE),
            Some("structTypeNode") => {
                let fields = ty["fields"].as_array().ok_or(BAD_TYPE)?;
                Ok(Type::Struct(self.fields(fields, depth + 1, budget)?))
            }
            Some("definedTypeLinkNode") if ty["program"].is_null() => {
                let found = find(&self.node["definedTypes"], &ty["name"])
                    .ok_or("An argument type is not defined in the IDL.")?;
                self.ty(&found["type"], depth + 1, budget)
            }
            _ => Err(BAD_TYPE),
        }
    }

    /// The bytes of a constant value node.
    fn bytes(&self, value: &Value) -> Decoded<Vec<u8>> {
        let bytes = match value["kind"].as_str() {
            Some("bytesValueNode") => {
                value["data"]
                    .as_str()
                    .and_then(|data| match value["encoding"].as_str()? {
                        "utf8" => Some(data.as_bytes().to_vec()),
                        "base58" => bs58::decode(data).into_vec().ok(),
                        "base16" => unhex(&data.to_ascii_lowercase()),
                        _ => None,
                    })
            }
            Some("stringValueNode") => value["string"].as_str().map(|s| s.as_bytes().to_vec()),
            Some("publicKeyValueNode") => value["publicKey"]
                .as_str()
                .and_then(key)
                .map(|k| k.to_vec()),
            Some("programIdValueNode") => key(self.program).map(|k| k.to_vec()),
            _ => None,
        };
        bytes.ok_or(BAD_SEED)
    }

    fn constant_seed(&self, value: &Value, ty: &Value) -> Decoded<Seed> {
        let bytes = match ty["kind"].as_str() {
            Some("numberTypeNode") => {
                let ty = self.ty(ty, 0, &mut 1)?;
                number_bytes(&value["number"], &ty).ok_or(BAD_SEED)?
            }
            // A size prefix or another wrapper would add bytes that the value does not show.
            Some("stringTypeNode") if ty["encoding"] == "utf8" => self.bytes(value)?,
            Some("bytesTypeNode" | "publicKeyTypeNode") => self.bytes(value)?,
            _ => return Err(BAD_SEED),
        };
        Ok(Seed::Const(hex(&bytes)))
    }

    fn body(&self, ix: &Value, skip: usize) -> Decoded<(Vec<Field>, Vec<AccountDecl>)> {
        if ix["subInstructions"]
            .as_array()
            .is_some_and(|s| !s.is_empty())
        {
            return Err("The instruction has variants with their own layout.");
        }
        let arguments = ix["arguments"].as_array().ok_or(NO_LIST)?;
        let mut budget = MAX_INSTRUCTION_DATA;
        let args = self.fields(&arguments[skip.min(arguments.len())..], 0, &mut budget)?;
        let list = ix["accounts"].as_array().ok_or(NO_LIST)?;
        if list.len() > MAX_ENTRIES {
            return Err("There are too many accounts.");
        }
        let accounts = list
            .iter()
            .map(|account| {
                if account["isOptional"] == true {
                    return Err(OPTIONAL);
                }
                let signer = match &account["isSigner"] {
                    Value::Bool(signer) => *signer,
                    // "either" requires no signature.
                    Value::String(either) if either == "either" => false,
                    _ => return Err(NO_ROLE),
                };
                let (mut address, mut pda) = (None, None);
                let default = &account["defaultValue"];
                match default["kind"].as_str() {
                    None if default.is_null() => {}
                    Some("publicKeyValueNode") => {
                        address = Some(default["publicKey"].as_str().ok_or(BAD_SEED)?.into());
                    }
                    Some("programIdValueNode") => address = Some(self.program.into()),
                    Some("pdaValueNode") => {
                        pda = Some(self.pda(default, &args, &ix["accounts"])?)
                    }
                    // The wallet that signs: no constraint on the address.
                    Some("identityValueNode" | "payerValueNode") => {}
                    _ => return Err("An account default is of an unsupported kind."),
                }
                Ok(AccountDecl {
                    name: snake(account["name"].as_str().ok_or(NO_LIST)?),
                    signer,
                    writable: account["isWritable"].as_bool().ok_or(NO_ROLE)?,
                    address,
                    pda,
                })
            })
            .collect::<Decoded<_>>()?;
        Ok((args, accounts))
    }

    fn pda(&self, value: &Value, args: &[Field], accounts: &Value) -> Decoded<Pda> {
        let link = &value["pda"];
        let node = match link["kind"].as_str() {
            Some("pdaNode") => link,
            Some("pdaLinkNode") if link["program"].is_null() => {
                find(&self.node["pdas"], &link["name"]).ok_or(BAD_SEED)?
            }
            _ => return Err(BAD_SEED),
        };
        let seeds = node["seeds"]
            .as_array()
            .ok_or(BAD_SEED)?
            .iter()
            .map(|seed| match seed["kind"].as_str() {
                Some("constantPdaSeedNode") => {
                    if seed["value"]["kind"] == "programIdValueNode" {
                        Ok(Seed::Const(hex(&self.bytes(&seed["value"])?)))
                    } else {
                        self.constant_seed(&seed["value"], &seed["type"])
                    }
                }
                Some("variablePdaSeedNode") => {
                    let given = &find(&value["seeds"], &seed["name"]).ok_or(BAD_SEED)?["value"];
                    let name = &given["name"];
                    match given["kind"].as_str() {
                        Some("accountValueNode") if seed["type"]["kind"] == "publicKeyTypeNode" => {
                            find(accounts, name).ok_or(BAD_SEED)?;
                            Ok(Seed::Account(snake(name.as_str().ok_or(BAD_SEED)?)))
                        }
                        Some("argumentValueNode") => {
                            let name = snake(name.as_str().ok_or(BAD_SEED)?);
                            let ty = self.ty(&seed["type"], 0, &mut { MAX_INSTRUCTION_DATA })?;
                            args.iter()
                                .any(|f| f.name == name && f.ty == ty)
                                .then_some(Seed::Arg(name))
                                .ok_or(BAD_SEED)
                        }
                        _ => self.constant_seed(given, &seed["type"]),
                    }
                }
                _ => Err(BAD_SEED),
            })
            .collect::<Decoded<_>>()?;
        // The value can override the program of the definition.
        let given = &value["programId"];
        let program = match given["kind"].as_str() {
            None if given.is_null() => node["programId"].as_str(),
            Some("accountValueNode") => {
                let default = &find(accounts, &given["name"]).ok_or(BAD_PROGRAM)?["defaultValue"];
                Some(default["publicKey"].as_str().ok_or(BAD_PROGRAM)?)
            }
            _ => return Err(BAD_PROGRAM),
        };
        Ok(Pda {
            program: program.filter(|p| *p != self.program).map(String::from),
            seeds,
        })
    }
}
