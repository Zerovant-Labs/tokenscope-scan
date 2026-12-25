# TokenScope Scan

The standalone `tokenscope-scan` Rust library resolves Solana addresses,
profiles program bytecode and Anchor IDLs, and reports supported Token-2022
checks. The [TokenScope product](https://github.com/Zerovant-Labs/tokenscope)
supplies the `tokenscope scan` command and HTTP service.

## Build and verify

Use the [pinned Rust toolchain](rust-toolchain.toml) and the SBF build
prerequisites in the [Framework toolchain guide](https://github.com/Zerovant-Labs/tokenscope-framework/blob/main/docs/toolchain.md).
Cargo reads the exact Framework revision from
[the scanner crate manifest](crates/tokenscope-scan/Cargo.toml).

```sh
cargo build --workspace --locked
framework_rev=$(python3 -c 'import tomllib; print(tomllib.load(open("crates/tokenscope-scan/Cargo.toml", "rb"))["dependencies"]["tokenscope-adapter"]["rev"])')
git clone --no-checkout https://github.com/Zerovant-Labs/tokenscope-framework.git target/framework
git -C target/framework checkout --detach "$framework_rev"
export TOKENSCOPE_PROGRAM_DIR="$PWD/target/sbf-programs"
export TOKENSCOPE_DEMO_DIR="$TOKENSCOPE_PROGRAM_DIR"
./target/framework/scripts/build-programs.sh
./target/framework/scripts/build-anchor-demo.sh
cargo test --workspace --locked
```

The two AutoScan integration tests use the verified local Framework fixtures and
their checksum manifests. To reuse a build, point `TOKENSCOPE_PROGRAM_DIR`
at the directory containing those same outputs from the pinned revision.
The X28 contract tests read the reviewed synthetic samples from the pinned
checkout at `target/framework`, including when reusing an existing SBF build.
Missing or mismatched fixtures fail the tests. The suite uses local inputs or
mocked RPC and does not need credentials or live RPC access.

## R3 / Local operations

[TARGET-1](contracts/r3/TARGET-1.json) describes a local target: program, executable, source,
interface, accounts and transactions. `product::target_manifest` checks that they agree and
returns one manifest. It runs nothing. [Contract guide](docs/r3/s01.md).

`r3::local` turns a resolved target into records for the Framework Mollusk backend, which the
caller runs. A run reports what happened and gives no verdict. [Setup, example and limits](docs/r3/a1.md)
and [changes](CHANGELOG.md).

## R3 / Target assessment

`r3::declarations::decode` turns an Anchor or Codama IDL file into a TARGET-1 declaration. What it
cannot express is listed as omitted with a reason. Native and Pinocchio programs use a manual
declaration. There is no command yet. [Setup, example and limits](docs/r3/s03.md) and
[changes](CHANGELOG.md).

`r3::eligibility::assess` runs the PROPERTY-1 properties that a target and a backend can supply
evidence for. Each other property has a reason and a source, and there is no score without a
comparison. There is no command yet. [Setup, example and limits](docs/r3/s04.md).

## R3 / Transactions and reference

`r3::hydration::capture` reads named accounts, their owner programs and ProgramData with one
read-only finalized RPC method, and records slot, provenance, dependencies and what is missing.
A capture at one slot can replace the starting state of a TARGET-1 target. There is no command
yet. [Setup, example and limits](docs/r3/s02.md) and [changes](CHANGELOG.md).

See the [scanner API and compatibility reference](docs/scanner.md)
for entry points, output status and support boundaries. See the
[security policy](SECURITY.md) for disclosure instructions.
