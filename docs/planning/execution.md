# tokenscope-scan execution plan

Planning revision `TS-R2-7CB93BB6-P01` · 9 owned IDs · 7 proposed batches. [Verified source tree](https://github.com/Zerovant-Labs/tokenscope-scan/tree/52e6d1d44b71eae9c197960a81f383e6d0fdb812).

Own scanner metadata, result semantics and standalone inputs in `crates/tokenscope-scan/`. SC01 and SC02 define existing observations. SC03 and SC04 hand off versioned mock samples and regression evidence. Consumers rely on `ScanReport`, `ProgramProfile`, `AutoscanReport` and `CheckRecord`. Use the exact Framework Git identity shared with master. X28 consumes accepted policy/metadata only. S11 covers read-only changes; Web owns subscriptions.

Use the repository planning index for the authoritative master register and operator runbook. Each card has one writer. The lead dispatches at most two first-level component workers across the entire project. Within a repository serialize active write claims. Batch numbers identify packets; prerequisites and owner decisions control release of each card.

## Interfaces and acceptance

**SCAN-V1 · Scanner report carried by HTTP v1** (Existing ScanReport shape. SC01/SC02 document semantics and SC03/SC04 propose fixture set v1.). Preserve ScanStatus wire strings and null/absent distinctions. ProgramProfile carries loader, optional deployment slot and authority, SHA-256 and observed flags. Account presence and embedded bytecode references are observations. A missing autoscan or score yields unavailable evidence. Preserve returned statuses, limitations and eligible comparison scope. SC03 supplies mock success, unknown and unscored payloads plus a digest manifest. SC04 verifies them.

**PROFILE-1 · Scoped compatibility profile** (Proposed v1 under A03/Q23/X25/X26/X27). Key by profile ID/version, target/binary identity, runtime, declared issuer policy, required properties, scope, exclusions and validity. Dispositions are verified, restricted, unsupported, untested, inconclusive or failed. SC01 observations do not certify behavior. Accept X28 only against the accepted profile and property catalog.

**PROPERTY-1 · Property evidence** (Proposed v1 under A02/Q04/Q06/Q23). Identify the producer namespace (campaign registry or batch check), property ID and version, scope, observation reference, expected outcome, recorded outcome and applicability reason. Keep required, observed, held, violated, inapplicable and missing evidence distinguishable. Existing has_applicable_verdicts is optional: true records at least one applicable verdict, false records none, absent records unknown history. Only required-property records can establish completeness.

**PROVENANCE-1 · Evidence identity and comparison** (Proposed v1 under E14/E15/F02). Tie saved observations to target/config/ELF/lock, producer revision, runtime identity, profile <ID,version> and limits. Compare only compatible saved inputs. Report mismatches and unknown identity before interpreting differences. E15 carries checksums and redaction state. F02 comparison cannot trigger replay.

**COMPOSE-1 · Rust component and fixture composition** (Existing components.toml manifest_version 1). Master and Scan consume one canonical Framework URL and full revision. Master pins Scan separately. Fixture revision equals Framework revision. Verify composed product lock, fixture manifest hashes and offline embedded UI digest. Every completed adoption has its own receipt.

**HTTP-1 · Existing product HTTP provider and Web consumer** (Existing contract v1, unversioned routes). GET / and /index.html return identical HTML. GET /health supplies liveness. GET /api/scan and /api/scan.txt, POST /api/scan and POST /api/sbf-run retain existing shapes. The batch success envelope carries ok, cluster, program_id, output and sarif. OPTIONS returns 204. Keep documented 400/404/405, size limits and local-path restrictions. A future read-only provider change requires master acceptance and a versioned fixture before Web adoption.

Use HANDOFF-1 for each producer receipt: qualified producer and consumer IDs, old and accepted revision, interface version, changed semantics, approved sample digest, verification URL, limits, compatibility/rollback, and reviewer. Each downstream card below lists its exact prerequisites. Review-only items receive no implementation assignment.

## Execution packets

### scan-01 · Metadata semantics

Assigned writer: **scan-contract**. Queue: SC01. Accept and release each deliverable independently.

#### SC01 · Scanner metadata semantic contract

P0 · delivery · scan-contract. Original checklist assessment: PENDING / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `docs/scanner.md`

**Read interfaces** `crates/tokenscope-scan/src/lib.rs`, `crates/tokenscope-scan/src/autoscan.rs`, `crates/tokenscope-scan/src/rpc.rs`

**Accept when** Deliver a field-to-meaning table for ScanReport and ProgramProfile with observed, absent and unavailable examples and a mocked RPC failure. Preserve existing wire keys. SC03 supplies final fixtures and SC04 executable contract regressions.

**Handoff** SCAN-V1 → `tokenscope-scan:E16`, `tokenscope-scan:X28`, `tokenscope-scan:S11`, `tokenscope-scan:SC03`, `tokenscope-scan:SC04`, `tokenscope-web:WEB03`.

### scan-02 · Existing comparison semantics

Assigned writer: **scan-contract**. Queue: SC02. Accept and release each deliverable independently.

#### SC02 · Scoped existing comparison semantics

P0 · delivery · scan-contract. Original checklist assessment: PENDING / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `crates/tokenscope-scan/src/autoscan.rs`, `docs/scanner.md`

**Read interfaces** `crates/tokenscope-scan/src/lib.rs`, `crates/tokenscope-scan/src/rpc.rs`

**Accept when** Scan owns existing AutoScan comparison eligibility, limitations and distinct unscored/inconclusive/informational states. Preserve the documented limited fee-comparison scope, never infer universal safety.

**Handoff** SCAN-V1 → `tokenscope-scan:X28`, `tokenscope-scan:SC03`, `tokenscope-scan:SC04`, `tokenscope-web:WEB04`.

### scan-03 · Published samples and regression evidence

Assigned writer: **scan-contract**. Queue: SC03 → SC04. Accept and release each deliverable independently.

#### SC03 · Scanner API reference and sample responses

P1 · delivery · scan-contract. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-scan:SC01`, `tokenscope-scan:SC02`

**Write claim** `docs/scanner.md`, `fixtures/responses/manifest.json` (proposed), `fixtures/responses/profile.json` (proposed), `fixtures/responses/unknown.json` (proposed), `fixtures/responses/unscored.json` (proposed)

**Read interfaces** `crates/tokenscope-scan/src/lib.rs`, `crates/tokenscope-scan/src/autoscan.rs`, `crates/tokenscope-scan/src/rpc.rs`

**Accept when** Scan owns docs/scanner.md and reviewed mock/saved ScanReport examples with exact revision, schema and expected meaning. Master owns HTTP envelope; Web consumes examples.

**Handoff** SCAN-V1 → `tokenscope-scan:S10`, `tokenscope-scan:S11`, `tokenscope-web:WEB03`.

#### SC04 · Standalone scanner contract regressions

P0 · delivery · scan-contract. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-scan:SC01`, `tokenscope-scan:SC02`

**Write claim** `crates/tokenscope-scan/tests/contract.rs` (proposed)

**Read interfaces** `crates/tokenscope-scan/src/lib.rs`, `crates/tokenscope-scan/src/autoscan.rs`, `crates/tokenscope-scan/src/rpc.rs`

**Accept when** Verify existing read-only metadata and comparison-result semantics with mocked RPC/owned fixtures, missing and malformed input, legacy consumers. Reuse current 24 passing tests; no third-party assessment.

**Handoff** SCAN-V1 → `tokenscope:V17`.

### scan-04 · Dependency governance

Assigned writer: **scan-dependencies**. Queue: SC05. Accept and release each deliverable independently.

#### SC05 · Scanner dependency audit governance

P1 · delivery · scan-dependencies. Original checklist assessment: VERIFY / READY FOR ASSIGNMENT.

**Prerequisites** None in the approved index.

**Write claim** `Cargo.lock`, `.github/workflows/ci.yml`, `docs/scanner.md`

**Read interfaces** `crates/tokenscope-scan/src/lib.rs`, `crates/tokenscope-scan/src/autoscan.rs`, `crates/tokenscope-scan/src/rpc.rs`

**Accept when** Scan owns its own lockfile and dependency advisory review, reports residual risk to master O21; do not copy exceptions without checking scope.

**Handoff** COMPOSE-1 → `tokenscope:O21`.

### scan-05 · Read-only build identity

Assigned writer: **scan-identity**. Queue: E16 → S10. Accept and release each deliverable independently.

#### E16 · Source-to-binary attestation

P1 · delivery · scan-identity. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-scan:SC01`

**Write claim** `crates/tokenscope-scan/src/lib.rs`, `crates/tokenscope-scan/src/rpc.rs`, `crates/tokenscope-scan/tests/contract.rs` (proposed)

**Read interfaces** `crates/tokenscope-scan/src/autoscan.rs`

**Accept when** Represent a verified source/build identity, observed binary digest and missing attestation distinctly. Supply a mock response with each case.

**Handoff** PROVENANCE-1 → `tokenscope-scan:S10`.

#### S10 · Supply-chain/build identity service

P1 · delivery · scan-identity. Original checklist assessment: PENDING / WAIT.

**Prerequisites** `tokenscope-scan:E16`, `tokenscope-scan:SC03`

**Write claim** `crates/tokenscope-scan/src/lib.rs`, `docs/scanner.md`, `crates/tokenscope-scan/tests/contract.rs` (proposed)

**Read interfaces** `crates/tokenscope-scan/src/autoscan.rs`, `crates/tokenscope-scan/src/rpc.rs`

**Accept when** Source-to-binary verification evidence, versioned dependency manifests and release attestation.

**Handoff** HANDOFF-1 → repository lead for acceptance and M04 when a composed input changes.

### scan-06 · Read-only change observations

Assigned writer: **scan-identity**. Queue: S11. Accept and release each deliverable independently.

#### S11 · Read-only change monitoring

P1 · delivery · scan-identity. Original checklist assessment: UNTOUCHED / WAIT.

**Prerequisites** `tokenscope-scan:SC01`, `tokenscope-scan:SC03`

**Write claim** `crates/tokenscope-scan/src/lib.rs`, `crates/tokenscope-scan/src/rpc.rs`, `docs/scanner.md`, `crates/tokenscope-scan/tests/contract.rs` (proposed)

**Read interfaces** `crates/tokenscope-scan/src/autoscan.rs`

**Accept when** Subscribed public metadata, program digest and authority/configuration change notifications; mark prior reports stale, human-approved retests only.

**Handoff** SCAN-V1 → `tokenscope-web:WEB17`.

### scan-07 · Compatibility report adoption

Assigned writer: **scan-compatibility**. Queue: X28. Accept and release each deliverable independently.

#### X28 · Automated compatibility reports

P1 · delivery · scan-compatibility. Original checklist assessment: NOT INTEGRATED / WAIT.

**Prerequisites** `tokenscope-scan:SC01`, `tokenscope-scan:SC02`, `tokenscope-framework:X27`, `tokenscope-framework:Q23`

**Write claim** `crates/tokenscope-scan/src/lib.rs`, `crates/tokenscope-scan/src/autoscan.rs`, `crates/tokenscope-scan/tests/contract.rs` (proposed)

**Read interfaces** `crates/tokenscope-scan/src/rpc.rs`

**Accept when** Current AutoScan is primarily fee comparisons, not complete extension assurance. Present scoped evidence, not a universal score.

**Handoff** PROFILE-1 → `tokenscope:S07`, `tokenscope-web:WEB11`.
