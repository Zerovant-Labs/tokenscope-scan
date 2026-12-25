# Scanner API and compatibility

| Entry point | Behavior |
| --- | --- |
| [`scan`, `ScanOptions`, `ScanReport`](../crates/tokenscope-scan/src/lib.rs) | Resolve and profile an address or supported explorer URL. The options can restrict cluster, request profile-only output or supply an Anchor IDL. |
| [`AccountSource`, `HttpRpc`](../crates/tokenscope-scan/src/rpc.rs) | Read-only account interface and HTTP implementation. Tests can supply a mocked source. |
| [`ProgramProfile`](../crates/tokenscope-scan/src/lib.rs) | Loaded bytecode metadata, upgrade state, Token-2022 and SPL references, and local SVM load status. |
| [`AutoscanReport`](../crates/tokenscope-scan/src/autoscan.rs) | Comparison results, applicability evidence, and limits of recognized layouts and IDLs. |
| [`target_manifest`](../crates/tokenscope-scan/src/product.rs) | Check a local TARGET-1 description and return its manifest, without network access or execution. [Guide](r3/s01.md). |
| [`r3::declarations::decode`](../crates/tokenscope-scan/src/r3/declarations.rs) | Decode an Anchor or Codama IDL file into a TARGET-1 declaration, with omissions. No network access or execution. [Guide](r3/s03.md). |

The scanner recognizes legacy and upgradeable program loaders and loader-v4
accounts. Program hashes cover the executable bytes with trailing padding
removed. A profile can describe a program even when the current local SVM
cannot load it or no usable IDL is available.

An AutoScan score applies to the recorded supported comparisons. A missing
score indicates unavailable scoring evidence. The profile shows static
references and loaded bytecode observations separately from comparison results.

The scanner shares its adapter and executor types with the pinned
[TokenScope Framework](https://github.com/Zerovant-Labs/tokenscope-framework).
The HTTP contract and CLI install instructions live in the
[TokenScope product](https://github.com/Zerovant-Labs/tokenscope).

## SCAN-V1 metadata

Scan serializes optional fields with JSON `null`. Older saved input can omit an optional field. Preserve the distinction in raw JSON when importing it. Both forms decode to Rust `None`, so a typed round trip loses evidence of omission. A missing historical value is unknown. Interpret a present null using the stage reached, loader and diagnostics.

| ScanReport field | Meaning and limits |
| --- | --- |
| `input`, `address` | Trimmed input and resolved base58 address. Invalid input leaves the address null. Resolving a ProgramData address to its program preserves the original input. |
| `status`, `summary` | Machine outcome and human-readable explanation. The six strings are `program`, `invalid_input`, `not_found`, `not_a_program`, `builtin` and `rpc_error`. A profiled program may still lack executable comparison evidence. |
| `cluster_hint`, `cluster` | Hint parsed from input and selected observation cluster. An option can override the hint. An unresolved scan can have a null cluster. |
| `found_on` | Encountered accounts, each with a cluster and classified kind. Lookup stops at the first scannable program. Omitted clusters can be unqueried or unavailable. |
| `known_name`, `input_error` | Optional local address label and structured parsing error, respectively. A label can exist before any RPC observation. |
| `program` | Static profile when byte extraction succeeded. Null means no profile is available. |
| `idl`, `idl_note` | Optional IDL summary and explanation. A successful empty account lookup records absence. Lookup or decoding errors leave IDL contents unknown. A provided fallback is identified in the note. |
| `notes`, `autoscan` | Human observations and optional comparison report. A null report supplies no comparison evidence. |
| `rpc_errors` | Resolution diagnostics. ProgramData fetch errors can appear in the summary and IDL errors in the IDL note. An empty list alone cannot establish successful retrieval. |

| ProgramProfile field | Meaning and limits |
| --- | --- |
| `loader`, `programdata` | Observed program owner and optional linked ProgramData address. A legacy loader stores bytes directly, so the address is null. |
| `deploy_slot` | Slot decoded from loader metadata when available. Null leaves deployment time unknown. |
| `upgradeable`, `upgrade_authority` | True when a decoded authority is present. A decoded empty authority records absence. Missing loader metadata also produces false/null, so interpret these fields with the loader and slot. |
| `elf_size`, `elf_sha256` | Length and lowercase SHA-256 of extracted bytes after removing trailing zeroes. These identify observed bytes. Source and build identity require separate evidence. |
| `sbpf_version` | Little-endian ELF header flags when the trimmed bytes contain the magic and flag word. Null means unavailable. |
| `references_token_2022`, `references_spl_token`, `references_associated_token` | Whether the scanner recognized each key in the inspected bytes. False records absence of a recognized pattern. Runtime token support remains unknown. |
| `anchor_framework` | Whether the bytes contain the AnchorError marker. |
| `loads_in_svm`, `load_error` | True records a successful local load. An error describes malformed bytes or a load failure. Profile-only ELF input yields false/null because loading was skipped. |

For example, restrict a mock account source to devnet. Returning an account records an observation in `found_on`. Returning `Ok(None)` yields `not_found` for that lookup. Returning an error with detail `mock timeout` yields `rpc_error`, an empty `found_on`, a null `program` and `rpc_errors: ["devnet RPC: mock timeout"]`. Account presence is unknown after the timeout. With several clusters, a mixture of empty results and errors can yield `not_found` with partial coverage.

## Saved metadata changes

`compare_program_metadata` compares two saved observations for the same
program and cluster in strictly increasing finalized context-slot order. Supply
snapshots from the same configuration scope. The record includes both
snapshots and identifies changes to the loader, deploy slot, binary digest,
authority or configuration. Compare explicit absence with observed values.
Treat unavailable and unknown evidence as indeterminate.

A known change makes the prior report stale even when other fields are
indeterminate. With no known change, indeterminate evidence leaves freshness
unknown. Pass along the recorded freshness on later comparisons so a stale
report stays stale and a gap stays visible until a new report is accepted.
Freshness applies only to the tracked metadata. The original SCAN-V1 report
and its comparison results remain available as saved.

## Read-only change monitoring

`Monitor` watches programs described by saved reports. It reads accounts, keeps
a local history and produces events. It never signs, sends a transaction or
runs a retest, and it starts no background work. The caller decides when to
poll and when to save.

| Operation | Behavior |
| --- | --- |
| `subscribe` | Takes a profiled `ScanReport` and up to 32 configuration account addresses. Compares the report with a first finalized read, so a report that is already out of date starts stale. |
| `poll` | Reads one target once and records an event when something new is learned. |
| `accept_report` | Replaces the saved report after a person accepts a new one. This is the only way freshness returns to `current`. |
| `unsubscribe` | Stops watching. Past events remain. |
| `load`, `save` | Read and replace one JSON state file through a temporary file. A missing file is an empty monitor. An unknown version or malformed file is an error. |
| `events_after` | Returns events after a sequence cursor, for notification delivery. |

A collection reads the program, its ProgramData and the configuration accounts
in one `getMultipleAccounts` call at `finalized` commitment, so all values share
one context slot. An earlier call only locates ProgramData. The read fails when
the program's link changes between the two calls. A source without
`get_finalized_accounts` support cannot be monitored.

The configuration digest covers each listed account's presence, owner and data.
It excludes lamports. Reports carry no configuration digest, so a configuration
change made before the first successful read is not detected.

Each field is compared with its last observed value, so a failed read cannot
hide a later change. A read at the same or an earlier slot is ignored. An
`unverifiable` event is recorded when freshness first drops to `unknown`;
repeated failures add nothing. RPC error text is not stored, because it can
contain a private endpoint URL.

A lagging node cannot rewind the history: `accept_report` keeps the highest
slot already seen, so older state served after a report is accepted is ignored.
Existing state files load unchanged. A closed program or ProgramData is
recorded as a change, and malformed account data is recorded once as
`unverifiable`, never as unchanged. These cases, rate limits (HTTP 429 and 5xx
with retry), malformed JSON, an RPC error object, a missing slot, a wrong
account count and bad base64 are covered by deterministic tests against a mock
source and a loopback HTTP stand-in. Only loopback is contacted.

State is bounded and checked. A state holds at most `MAX_SUBSCRIPTIONS` (256)
subscriptions and `MAX_EVENTS` (10,000) events, and `load` refuses a file over
`MAX_STATE_BYTES` (64 MiB). When the history is full, `poll`, `subscribe` and
`accept_report` return `HistoryFull` before reading anything, so no observation
is lost, and recording resumes after delivered events are pruned. The next
sequence is stored separately, so a sequence is never reused after pruning.
`save` writes a temporary file, syncs it, renames it and syncs the directory.
`load` treats a missing file as empty and every truncated, empty, padded or
unknown-field file as an error. It also refuses states that contradict
themselves: duplicate or malformed subscription ids, a sequence that does not
increase, a `next_event` at or below the last sequence, or a delivery cursor
beyond it. Files written before `next_event` and `delivered` existed still load.

`deliver` hands the events after a named consumer's cursor to a caller-supplied
`EventSink`, in order, and advances the cursor after each accepted event. A
refusal stops delivery with the cursor before the refused event. Delivery is
at least once: after a crash between delivery and `save`, an event is repeated,
so a sink must treat `(subscription, sequence)` as its idempotency key.
`prune_delivered` drops only events every consumer has received. The library
itself sends nothing: a sink does. The one sink Scan ships, `delivery::HttpSink`,
posts to a loopback receiver (see [Monitor event delivery](#monitor-event-delivery)).
HTTP reads make at most three attempts, only for 429,
5xx and transport errors; other statuses and RPC errors are not retried.

A state file saved by this revision cannot be read by earlier revisions; see
[Rollback and monitor state compatibility](#rollback-and-monitor-state-compatibility).

`save` keeps what it replaces. A file in an older layout is copied beside it as
`<name>.pre-migration-N`, a file that is not monitor state as
`<name>.unreadable-N`, and neither copy overwrites an earlier one; a file of a
newer version is refused and left alone. The state holds at most
`MAX_CONSUMERS` (64) consumers. A consumer first seen after pruning starts at
the oldest retained event. `consumer_cursor` reads a cursor and
`rewind_consumer` moves it back to deliver later events again, for recovery
after a restore or a lost consumer. It cannot move forward, which would skip
events, or before events that were pruned. `load` refuses a cursor that
precedes the retained history. `MonitorEvent::idempotency_key` is the SHA-256 of
the event's canonical JSON: the same event always has the same key, and a
restore that reuses a `(subscription, sequence)` for a different event gives a
different key, so consumers should de-duplicate on the key.

The history has no automatic pruning. Only one process may write a state file
at a time. `tokenscope-scan-monitor deliver` enforces this for itself with a
lock beside its delivery state file (see [Interruption and recovery](#interruption-and-recovery));
nothing stops a `poll` or another tool from writing the same state file, so
callers still coordinate those.

### WEB17 handoff

| HANDOFF-1 field | Recorded value |
| --- | --- |
| Producer and consumer | `tokenscope-scan:S11` → `tokenscope-web:WEB17` |
| Scan base | `8f1b964` |
| Interface | Monitor events version 1 (`MONITOR_VERSION`), beside unchanged SCAN-V1 reports |
| Changed semantics | New subscription, history and event types; `AccountSource::get_finalized_accounts` with a failing default. Existing report fields and comparisons are unchanged. |
| Approved sample | [events.json](../fixtures/monitoring/events.json), SHA-256 `d4eb4ba924c6acecc6e6821c599326958866a4f3e4fea987488bacd05af1d4b0`, synthetic |
| Consumer duties | Track the last `sequence` seen. Show `unverifiable` as unknown, never as unchanged. Offer retests only for a person to approve. |
| Limits | Local library only. No scheduler, hosted service, user accounts or customer activation. Web owns user subscriptions and the receiving side of delivery. (This is the handoff as recorded at the Scan base above; loopback delivery to a receiver was added afterwards and is described under [Monitor event delivery](#monitor-event-delivery).) Live collection was sampled once on public devnet (read-only, 2026-12-17): recorded slots stayed within an independent finalized-slot bracket, an unchanged program stayed `current`, and an unreachable source gave one `unverifiable` event and left freshness `unknown`. No live change, lagging-node, rate-limit or mainnet case was exercised. |
| Compatibility and rollback | Additive for reports. Monitor state saved by a later revision is not readable by this one; see [Rollback and monitor state compatibility](#rollback-and-monitor-state-compatibility). Keep state files; do not delete them. |
| Reviewer | Pending |

## Rollback and monitor state compatibility

Keep every state file. Deleting one discards the baseline, the recorded gaps
and the history that consumers have been told about, so delete only when a
person has decided that history is no longer needed and a copy exists.

- **Direction of compatibility.** A revision from `ada0347` onward loads state
  files written by earlier S11 revisions and fills `next_event` from the
  history. It always writes `next_event` and `delivered`, so earlier revisions
  refuse every file it saves, even one with no deliveries, as malformed. An
  earlier revision still reads a file only if no later revision has saved it.
- **Before upgrading,** copy each state file and keep the copy with the revision
  that wrote it. The copy is the only way back to a file the earlier code can
  read.
- **To roll back the code,** revert the revision and leave the newer state file
  where it is, unmodified. Restore the pre-upgrade copy only if the earlier
  code must keep monitoring. Events recorded after the upgrade exist only in
  the newer file, so keep it for review.
- **Sequence numbers can repeat after a restore.** An earlier copy may reuse a
  `(subscription, sequence)` that a consumer already received from the newer
  file for a different event. If any event was delivered after the upgrade,
  reset those consumers' cursors for that state, or discard their imports for
  it, before resuming, using `rewind_consumer` where the history allows it. Do
  not rely on `(subscription, sequence)` to de-duplicate across a restore;
  use `MonitorEvent::idempotency_key`.
- **Copies made by `save`.** Saving over an older-layout file leaves a
  `.pre-migration-N` copy and over an unreadable file an `.unreadable-N` copy.
  Keep them with the rest of the backups.
- **Trust state** is a new file with its own version. Rolling back removes the
  code that reads it; keep the file.
- **Framework pin.** Restore the previous pin and the Scan lock together. This
  is independent of monitor state.
- **SCAN-V1 reports** and the monitor events sample are unchanged by any of
  these revisions, so saved reports need no migration.

The [S10 and S11 review checklist](review-s10-s11.md) lists what an independent
reviewer should confirm.

## Interpreting AutoScan results

Read `ran` and `note` with the recorded `profiles`, `witness_paths`, `happy_path`, `not_reached` and `not_reached_reasons`. Coverage depends on the supported IDL or recognized layout, reachable instructions, account setup and available mints. Each check names one instruction and fee mint. The existing comparison uses a plain path and a 2% transfer-fee configuration.

| Check outcome | Interpretation | Eligible for a score |
| --- | --- | --- |
| `ok` | At least one amount was compared on this path, with no new mismatch finding. | Yes |
| `mismatch` | Observed accounting differed under the fee configuration. | Yes |
| `reverted` | The producer recorded a failure in the fee configuration. Read the associated finding when present. | Yes |
| `rejected` | A program error was classified as refusal of the fee mint. The corresponding note is informational. | No |
| `prefix-reverted` | An earlier step failed. The target instruction's fee result is inconclusive. | No |
| `not-compared` | The fee replay succeeded, but no amount could be compared. Accounting under the fee is unestablished. | No |

`AutoscanReport::explain` derives a reading of a saved report without changing
it or adding a wire field. It lists each check with its eligibility and
meaning, and it names the instructions that were compared, excluded (replays
exist but none is eligible), not reached with plain mints (with the last revert
reason) or reached without a fee replay. A null score gets one of three
reasons: the checks did not run, they recorded no fee replay, or every replay
was excluded. A stored score that no recorded check supports is shown as saved
and flagged `supported_by_checks: false`. An outcome the reader does not
recognize is never eligible. `render_text` adds `coverage` lines after the
existing score line only when the score is null or something is excluded, not
reached or without a fee replay; a fully covered, scored report prints as
before. `SourceBinaryGap::explain`, `ReportFreshness::explain` and
`MonitorEvent::explain` give the same plain wording for build and monitoring
outcomes, and none of them treats unknown or unavailable as unchanged.

The producer emits a numeric `score` only with at least one eligible check. It starts at 100 and subtracts 25 per error finding and 10 per warning finding, flooring at zero. Informational notes carry no deduction. A skipped report and a completed report containing only ineligible outcomes both have a null score. Preserve the check strings, reasons and findings in either case. A legacy omission leaves scoring evidence unavailable. A score of 100 describes only the recorded fee comparisons. Other instructions, extensions, configurations and issuer policies require their own evidence.

### SC02 comparison eligibility correction

Through Scan `258fa46487c68e9142856b6c29874eddecff7f1a`, some replays were
recorded with a score-eligible outcome, or with the wrong outcome:

| Defect | Reproduction with local inputs |
| --- | --- |
| A successful fee replay was `ok` when no recorded amount was compared. | Run the Framework Anchor `escrow.so` with its IDL after removing `accounts`. Four replays report `ok`. |
| The built-in escrow layout reported `ok` for `init`, which compares no amount, and for a `deposit` whose plain run shows no matching vault and record amounts. | Run `demo_escrow_corrected.so`: `init` reports `ok`. A constructed observation with no value flows reports `deposit` as `ok`. |
| The built-in layout reported a program's own refusal as `reverted` with a warning. | Construct a `deposit` fee observation that fails inside the program with `Custom(6000)`. |
| The built-in layout recorded a reverted `init` without a finding, so the report could score 100. | Construct an `init` fee observation that fails. |

The producer now records `ok` only after comparing an amount and otherwise
records `not-compared`. Both paths classify a failed fee replay the same way.
A program's own refusal is recognized from its custom error code, 6000 or
higher. Other codes remain `reverted`.

The wire shape is unchanged. `outcome` gains the `not-compared` value, which
consumers must treat as ineligible. A report with no eligible check now has a
null score where it could previously show 100. Saved reports keep their
original outcomes. A saved `ok` produced at or before the revision above does
not by itself show that an amount was compared. Sample set 1 is unchanged.

## Local build and release evidence

The Rust evidence API works alongside a saved SCAN-V1 report. A digest from
`ProgramProfile` records observed bytes. `build_evidence` returns
`observed_digest` when no attestation was supplied, or `unavailable` when the
report has no usable digest. A `verified_attestation` requires an independently
authenticated claim and a matching cluster, address and normalized binary
digest. The caller must trust the saved observation as well as the claim.

`verify_release_evidence` accepts an independently trusted SHA-256 of the exact
release attestation JSON bytes. Version 1 binds a release identifier, source
repository and full Git revision, build runtime, configuration digest and
program identity to a dependency manifest digest. Dependency manifest version 1
records the exact Cargo.lock digest and the publisher's declared Framework
revision. Verification binds the local manifest, lockfile and configuration
bytes to their digests. Use the SCAN-V1 trailing-zero convention for the program
digest and full file bytes for all other digests.

Release verification also reads the lockfile. `framework_lock` returns the one
full commit that every `tokenscope-*` package with a source resolves to, and
`verify_framework_revision` rejects a declared revision that differs. It fails
when the lockfile has no Framework package, resolves one from another source,
leaves one unpinned or resolves them to different commits. The parse is
textual and reads only `name` and `source` lines. `verify_release_evidence`
applies this check after the lockfile digest, so a declaration that the
lockfile does not support is an error. This tightens the earlier API, which
checked only the lockfile digest.

`compare_source_to_binary` compares a rebuilt binary with the digest a saved
report observed. The caller rebuilds from the attested source revision and
build configuration; Scan performs no build. Padding is normalized as in
SCAN-V1.

| Outcome | Meaning |
| --- | --- |
| `match` | A verified attestation names the report's target and digest, and the rebuilt binary has the same digest. |
| `mismatch` | The rebuilt binary has a different digest. Both digests are returned. |
| `unverifiable` | A `reason` names what was missing or rejected: `no_observed_binary`, `no_attestation`, `invalid_attestation`, `attestation_subject_differs`, `no_rebuilt_binary` or `empty_rebuilt_binary`. Never read this as a match. When the target matches, `attestation_subject_differs` can mean the deployed code changed after the attestation. |

`verify_signed_release_evidence` authenticates the attestation with an Ed25519
signature instead of a pin. The caller supplies a `TrustedPublisher` key, in
base58, from an authenticated owner channel. The signed message is
`RELEASE_SIGNATURE_DOMAIN` followed by the exact attestation bytes. The digest
of those signed bytes then anchors the same checks as `verify_release_evidence`.
A valid signature shows only that the holder of the trusted key signed those
bytes. Scan does not decide whose key it is. Verification uses `ring`, which
the HTTP client already includes.

### Verification evidence export

`export_verification_evidence` runs every release check on caller-supplied
bytes and records each decision instead of stopping at the first problem. The
result is `VerificationEvidence` version 1 (`EVIDENCE_VERSION`), a JSON record
built from the existing S10 structures: the attested `BuildAttestation`, the
declared `DependencyManifest`, the Framework commit the lockfile actually
resolves and the `SourceBinaryComparison`. It also carries the SHA-256 of every
supplied artifact, the program address, cluster and observed digest, the
authentication method, its limitations and reproduction steps. It contains no
secrets and no file paths, and the same inputs give the same bytes.
`sha256()` cites a record. `from_json` refuses unknown fields and other versions.

Decisions, in a fixed order: `attestation_authentication`, `release_lifecycle`,
`attestation_format`, `dependency_manifest_digest`, `lockfile_digest`,
`build_configuration_digest`, `framework_revision`, `build_subject` and
`source_to_binary`. Each is `pass`, `fail` or `unverifiable`. The verdict is
`failed` if any decision failed, `verified` only if every decision passed, and
`unverifiable` otherwise. The caller chooses how the attestation is
authenticated: `Signature` (a trusted key, a time and a signature), `Pin` (a
SHA-256 obtained elsewhere) or `None`. A pin or no authentication leaves
`release_lifecycle` unverifiable, because neither supplies a signer, a clock or
revocation data, so such a record cannot reach `verified`. A signature that
verifies but whose release is expired, revoked or superseded passes
`attestation_authentication` and fails `release_lifecycle`. A revoked key, an
unlisted signer or empty trust fails authentication and leaves the lifecycle
unverifiable.

The limitations in every record say that a valid signature shows only that the
holder of the trusted key signed those bytes, that Scan built nothing, that the
report, trust and clock are the caller's to authenticate, and that evidence
made with synthetic or test keys must not be presented as verification of a
real publisher. The reproduction steps are derived from the attestation:
obtain the source at the attested revision, use the recorded build runtime and
configuration, build with the recorded lockfile, remove trailing zero bytes,
hash the result and compare it with the deployed digest. Scan runs none of
them. The tests use synthetic keys only.

### Publisher key lifecycle

`verify_release_lifecycle` verifies a signed release at a time the caller
supplies, in Unix seconds, against a `PublisherTrust` the caller builds from an
authenticated owner channel. Scan reads no clock and fetches nothing, so the
caller rebuilds the trust when the channel publishes a change.

- **Attestation version 2** adds `issued_at` and `expires_at`. Version 1 has
  neither, and version 2 requires both with `issued_at` before `expires_at`.
  Version 1 still verifies through the earlier functions and fails here with
  `NoValidityWindow`.
- **Rotation.** Each key has a `not_before` and an optional `not_after`. A
  release is accepted only when its `issued_at` falls in its signing key's
  period. A retired key cannot issue later releases, and a new key cannot
  reach back before its start. Releases a retired key issued in its period stay
  valid until they expire.
- **Revocation of a key** rejects every release it signed, whatever dates they
  claim, because a signer writes its own dates. Revoking a key that was never
  listed also rejects it.
- **Revocation and supersession of a release** name the SHA-256 of the exact
  attestation bytes. A superseded release reports its successor's identifier.
- **Order of checks:** signature, key revocation, local evidence, validity window
  present, key period, release revocation, supersession, not yet valid, expired. A
  forged or mismatched release is therefore never reported as merely expired.

`PublisherTrust` is strict about its records. `add_key` refuses an empty
period and a period that overlaps another period of the same key. Different
keys may overlap, which is how a rotation hands over. A period includes its
`not_before` and excludes its `not_after`. Digests must be 64 lowercase
hexadecimal characters, and a successor identifier must be non-empty text of at
most 128 characters. Recording the same revocation or supersession twice
changes nothing; two different successors for one release are refused.
`revoke_key` is kept in its own list, so it applies to a key added afterwards
and to a key never listed. `verify_release_lifecycle` returns `NoTrustEvidence`
for empty trust, and a signature from an unlisted key is `Signature`; missing
evidence never passes. A trust that names a release as its own successor is
`InconsistentTrust`.

`PublisherTrust::to_json` and `from_json` save and load trust as version 1
(`TRUST_VERSION`) with a stable order. Loading refuses unknown fields, another
version, duplicates, conflicts and any record `add_key` or the other setters
refuse, and it returns no partial trust. Version 1 and version 2 attestations
do not mix: a version 1 claim with a window and a version 2 claim without one
are both invalid.

**Residual risk: backdating by a retired key.** A key whose period has ended
but which was not revoked can still sign a release that claims an `issued_at`
inside its old period. Scan cannot see when a signature was made, so such a
release passes the period check until it expires. Revoke any retired key that
may have been exposed, keep `expires_at` short, and rebuild trust from the
owner channel when a key is retired. Revocation of a key rejects every release
it signed, whatever dates they claim.

Expiry and supersession rest on `issued_at`, `expires_at` and the caller's
clock and trust data. Rotation does not protect against a retired key that was
never revoked and issues a backdated release; revoke a key that is suspected.
The tests use synthetic keys only.

### Evidence status

The checked-in regressions use synthetic release claims, lockfile bytes and
test keys derived from fixed seeds. Nothing here verifies a real publisher.
These items still need external evidence before any claim about a real
program or publisher:

- A publisher's real Ed25519 key, delivered through an authenticated owner
  channel, and a release signed with it.
- A reproducible build of the real source at the attested revision, run in the
  recorded toolchain, with the rebuilt binary compared to the deployed one.
- The publisher's real attestation, dependency manifest, lockfile and build
  configuration for that release.
- Release publication, key rotation and revocation, which this API does not
  handle, and product adoption.

Workspace composition still verifies its own dependency pins. The local API
performs no build or external lookup. SCAN-V1 reports and their comparisons are
unchanged.

## SCAN-V1 sample set 1

The [manifest](../fixtures/responses/manifest.json) identifies the scanner source revision, schema, expected meaning and SHA-256 of each complete JSON file, including its final newline. The samples are bare ScanReport payloads. Master owns the HTTP envelope.

| Sample | Expected interpretation |
| --- | --- |
| [Profile](../fixtures/responses/profile.json) | A profile-only mock returned padded bytes and no IDL account. Loading was skipped. |
| [Unknown](../fixtures/responses/unknown.json) | The mock RPC timed out. Presence remains unknown. |
| [Unscored](../fixtures/responses/unscored.json) | Constructed consumer example with a synthetic IDL, load result and fee records. A rejected check has an informational finding. A prefix failure leaves the later check inconclusive. Both preserve a null score. |

All addresses and cluster labels describe local mock inputs. The unscored example borrows static bytes from the pinned Framework forwarder fixture. Its comparison records illustrate the wire contract and supply no behavioral evidence about that fixture.

## Declaration identity handoff

| HANDOFF-1 field | Recorded value |
| --- | --- |
| Planning revision | `TS-R2-7CB93BB6-P01` |
| Producer and consumer | `tokenscope-framework` PR #31 → `tokenscope-scan:X28` |
| Scan base | `ca429554cfc4ffd270457cdb3877fe0850f3baea` |
| Previous Framework revision | `df4d6e09471a72a64b0621bd55d1bf4a126cff58` |
| Selected Framework revision | `2f14789c5fb161cd155032805d57f07c7d0a1b3b` |
| Scan `Cargo.lock` SHA-256 | `7111343a67b0a4ced7b71ed2cb7fdda1bc48afa54eadf0b8ac824086e78f3ebc` |
| Interface versions | Declaration identity v1 over PROFILE-1, PROPERTY-1 and ARTIFACT-1, alongside SCAN-V1 |
| Reviewed sample manifest SHA-256 | `b42d7ec9218f7725d3098a4d8ed284514f939a5b5a54e546f4c21e74bfd24f9d` |
| Downstream handoff | PROFILE-1 to `tokenscope:S07` and `tokenscope-web:WEB11`. COMPOSE-1 pin and lock digest to `tokenscope:O21`. |
| Verification | [Framework CI at the selected revision](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49743777394). Scan CI and reviewer disposition are tracked on the Scan compatibility PR. |

`compatibility_report` checks the issuer policy against the saved declaration's
fields. `IssuerPolicyProfile::bind` produces an in-memory declaration with no
exact-byte identity. Scan retains the original declaration bytes for digest
verification and sends the parsed declaration, reviewed saved campaign,
independently observed context and explicit assessment time to Framework.
Target, program, ELF, runtime and lock matches are context observations.
SCAN-V1 metadata, AutoScan scores and generic or batch controls supply no
declaration-bound campaign evidence. [Framework HANDOFF-1 for Scan](https://github.com/Zerovant-Labs/tokenscope-framework/blob/2f14789c5fb161cd155032805d57f07c7d0a1b3b/docs/specifications/declaration-identity.md#handoff-1-consumer-amendments)

Use `assessment` for the result against the supplied declaration. The catalog
describes recorded claims and preserves original outcomes. A catalog run can
record `bound` for the original declaration while the result for edited bytes
is inconclusive. A known program or lock mismatch yields `identity_mismatched`.
Missing recorded program or lock identity yields `identity_unestablished`.
Historical ledgers omit both declaration fields and remain readable. They supply
unavailable evidence when assessed against a saved declaration. The tests
reuse Framework's [reviewed synthetic samples](https://github.com/Zerovant-Labs/tokenscope-framework/blob/2f14789c5fb161cd155032805d57f07c7d0a1b3b/fixtures/declaration-identity/SHA256SUMS)
to verify these cases through Scan's X28 entry point.

For rollback, restore the previous Framework pin and Scan lock together. Use
the previous reader for historical interpretation of the original artifacts.
Declaration-bound acceptance requires the selected Framework assessment.

## Framework revision 6dcf21d alignment

This earlier alignment pinned Framework
[`6dcf21d8519d61b6332b042e829e4dee23c4a984`](https://github.com/Zerovant-Labs/tokenscope-framework/commit/6dcf21d8519d61b6332b042e829e4dee23c4a984),
previously `719fa6d2c9833cafa20599239832b84eb4751bc5`. The upstream change is
confined to `tokenscope-report`, which Scan's lockfile does not include. The
Scan `Cargo.lock` SHA-256 is
`e4d83d65adf65913b7272d988eae62b93a1ddb7b42368f7d78cbc12e04636f8c`.
The lock update moves the three Framework sources and one existing
`windows-sys` dependency edge from 0.61.2 to 0.52.0. It adds no package
version.

A post-merge review of Scan `377ccddf7066dc06dd026e998f65db558dc1b838` used
cargo-audit 0.23.0 and RustSec snapshot
`6ec1da012ca7d3ca50dbd106194d42cbf6d84f3b`. It exited 1 with the same two
vulnerability records and four unmaintained packages listed under
[Scan dependency advisory review](#scan-dependency-advisory-review). This
update applied no exceptions.

For rollback, restore the previous Framework pin and Scan lock together.

## Framework revision 50425c1 alignment

| HANDOFF-1 field | Recorded value |
| --- | --- |
| Planning revision | `TS-R2-7CB93BB6-P01` |
| Producer and consumer | `tokenscope-framework` PR #34 → `tokenscope-scan` |
| Scan base | `4ed2471a6a4afc4a9c4f8359e54267b82df727cb` |
| Previous Framework revision | `6dcf21d8519d61b6332b042e829e4dee23c4a984` |
| Selected Framework revision | `50425c1d1cfd5f2bbed8545c1249974d32f16942` |
| Scan `Cargo.lock` SHA-256 | `f08731d36dfeb6d56784d07efdb5fcab602769ba9007b54c01883b2fbb45f302` |
| Interface versions | SCAN-V1 and declaration identity v1, unchanged |
| Changed semantics | None in Scan. The upstream change is confined to `tokenscope-report`, which Scan's lockfile does not include. |
| Reviewed sample manifest SHA-256 | `b42d7ec9218f7725d3098a4d8ed284514f939a5b5a54e546f4c21e74bfd24f9d` |
| Framework verification | [Hosted main checks](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49870117949) |
| Advisory review | cargo-audit 0.23.0, RustSec `6ec1da012ca7d3ca50dbd106194d42cbf6d84f3b`: exit 1, the same two vulnerability records and four unmaintained packages listed below. No exceptions applied. |
| Limits | Scan's own text renderer is unchanged by this alignment. |
| Rollback | Restore the previous Framework pin and Scan lock together. |

## Framework revision c263de2 alignment

| HANDOFF-1 field | Recorded value |
| --- | --- |
| Producer and consumer | `tokenscope-framework` PRs #38 and #39 → `tokenscope-scan` |
| Scan base | `e1f3606511857ab740e94c6892b50adba7cc9946` |
| Previous Framework revision | `50425c1d1cfd5f2bbed8545c1249974d32f16942` |
| Selected Framework revision | `c263de2231d70c2d06ce0b5377e0b88d6203db20` |
| Scan `Cargo.lock` SHA-256 | `9f62e1f2b724948d862584517d152d8a38a92fc96b83c0b0995b83b1d5d8f71c` |
| Interface versions | SCAN-V1 and declaration identity v1, unchanged |
| Changed semantics | None in Scan. The upstream code changes are in `tokenscope-invariants`, which Scan's lockfile does not include. SC02 comparison eligibility and scoring are unchanged. |
| Dependency comparison | The lockfile differs only in the three Framework source revisions. |
| Reviewed sample manifest SHA-256 | `b42d7ec9218f7725d3098a4d8ed284514f939a5b5a54e546f4c21e74bfd24f9d` |
| Framework verification | [Hosted main checks](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/50027837039) |
| Advisory review | cargo-audit 0.23.0, RustSec `34c4348eb368207fb6b5322181ae126a39881ce6`: exit 1, the same two vulnerability records and four unmaintained packages listed below. No exceptions applied. |
| Rollback | Restore the previous Framework pin and Scan lock together. |

## Framework revision 8566c88 alignment

| HANDOFF-1 field | Recorded value |
| --- | --- |
| Producer and consumer | `tokenscope-framework` PRs #44 and #45 → `tokenscope-scan` |
| Scan base | `0ec9e29803530f2c95a854c9d59ce97ad6ffaff6` |
| Previous Framework revision | `e87f33ed5a16cedddb473bb0630ea2d532cf4bb0` |
| Selected Framework revision | `8566c88670be339bf5f238c82002903bd6f90a5f` |
| Scan `Cargo.lock` SHA-256 | `bbb62d78e282b8467a654bf37a530c8c7cb4c031e7dc9da84f3edc002bb42d8e` |
| Interface versions | SCAN-V1, declaration identity v1 and monitor events v1, unchanged |
| Changed semantics | None in Scan. Framework reports an empty source diff for `tokenscope-adapter`, `tokenscope-executor` and `tokenscope-model` between the two revisions. |
| Dependency comparison | The lockfile differs only in the three Framework source revisions. Each Framework crate appears once, from one source. |
| Framework verification | Framework CI run 50230965775 on #45 (gate, classify, audit, framework) and push run 50232138008 on main, as reported by the Framework worker; the main push run was confirmed complete and successful. |
| Fixtures | Framework's `fixtures/SHA256SUMS` now lists 11 ELFs. The additions are test-only faulty escrows that are not registered targets. The six production hashes are unchanged. Scan CI rebuilds and verifies the pinned fixtures. |
| Rollback | Restore the previous Framework pin and Scan lock together. This does not touch monitor state; see [Rollback and monitor state compatibility](#rollback-and-monitor-state-compatibility). |

## Framework revision e38ccc2 alignment

| HANDOFF-1 field | Recorded value |
| --- | --- |
| Producer and consumer | `tokenscope-framework` PR #46 → `tokenscope-scan` |
| Scan base | `3177a872384797c5e104816f773c2cefce5080a2` |
| Previous Framework revision | `8566c88670be339bf5f238c82002903bd6f90a5f` |
| Selected Framework revision | `e38ccc28c20ba9753cbc331b6188c43c307a4f5b` |
| Scan `Cargo.lock` SHA-256 | `934556e3bb7edfbdf764d2887c22276b20eed0d452e67ecb2dbeda0fcd052329` |
| Interface versions | SCAN-V1, declaration identity v1, monitor events v1 and verification evidence v1, unchanged |
| Changed semantics | None in Scan. Between the two revisions `tokenscope-adapter` and `tokenscope-executor` are unchanged. `tokenscope-model` gains additions only: a generic economic-model declaration module and position diagnostics (no deleted lines, no manifest change). Scan uses none of them. Customer-specific economic assurance stays blocked until a customer model is supplied. |
| Dependency comparison | The lockfile differs only in the three Framework source revisions. Each Framework crate appears once, from one source. |
| Framework verification | Framework main at `e38ccc2` completed its CI successfully (checked by Scan); the Framework worker reported audit, classify, framework and gate passing on PR #46. Scan CI rebuilds and verifies the pinned fixtures. |
| Rollback | Restore the previous Framework pin and Scan lock together. This does not touch monitor state; see [Rollback and monitor state compatibility](#rollback-and-monitor-state-compatibility). |

## Scan dependency advisory review

Scan reviews its standalone `Cargo.lock` on lockfile changes and before release handoff. Use a fresh [RustSec advisory snapshot](https://github.com/RustSec/advisory-db) and record its commit, the Scan commit, the lockfile SHA-256 and the [cargo-audit](https://github.com/RustSec/rustsec/blob/main/cargo-audit/README.md) version. Save the full result for review, including warnings and the exit status.

```sh
git -C "$advisory_db" rev-parse HEAD
shasum -a 256 Cargo.lock
cargo audit --version
cargo audit --file Cargo.lock --db "$advisory_db" --no-fetch --json
```

Use `cargo tree --locked -i package@version` to attribute each applicable advisory to its Scan dependency path. Record affected versions, available fixes, reachability evidence or uncertainty, the remediation owner and any proposed review date. Keep unresolved items visible in the COMPOSE-1 handoff to Master O21. An exception requires Scan-specific justification and owner approval with an expiry. The RustSec check covers the supported advisory database and locked registry packages. Review the pinned Framework Git source and composed product dependencies through their respective owners.

The initial review used cargo-audit 0.23.0, RustSec snapshot
`e38d1f9528843c0beafa140dfd9f646e74728dec` and Scan lock SHA-256
`7cc1201725f16a12d683a8d7038267987fc089bbcfefeea60883f50db3c6a124`.
The unfiltered lockfile check exited 1 with two vulnerability records and four
unmaintained packages. No exceptions were applied.

| Advisory | Locked package and observed dependency path | Residual review |
| --- | --- | --- |
| [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) | `crypto-bigint 0.5.5` via `elliptic-curve`, `k256` and Solana signature recovery | Fixed in 0.7.6 or later. Timing exposure depends on operations and target CPU. Scan reachability remains unverified. |
| [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) | `curve25519-dalek 4.1.3` via `solana-address` and `solana-curve25519` | Fixed in 5.1.0 or later. Advisory scope is the x86-64 AVX-512 backend. Release backend and affected operation reachability remain unverified. |
| RUSTSEC-2025-0141, RUSTSEC-2024-0388, RUSTSEC-2025-0161, RUSTSEC-2024-0436 | `bincode 1.3.3`, `derivative 2.2.0`, `libsecp256k1 0.7.2`, `paste 1.0.15` in the locked runtime and build graph | Track maintenance status and supported replacements with the dependency owners. |

Scan owns follow-up review of compatible upgrades. Master O21 receives the
residual risks for composition and release review. The transitive version
upgrades require a separate reviewed dependency change.

## Pilot assessment profile

`tokenscope_scan::pilot` (`pilot-v1`) turns an intake scope and one saved
`ScanReport` into a fixed-layout report. It runs nothing, uses no network and
adds no check. Each extension and property in the scope maps to an existing
Scan case or is listed as `UNASSESSED` with a reason.

| Scope item | Scan case | Otherwise |
| --- | --- | --- |
| Pinned program digest, property `digest-match` | `program-profile-digest` | unassessed if no digest or no profile |
| Extension `TransferFeeConfig`, property `fee-accounting` | `autoscan-fee-comparison` (fee replays only) | unassessed, or inconclusive when no replay supports a comparison |
| Property `upgrade-authority-reported` | `program-profile-upgrade` | unassessed if no profile |
| `ConfidentialTransfer*` extensions | none | unassessed: amounts are not covered |
| Any other extension or property | none | unassessed |

Sections are fixed: scope and pinned digest, assessed and not assessed,
findings with evidence pointers into the saved report, limits restated from
Framework's `docs/pilot-claims.md`, and retest status from the pinned digests.
The report prints no score and no coverage percentage. Lists are sorted and
deduplicated, there is no clock, and the same inputs give identical bytes.
The synthetic fixture and its expected output are in `fixtures/pilot`; set
`PILOT_UPDATE_GOLDEN` when running `tests/pilot.rs` to regenerate `report.md`
after a reviewed change.

### Pilot command

`tokenscope-scan-pilot [--fixture | --scope FILE --scan FILE] [--format json|text] [--out DIR]`
runs the profile on local files, with no network. It refuses any saved scan whose
`summary` does not start with `SYNTHETIC` (exit 3); usage and unreadable input exit 2.
`--out DIR` writes `pilot-report.json` and `pilot-report.md`. The JSON document is
`{"schema": "tokenscope-scan.pilot-report.v1", "report": {...}, "rendered": "..."}`, where
`rendered` is exactly the text layout above and `report` carries `profile`, `scope`,
`scan_matches_scope`, `scan_report_sha256`, `observed_program_sha256`, `items`
(`kind`, `name`, `disposition` of `assessed`, `inconclusive` or `unassessed`, `case`, `detail`),
`findings` (`rule_id`, `severity`, `instruction`, `title`, `message`, `evidence`) and `retest`
(`no_prior_assessment`, `digest_unchanged`, `digest_changed`, `unknown`).

## Program lifecycle analysis

`tokenscope-scan-lifecycle history --history FILE [--assessed-slot N] [--format json|text]`
analyzes a saved, synthetic-only upgrade history (`{"synthetic": true, "observations": [...]}`,
the existing `ProgramObservation` records in increasing slot order). Per consecutive pair it
reports `digest_changed`, `authority_changed` (`transferred`, `renounced`, `granted`),
`configuration_changed`, `loader_changed` and `redeployed` (a new deployment slot with no digest
change), and lists fields it could not compare as `indeterminate`, never as unchanged. With
`--assessed-slot` it reports whether an assessment made on that observation is `current`,
`unknown` or `stale`, the changes that invalidate it and the age in slots. A stale assessment
stays stale if a later observation shows the earlier values again. No clock is read.
`tokenscope-scan-lifecycle compare --earlier FILE --later FILE` compares two
`tokenscope-scan.pilot-report.v1` documents of one program: digest changed, unchanged or unknown,
items whose disposition or presence moved, findings added and removed. Movement is not read as
improvement. Exit 3 refuses a history not marked synthetic or two reports of different programs.
Document schema: `tokenscope-scan.lifecycle-report.v1`. Fixtures: `fixtures/lifecycle`.

## Report authenticity

`tokenscope-scan.signed-report.v1` wraps any saved report document, leaving it unchanged inside:

```json
{"schema": "tokenscope-scan.signed-report.v1",
 "payload": { "...the original report document...": null },
 "provenance": {"version": 1, "producer": "tokenscope-scan", "producer_version": "0.1.0",
                "payload_schema": "tokenscope-scan.pilot-report.v1",
                "payload_sha256": "hex of SHA-256 over the canonical payload",
                "algorithm": "ed25519", "key_id": "synthetic-publisher-2026a", "signed_at": 1500},
 "signature": "128 hex characters"}
```

The signature is Ed25519 (`ring`, already a dependency) over the canonical JSON of the envelope
without `signature`: object keys sorted, no whitespace, UTF-8, integers only (a document with a
non-integer number cannot be signed). Keys, public keys and signatures are lowercase hex.
Key ids resolve through a signers file (`tokenscope-scan.signers.v1`: `key_id`, `signer`,
`public_key`, `not_before`, `not_after`, `revoked_at`). Rotation is a new key starting where the
old one ends. A revoked key rejects every report it signed whatever the dates, because a signer
can claim any time. A report signed by a rotated-out key still verifies for its own period.
Verification takes `now` and never reads a clock; `signed_at` after `now` is rejected.

Every report document carries `authentication`: `unauthenticated` (nothing signed),
`authenticated` (`key_id`, `signer`, `signed_at`) or `rejected` with a reason: `malformed_envelope`,
`unsupported_version`, `unsupported_algorithm`, `unknown_key`, `revoked_key`, `outside_key_period`,
`payload_digest_mismatch`, `bad_signature`. The pilot report v1 and lifecycle documents add an
`authentication` field (always `unauthenticated` when unsigned); readers that ignore unknown
fields are unaffected and `SavedPilotReport` reads documents with or without it. A valid
signature shows only that the holder of a listed key signed these bytes, not that the key belongs
to a real publisher and not that the report is right.

`tokenscope-scan-evidence sign|verify|public-key`: `verify` exits 0 authenticated, 4
unauthenticated, 5 rejected, 2 usage. Seed files must start with a `SYNTHETIC` line and signers
files must set `"synthetic": true`; anything else is refused. Fixtures with synthetic identities
only: `fixtures/provenance`. The existing release-signature checks (`verify_signed_release_evidence`,
`PublisherTrust`) are untouched.

## Compatibility analysis of a synthetic protocol

`tokenscope-scan-compat [--fixture | --scope FILE] [--format json|text]` (module `compat`, schema
`tokenscope-scan.compat-report.v1`) analyzes one synthetic scope and refuses anything not marked
synthetic (exit 3). It reuses the IDL decoding and the Framework inventory; it adds structure and
runs nothing.

* **Account resolution.** Per instruction account: `fixed`, `derived_from_constants`,
  `derived_given` (needs `account:` or `arg:` inputs) or `dynamic` (caller-chosen). Dynamic and
  input-dependent accounts are listed under `unassessed`.
* **Synthetic wallets.** A dynamic signer needs a binding to a listed, synthetic, authorized wallet:
  `authorized`, `refused` (unlisted or not authorized) or `unassessed` (no binding).
* **Custody and vaults.** Declared authority kind and the mint powers that follow from the
  extension set (permanent delegate, pausable, freeze, confidential amounts). Marked declared,
  not observed.
* **Policy screen.** Required and prohibited extensions per mint set: `conforms`, `violates` or
  `unassessed` for extensions outside the Framework inventory. The Framework-scoped PROFILE-1
  flow (`compatibility_report`) is unchanged; this screen precedes it.
* **Extension interactions.** `prohibited`, `inconclusive`, `initialization_accepted` (pairs
  initialized on the pinned runtime; behavior across them not shown), `unsupported`, `untested`
  or `unassessed`, restating Framework's X25 inventory and X26 matrix for the pinned ELF only.
  Sets labeled `positive` or `negative` are controls: the report says `matched` or `MISMATCH`
  and a mismatch is listed under `unassessed` so a stale rule table cannot pass quietly.

No score and no coverage percentage. Fixtures: `fixtures/compat`.

## Monitor event delivery

Event schema `tokenscope-scan.monitor-event.v1` (module `delivery`). The existing monitor state,
cursors and `Monitor::deliver` are unchanged; delivery to a receiver is added on top.

```json
{"schema": "tokenscope-scan.monitor-event.v1", "delivery_id": "sub-1:2",
 "content_sha256": "hex", "event": { "...MonitorEvent..." : null },
 "explanation": "...", "retest_requires_human_approval": true,
 "authentication": {"sender": "...", "observation_source": "unauthenticated: ..."}}
```

* **Transport.** HTTP POST. Plaintext `http` goes only to a loopback host (`127.0.0.1`, `localhost`
  or `[::1]`; every resolved address must be loopback), for local development. Any other receiver
  must use `https` and be allowed explicitly (`allow_non_loopback`, `--allow-remote`): the
  certificate and the hostname are always validated, against the web PKI roots plus an optional
  extra CA file given explicitly (`ca_file`, `--ca-file`, `TOKENSCOPE_SCAN_MONITOR_CA_FILE`) for a
  private receiver. There is no way to turn validation off, and `allow_non_loopback` never permits
  plaintext to a remote host: such a URL is refused before connecting. `https` to a loopback host
  is allowed. TLS is rustls with the `ring` provider; a failed handshake (untrusted certificate,
  wrong hostname, expired) stops the run as `failure.kind` `tls` with the library's reason and is
  not retried. The HMAC, acknowledgement and recovery rules below apply unchanged over TLS.
  Headers: `X-TokenScope-Signature: sha256=<hex HMAC-SHA256 of the exact body bytes>` and
  `X-TokenScope-Delivery: <delivery_id>`. The key is a shared secret file (at least 32 bytes after
  trimming). The signature authenticates the sender to the receiver. The chain observation is
  stated as unauthenticated.
* **Idempotency.** `delivery_id` = subscription id + sequence. `content_sha256` is the event's
  existing idempotency key, so a restored state that reuses an id for different content is a
  conflict, not a duplicate.
* **Acknowledgement.** The receiver answers JSON `{status, last_sequence, reason}`: 200
  `accepted` or `duplicate`; 202 `gap` (events are missing, `last_sequence` is what it holds); 409
  `conflict`; 401 bad signature; 400 malformed. A 200 counts only if `last_sequence` covers the
  event. The sender also treats 404 (no such subscription) and 429 as refusals; see
  [Sending to the Web receiver](#sending-to-the-web-receiver-post-v1monitordeliveries). A receiver that has recorded nothing accepts any first sequence.
* **Sender behavior.** Transient failures (connection, timeout, 5xx, an unusable ack) retry up to
  `max_attempts` with doubling backoff, then stop with `unavailable`; the cursor stays before the
  event. A `gap` rewinds the consumer to the receiver's last sequence and resends (bounded); if
  that history was pruned the outcome is `unrecoverable`. `conflict` and `rejected` stop without
  advancing. Outcomes: `complete`, `stopped`, `unrecoverable`.
* **Persistence.** Monitor state keeps subscriptions, history and cursors as before. The receiver
  state (`last_sequence`, seen ids and digests) is a JSON file written before acknowledging.
* **Commands.** `tokenscope-scan-monitor deliver|delivery-state|freshness|retest` and a minimal
  conformance receiver `tokenscope-scan-receiver` (loopback only). `deliver` exits 0 complete, 6
  stopped or unrecoverable, 2 for a usage error or a ledger another process holds. `freshness`
  (`tokenscope-scan.monitor-freshness.v1`) reports per subscription the report freshness, the last
  observed slot and slots since it at a caller-given finalized slot, and `never_observed`: an
  unobserved subscription is unknown, never current.
* **Retests.** `RetestLedger` (`tokenscope-scan.retest-requests.v1`) records a request per event
  that left a report stale or unknown; only a named person can approve or decline, and approval
  is recorded as `approved_not_run`. Scan never runs a retest.

### Sending to the Web receiver (`POST /v1/monitor/deliveries`)

The sender speaks the contract in `tokenscope-web` `services/customer-api/contract.md`: the body is
the envelope above, `X-TokenScope-Signature: sha256=<HMAC-SHA256 of the exact body bytes>`, and the
answer is the acknowledgement `{status, last_sequence, reason?}`. Web's refusals are handled as
follows: 401 (signature), 400 (malformed or mismatched), 404 (no such subscription registered
for this id) and 429 (too many refused deliveries) stop the run as `rejected` and are not retried;
409 is a `conflict`; 202 is a `gap` and rewinds to the receiver's last sequence; 503 (the receiver
has no secret configured), connection failures and an acknowledgement that is truncated or
malformed are retried, then `unavailable`. Acknowledgement bodies may use `Content-Length` or
chunked transfer encoding.
Register the subscription id (`sub-1` in the synthetic fixture) in Web for an engagement before
delivering; an unregistered id is answered 404.

Configuration, all local and synthetic:

| Setting | Flag | Environment variable |
|---|---|---|
| Receiver URL: loopback `http` or `https`, or a remote `https` URL with `--allow-remote` | `--url` | `TOKENSCOPE_SCAN_MONITOR_URL` |
| Extra CA certificates (PEM) to trust, for a private receiver | `--ca-file` | `TOKENSCOPE_SCAN_MONITOR_CA_FILE` |
| Shared secret file, at least 32 bytes after trimming, owner-only (`chmod 600`) | `--secret-file` | `TOKENSCOPE_SCAN_MONITOR_SECRET_FILE` |
| Consumer name (the cursor in the monitor state) | `--consumer` | none |
| Delivery state file | `--delivery-state` | none; default `<state>.<consumer>.delivery.json` |

The secret is only ever read from the file; no flag or variable carries its value, and the file path
is the only thing that can show in a process list. Web reads the same file through
`CUSTOMER_API_MONITOR_SECRET_FILE`, so both sides point at one local file or at two copies of it.
A local-only example, with the synthetic secret that ships in the repository:

```sh
cargo build -p tokenscope-scan --bins
cp fixtures/monitoring/synthetic-secret.txt /tmp/scan-monitor-secret && chmod 600 /tmp/scan-monitor-secret
cp fixtures/monitoring/state.json /tmp/scan-monitor-state.json
# Web side: CUSTOMER_API_MONITOR_SECRET_FILE=/tmp/scan-monitor-secret, listening on 127.0.0.1:PORT
TOKENSCOPE_SCAN_MONITOR_URL=http://127.0.0.1:PORT/v1/monitor/deliveries \
TOKENSCOPE_SCAN_MONITOR_SECRET_FILE=/tmp/scan-monitor-secret \
  target/debug/tokenscope-scan-monitor deliver --state /tmp/scan-monitor-state.json --consumer web-local
target/debug/tokenscope-scan-monitor delivery-state --delivery-state /tmp/scan-monitor-state.json.web-local.delivery.json
```

Use a real secret only in a deployment that is not part of this repository. Nothing here connects
beyond loopback, reads a network credential or runs a scan.

### Interruption and recovery

`deliver` delivers one event at a time and saves after each: the delivery state records the event
as in flight before any byte is sent; after the acknowledgement it records the acknowledgement,
then moves the monitor cursor and saves it. A process killed at any point leaves a state the next
run resumes from; at worst one event is sent again, the receiver answers `duplicate`, and it is
counted once.

* **Idempotent acknowledgements.** The delivery state (`tokenscope-scan.delivery-state.v1`) keys
  each acknowledgement by `delivery_id` and checks `content_sha256`. A replay (a lost cursor, a
  restore, a kill between the two saves) never raises the acknowledged count; it adds to
  `replayed_acknowledgements`. A different body under an acknowledged id is a conflict. The
  receiver side already deduplicates the same way, and a sequence it holds is never stored twice.
* **Killed runs.** An event still in flight at the start of a run means the last run died after
  starting to send. The run counts it in `interrupted_runs`, and the delivery it resends is marked
  `resent_after_interruption`. A run that stopped on a refusal (`stopped`) is not an interruption.
* **One process at a time.** An advisory lock beside the state file refuses a second sender (exit
  2). The operating system releases it when a process dies, so a killed sender never leaves a stale
  lock.
* **Provenance.** `delivery-state` (and `tokenscope_scan::product::delivery_state`) states what is
  and is not authenticated: the observation is an unauthenticated RPC read, the delivery
  authenticates only the sender to the receiver, and the local state files are unsigned. It
  contains no secret.
* **Tests.** `tests/durable_delivery.rs` runs the real `tokenscope-scan-monitor` and
  `tokenscope-scan-receiver` processes and kills them mid-delivery (the receiver's `--delay-ms`
  holds its answer after saving, so the kill lands between the receiver holding an event and the
  sender recording it).

Sample envelope: `fixtures/monitoring/event-envelope.json`; synthetic state and secret:
`fixtures/monitoring/state.json`, `synthetic-secret.txt`.

## Product entry points

`tokenscope_scan::product` takes saved inputs and returns `ProductOutput {schema, json, text}`, so
a CLI, TUI or report need not duplicate parsing or rules: `pilot_report`, `lifecycle_history`,
`lifecycle_compare` (`tokenscope-scan.assessment-comparison.v1`), `verify_signed`
(`tokenscope-scan.verification.v1`), `compat_report`, `monitor_freshness`, `retest_ledger` and `delivery_state`
(`tokenscope-scan.delivery-state.v1`, the persistent delivery state with its text and JSON
renderers).
Refusals (input not marked synthetic) and unreadable input are errors, never empty results; a
rejected or unsigned document is a `verify_signed` result. The freshness document
(`tokenscope-scan.monitor-freshness.v1`) and the delivery state carry `provenance`; so does
`DeliveryOutcome::to_json` (`tokenscope-scan.delivery-outcome.v1`), although `tokenscope-scan-monitor
deliver` still prints the bare outcome object it always has, for compatibility, and the delivery
state is where a product surface shows provenance after a run. In each: the chain observation is an
unauthenticated RPC observation, delivery authenticates only the sender to the receiver, and the
state file is unsigned.


## Product examples

Synthetic examples for a product surface to run its commands against, under `fixtures/examples`.
Each directory has a `manifest.json` (`tokenscope-scan.example-manifest.v1`) stating what every file
must produce, and `tests/product_examples.rs` runs them through the `product` entry points, so a
manifest and its files cannot drift apart. All keys, seeds, reviewers and programs are synthetic.

| Directory | Entry point | Contents |
|---|---|---|
| `signed/` | `verify_signed` | `signers.json` with an open-ended key (no `not_after`, so it verifies at any later time and `--at` can be omitted) and a revoked key. `signed-authenticated.json` is `authenticated`; `signed-tampered.json` is rejected `payload_digest_mismatch`; `signed-revoked.json` `revoked_key`; `signed-unknown-key.json` `unknown_key`; `unsigned.json` is `unauthenticated` (nothing to verify, not a rejection). A clock reading before the signature is still `outside_key_period`. |
| `monitor/` | `monitor_freshness`, `retest_ledger` | `state-four-subscriptions.json`: `sub-1` current, `sub-2` stale (program bytes changed), `sub-3` never observed (unknown, never current), `sub-4` changed metadata (upgrade authority moved). `retest-ledger.json`: `sub-2:1` approved (not run), `sub-3:2` pending, `sub-4:3` declined, each naming a real event in the state file. Read freshness at finalized slot 4100. |
| `compare/` | `lifecycle_compare` | Pilot reports from `product::pilot_report` for one program: `base` (one finding), `no-finding` and `digest-changed`. The manifest lists four pairs: a finding disappears, a finding appears, the program digest differs (digest `changed`; no item moved because the changed scope pins the new digest) and nothing changed. Movement is never read as improvement. |

`scripts/local-delivery-demo.sh` runs monitor delivery end to end on loopback with the synthetic
fixture: it starts `tokenscope-scan-receiver` on a port the operating system picks, prints
`port: N` and `url: ...` first, delivers, prints the outcome and the delivery state, and stops
only the receiver it started. The exit status is the delivery's (0 complete, 6 stopped, 2 setup
error). Set `TOKENSCOPE_SCAN_BIN_DIR` to use built binaries from another directory.

### Product operations

Each function takes explicit paths and an explicit source or secret file, reads no clock and
opens no connection the caller did not configure. Each returns `ProductOutput {schema, json,
text}`; failures are `ProductError::Input` (unreadable or malformed input, a missing state file)
or `ProductError::Refused` (a rule said no). State files are written one process at a time.

| Function | Schema | What it does |
|---|---|---|
| `send(&SendRequest)` | `tokenscope-scan.send-result.v1` | Deliver the consumer's pending events to a receiver with the durable sender; outcome, delivery state and provenance. A stopped run is a result. A receiver that is not loopback needs `https` and `allow_non_loopback`; plaintext `http` to such a host is always refused, a certificate that does not validate stops the run as `tls`, and `ca_file` adds a CA to trust. The secret comes from a file and is never printed. |
| `subscribe(state, report_json, config_accounts, &source)` | `tokenscope-scan.subscription-change.v1` | Watch the program a saved report describes; creates the state if absent. Returns the first event when the report is already out of date. |
| `poll(state, subscription, &source)` | `tokenscope-scan.poll-result.v1` | Read once, record and save what is new. `learned: false` is a result. |
| `subscriptions(state)` | `tokenscope-scan.subscriptions.v1` | List the watched programs with freshness and event counts. |
| `unsubscribe(state, id)` | `tokenscope-scan.subscription-change.v1` | Stop watching; past events stay. |
| `prune(state)` | `tokenscope-scan.prune-result.v1` | Drop events every consumer has received; nothing without consumers. |
| `delivery_status(state, ledger)` | `tokenscope-scan.delivery-status.v1` | Subscriptions with freshness, each consumer's cursor and pending count, and the delivery state when the ledger exists. |
| `sign_report(report_json, key_id, seed_file, signed_at)` | `tokenscope-scan.signed-report.v1` | Sign a saved report with a development key. The seed file must start with `SYNTHETIC` and the key id with `synthetic-`; anything else is refused. |
| `generate_dev_key(seed_file, key_id)` | `tokenscope-scan.dev-key.v1` | Create a synthetic key: an owner-only seed file (never overwritten, never printed) and the `signers_entry` to put in a signers file marked `"synthetic": true`. |
| `monitor_freshness_bytes(state_json, slot)`, `delivery_state_bytes(ledger_json)`, `subscriptions_bytes(state_json)`, `delivery_status_bytes(state_json, ledger_json: Option<&[u8]>)` | as the file variants | The read-only views on bytes already held; empty or malformed input is an error, never an empty monitor. Expected outputs on the monitor example are in `fixtures/examples/ops/`. |

`subscribe` and `poll` read only the `AccountSource` passed in. A test passes a mock; a caller with
a configured endpoint passes `rpc::HttpRpc::with_endpoint(cluster, url)`.

```rust
use std::path::Path;
use tokenscope_scan::product::{self, SendRequest};

// Sign a saved report with a development key, then send the monitor's events to a local receiver.
product::generate_dev_key(Path::new("dev.seed"), "synthetic-dev-1")?;
let signed = product::sign_report(&std::fs::read("report.json")?, "synthetic-dev-1", Path::new("dev.seed"), 1_700_000_000)?;
let request = SendRequest::new(
    Path::new("monitor.json"), Path::new("monitor.json.web.delivery.json"), "web",
    "http://127.0.0.1:8787/v1/monitor/deliveries", Path::new("secret"),
);
let sent = product::send(&request)?;          // schema tokenscope-scan.send-result.v1
println!("{}", sent.text);

// Watch a program through a source you configured, then read the change.
let rpc = tokenscope_scan::rpc::HttpRpc::with_endpoint(tokenscope_scan::id::Cluster::Devnet, "http://127.0.0.1:8899");
product::subscribe(Path::new("monitor.json"), &std::fs::read("scan.json")?, &[], &rpc)?;
let changed = product::poll(Path::new("monitor.json"), "sub-1", &rpc)?;
let status = product::delivery_status(Path::new("monitor.json"), None)?;
```

`tests/product_ops.rs` runs each of these on synthetic data with a mock chain and a loopback
receiver. `tests/tls_delivery.rs` runs a local TLS receiver with the synthetic test certificates in
`fixtures/tls` (regenerate with `fixtures/tls/generate.sh`; the keys are test-only and checked in):
acceptance with the given CA by name and address, an untrusted certificate, a hostname mismatch, a
bad CA file, and remote plaintext refused. Not possible here: signing with a production identity
(refused by design).
