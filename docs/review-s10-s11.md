# S10 and S11 independent review checklist

For a reviewer who is independent of the author and of the Web agent review. Revision under review: Scan `ada0347216af418b925fc5b8189330bd8014d939` (PR #25), on Framework `8566c88670be339bf5f238c82002903bd6f90a5f`. All evidence below is synthetic or read-only public devnet; no real publisher attestation exists. Mark each item confirmed, not confirmed or not applicable, and record the reviewer's name, date and revision in the HANDOFF-1 `Reviewer` field of [scanner.md](scanner.md).

Existing evidence: PRs #20 (S11 monitoring), #21 (devnet sample), #22 (S10), #24 (lifecycle and fault tests), #25 (trust, persistence, Framework pin). CI on #25: run 50232330905 (gate, classify, verify passed). Tests are in `crates/tokenscope-scan/tests/contract.rs`.

## S10 supply-chain and publisher trust

- [ ] **Framework revision.** `framework_lock` reads one full commit for every `tokenscope-*` package and rejects foreign, unpinned, mixed or missing sources (`framework_revision_is_checked_against_the_lockfile`). The workspace lockfile matches the manifest (`workspace_lockfile_matches_the_declared_framework_revision`). `cargo metadata --locked` shows one source per Framework crate.
- [ ] **Source to binary.** `compare_source_to_binary` returns `match`, `mismatch` or `unverifiable` with a named reason, and no input gap can yield `match` (`source_to_binary_comparison_has_three_distinct_outcomes`). Scan performs no build; confirm the caller must supply the rebuild.
- [ ] **Signature.** The signed message is the domain prefix plus the exact attestation bytes; a different key, flipped byte, short signature or missing prefix fails (`signed_release_requires_the_trusted_publisher_key`). `ring` is the only addition and was already in the build.
- [ ] **Order of checks.** Empty trust, then revoked key, then signature, then local evidence, then window, key period, release revocation, supersession, not yet valid, expired. A forged release is never reported as merely expired (`lifecycle_checks_evidence_before_reporting_dates`).
- [ ] **Revocation precedence.** A revoked key outranks every period, listing, supersession and expiry, also for keys added later or never listed (`revocation_outranks_periods_listings_and_every_other_outcome`).
- [ ] **Periods and clock.** Periods include `not_before` and exclude `not_after`; one key cannot overlap itself, different keys may (`key_periods_include_their_start_exclude_their_end_and_may_overlap_across_keys`, `clock_boundaries_are_exact`).
- [ ] **Replay and binding.** The same signature fails for another address, cluster, binary, renamed release or swapped manifest, lockfile or configuration (`a_signed_release_cannot_be_replayed_for_another_target_or_altered_evidence`).
- [ ] **Fail closed.** Empty trust, unlisted signers, malformed or conflicting records and self-supersession never pass (`missing_or_unrelated_trust_fails_closed`, `trust_records_reject_malformed_input_and_change_nothing`, `supersession_must_be_consistent`).
- [ ] **Legacy v1.** Version 1 attestations stay readable and cannot satisfy the lifecycle (`legacy_and_windowed_attestations_stay_separate`).
- [ ] **Trust state.** Versioned, stable order, refused whole on unknown fields, other versions, duplicates or bad records (`trust_state_round_trips_in_a_stable_order_and_refuses_bad_input`).
- [ ] **Residual risk accepted.** A retired but unrevoked key can sign a backdated release inside its old period; mitigation is revocation and short `expires_at`. Confirm the wording in scanner.md "Publisher key lifecycle" is acceptable.
- [ ] **No real evidence claimed.** Confirm the documentation never states that a real publisher was verified. Still needed from outside: a real key via an authenticated channel, a release signed with it, a reproducible build of real source, the real manifest and lockfile, and a rotation and revocation channel.

## S11 read-only monitoring

- [ ] **Read-only.** Every request is `getMultipleAccounts` at `finalized` or `getAccountInfo`; no signing, transactions or retests (`http_collector_retries_rate_limits_and_reads_only`). Retests are always `requires_human_approval`.
- [ ] **Live sample.** One read-only public devnet sample: slots inside an independent finalized bracket, no spurious events, one `unverifiable` event for an unreachable source (PR #21 body, Limits row in scanner.md). Confirm its limits are stated.
- [ ] **Finalized and ordered.** Older or equal slots never replace a newer baseline, including after `accept_report` (`monitor_ignores_a_lagging_node_after_a_report_is_accepted`, `monitor_records_each_change_and_keeps_the_report_stale`).
- [ ] **Unknown is never unchanged.** Unreachable, malformed, wrong-count and relinked answers become one `unverifiable` event and stay `unknown` until a person accepts a report (`monitor_gaps_are_reported_once_and_cannot_hide_a_change`, `monitor_treats_malformed_account_data_as_unknown_not_unchanged`, `monitor_rejects_inconsistent_node_answers`).
- [ ] **Closure and reopening.** A closed program or ProgramData is a change; reopening is another change, never a return to `current` (`monitor_reports_closed_and_reopened_programs`).
- [ ] **Persistence.** Save is temp file, sync, rename, directory sync. Load refuses truncated, empty, padded, unknown-field, oversized and self-contradicting files (`monitor_state_survives_crashes_and_refuses_corrupt_files`, `monitor_state_that_contradicts_itself_is_refused`). Restart keeps baseline, gaps and sequence (`a_restarted_monitor_keeps_its_baseline_gaps_and_sequence`).
- [ ] **Limits.** 256 subscriptions, 10,000 events, 64 MiB; a full history refuses before reading and never reuses a sequence (`a_full_history_refuses_to_record_until_delivered_events_are_pruned`, `subscriptions_are_limited`).
- [ ] **Delivery.** Per-consumer cursors, ordered, stop on refusal, at least once with `(subscription, sequence)` as the idempotency key, prune only through the slowest consumer (`notifications_are_delivered_once_per_consumer_and_in_order`). Scan ships no real sink and sends nothing.
- [ ] **Retries.** At most three attempts, only for 429, 5xx and transport errors (`http_retries_are_bounded_and_only_for_retryable_statuses`, `http_failures_are_errors_that_never_echo_the_endpoint`). Confirm no endpoint text reaches events or state.
- [ ] **Compatibility.** State saved by `ada0347` is unreadable by earlier revisions; the rollback section keeps state files and warns about repeated sequence numbers. The events sample and its SHA-256 `d4eb4ba9...1af4b0` are unchanged.

## Added after `ada0347` (explainability, reliability, evidence export)

- [ ] **Explanations do not change scores or the wire.** `explain` is derived, adds no field to a saved report, and shares one eligibility rule with the score (`autoscan_explanations_make_eligibility_and_missing_coverage_explicit`, `explanations_change_neither_the_report_nor_its_wire_shape`). `render_text` adds `coverage` lines only for an unscored or partly covered report (`text_output_names_excluded_and_uncovered_instructions`).
- [ ] **Backups are preserved.** `save` copies an older-layout or unreadable file first and refuses a newer version (`saving_over_an_older_or_unreadable_state_keeps_a_copy_first`).
- [ ] **Cursors.** Recovery can rewind but not skip or reach pruned events; consumers are bounded; a new consumer after pruning starts at the oldest retained event (`consumer_cursors_can_be_recovered_but_not_skipped_or_lost`).
- [ ] **Deduplication.** The idempotency key is deterministic and differs when a restore reuses a sequence (`event_keys_are_deterministic_and_survive_a_restore_that_reuses_sequences`).
- [ ] **Evidence export.** Every decision is recorded; a pin or no authentication cannot reach `verified`; limitations and reproduction steps are present; bytes are deterministic and the format is strict (`verification_evidence_records_every_decision_and_is_portable`, `verification_evidence_reports_authentication_and_lifecycle_gaps_separately`, `verification_evidence_names_each_mismatched_input`).

## Whole change

- [ ] SCAN-V1 reports and comparisons are unchanged; the new public API is additive (check `git diff 66b3105..ada0347 -- crates/tokenscope-scan/src` for removed or changed report types).
- [ ] Dependency impact: one direct addition (`ring`), no new crate; the Framework pin changes only three lockfile lines.
- [ ] Known gaps: no live change, lagging-node or mainnet run; reviewer for S10 and S11 unset until this checklist is signed.
