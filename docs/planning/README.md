# tokenscope-scan planning index

Planning revision **TS-R2-7CB93BB6-P01**. This repository owns 9 IDs, 9 scheduled cards and 7 proposed batches. The [execution plan](execution.md) is a byte-identical distribution of the [canonical repository plan](https://github.com/Zerovant-Labs/tokenscope/blob/42b28230bf81c4771065a16abf1d1559c4ac8c65/docs/planning/repositories/tokenscope-scan.md).

Authoritative master planning commit: `42b28230bf81c4771065a16abf1d1559c4ac8c65`. The revision label identifies the common planning baseline; this immutable commit identifies the exact accepted assignment and contract snapshot. Proposed contracts remain proposals until their producer handoff is accepted.

| Authoritative document | Purpose |
| --- | --- |
| [Master planning index](https://github.com/Zerovant-Labs/tokenscope/blob/42b28230bf81c4771065a16abf1d1559c4ac8c65/docs/planning/README.md) | Scope, repository ownership, base revisions and owner decisions |
| [Task register](https://github.com/Zerovant-Labs/tokenscope/blob/42b28230bf81c4771065a16abf1d1559c4ac8c65/docs/planning/registry.json) | All 246 IDs, exact file claims and acceptance |
| [Contract catalog](https://github.com/Zerovant-Labs/tokenscope/blob/42b28230bf81c4771065a16abf1d1559c4ac8c65/docs/planning/contracts.md) | Common HANDOFF-1 record and the same existing/proposed interface versions used by the execution plan |
| [Dependency graph](https://github.com/Zerovant-Labs/tokenscope/blob/42b28230bf81c4771065a16abf1d1559c4ac8c65/docs/planning/dependencies.tsv) | All 340 prerequisites, including 73 cross-repository handoffs |
| [Operator runbook](https://github.com/Zerovant-Labs/tokenscope/blob/42b28230bf81c4771065a16abf1d1559c4ac8c65/docs/planning/operator.md) | Authorization, dispatch, claim release and composition |
| [Conditional schedule](https://github.com/Zerovant-Labs/tokenscope/blob/42b28230bf81c4771065a16abf1d1559c4ac8c65/docs/planning/schedule.md) | 81 batches in 34 feasible waves |
| [Verification matrix](https://github.com/Zerovant-Labs/tokenscope/blob/42b28230bf81c4771065a16abf1d1559c4ac8c65/docs/planning/verification.md) | Evidence and acceptance responsibilities |
| [Recovery validation](https://github.com/Zerovant-Labs/tokenscope/blob/42b28230bf81c4771065a16abf1d1559c4ac8c65/docs/planning/validation.md) | Static checks, lossless repair and execution-check limitations |

## First proposed assignment

After separate owner approval, dispatch **scan-01 / SC01** with the sole initial write claim `docs/scanner.md`. Map existing fields and RPC errors, distinguish observed, absent and unknown, and specify SC03 samples and SC04 checks.

The opening wave consists of master A01, Framework A02 and Scan SC01. Web W01 receives the first component slot that becomes available. Keep one master lead and at most two first-level component workers across the project, with one writer in each active repository and no recursive delegation. Every worker stops at handoff and records the exact base, accepted producer receipts, contract version, safe evidence and limitations.

## Distribution and publication boundary

This PR changes planning documentation only. It does not authorize implementation, release, visibility changes, private operations or a merge. Components own only their named repository paths; master alone controls product integration pins, lock, generated bundles, provider and operational acceptance. Implementation work must consume the common contract catalog and return the required producer/consumer receipt before downstream adoption.

Restricted research remains in owner-controlled local records; reserved IDs carry only sanitized assignment metadata. Private infrastructure and customer evidence stay in approved private systems. Real operations and held research require their named owner decisions. Refresh this distribution through a reviewed planning revision if the authoritative assignment changes; do not silently diverge from its master copy.

The planning commit uses `[skip ci]`. Static document and distribution checks are separate from application evidence; no application tests or builds were run for this PR. Skipped, absent or pending required checks are not passes. Historical component checks remain attributed to their original SHAs in the master verification matrix.
