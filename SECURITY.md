# Security policy

## Scope

TokenScope is a testing tool. Security-relevant reports include: memory-safety or parsing issues
in the tool, ways untrusted scenario/finding/config/corpus files could cause harm (path
traversal, unbounded resource use, code execution), and incorrect results that could lead users to
believe a vulnerable program is safe.

The deliberately faulty escrow and share-ledger fixtures are for local tests.
Their known test behavior is documented in the [local demo](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/demo.md) and
[fixture contract](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/roadmap.md#non-escrow-fixture-contract).

## Reporting

Share technical details about an undisclosed vulnerability through a private
channel.

- On GitHub, use **Report a vulnerability** when available. If the private
  reporting form is unavailable, open an issue titled **Security contact
  request** with no technical details and ask for a private channel.
  [GitHub security advisories](https://github.com/Zerovant-Labs/tokenscope/security/advisories)
- On other hosts, use the host's private message or confidential issue feature.

GitHub reported private vulnerability reporting disabled on 2026-12-09. The
maintainer needs to enable it and confirm a monitored contact before the first
public release. [Release handoff](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/release-candidate.md#hosted-status-and-remaining-release-gates)

Include the version (`tokenscope --version`), command, and a minimal input file
in the private report. Response times depend on maintainer availability.

## Known, accepted dependency advisory

The project audit policy records the exception for `RUSTSEC-2026-0387`
(`crypto-bigint`). The dependency review records its rationale, the separate
open Dalek finding, and the scope of each recorded audit.
[Audit policy](https://github.com/Zerovant-Labs/tokenscope/blob/main/.cargo/audit.toml) · [Dependency review](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/dependency-review.md#dependency-audit)

## Handling findings from TokenScope itself

A TokenScope finding is an *invariant violation on observed state*. It is not proof of
exploitability. If you use TokenScope to find a bug in someone else's program, follow that
project's disclosure process.

## Supported versions

Only the latest commit of the default branch.
