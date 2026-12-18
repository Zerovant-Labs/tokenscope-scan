# Pilot assessment report (pilot-v1)

## 1. Scope and pinned digest

- Program: 11111111111111111111111111111112
- Pinned bytecode digest: a5ff718e6abb18ee486cc1282b7aa4703f50c87ff4a495489d8d62c8eb3f69a6
- Observed bytecode digest: a5ff718e6abb18ee486cc1282b7aa4703f50c87ff4a495489d8d62c8eb3f69a6
- Saved scan is of the scoped address: yes
- Saved scan report SHA-256: e019f413cccd1d37d20ae3589332b5623ca0e6a04213f1824e0e2b7502cf434f
- Extensions in scope: ConfidentialTransferMint, FutureExtension, TransferFeeConfig, TransferHook
- Properties in scope: digest-match, fee-accounting, no-loss-of-funds, upgrade-authority-reported

## 2. Assessed and not assessed

- [assessed] program pinned digest (case: program-profile-digest): the observed bytecode digest equals the pinned digest
- [UNASSESSED] extension ConfidentialTransferMint (case: none): Scan has no case for confidential-transfer extensions. Their amounts are not covered: Framework treats a confidential amount as unobservable
- [UNASSESSED] extension FutureExtension (case: none): Scan has no case for this extension. Framework's inventory is the authority on what it supports, and Scan does not run those checks
- [assessed] extension TransferFeeConfig (case: autoscan-fee-comparison): 2 of 2 fee replay(s) compared an amount. Fee comparison only, not assurance of the extension as a whole
- [UNASSESSED] extension TransferHook (case: none): Scan has no case for this extension. Framework's inventory is the authority on what it supports, and Scan does not run those checks
- [assessed] property digest-match (case: program-profile-digest): observed bytecode digest equals the pinned digest
- [assessed] property fee-accounting (case: autoscan-fee-comparison): 2 of 2 fee replay(s) compared an amount. Fee comparison only, not assurance of the extension as a whole
- [UNASSESSED] property no-loss-of-funds (case: none): Scan has no case for this property. It needs a Framework campaign, which this profile does not run
- [assessed] property upgrade-authority-reported (case: program-profile-upgrade): not upgradeable: no upgrade authority

## 3. Findings

- T22-FEE-MISMATCH [warning] record: Recorded amount equals the gross amount Under a 2% transfer fee the synthetic record instruction stored the amount sent, not the amount received. (evidence: scan report e019f413cccd1d37d20ae3589332b5623ca0e6a04213f1824e0e2b7502cf434f at /autoscan/findings/0)

## 4. Limits

Source: tokenscope-framework docs/pilot-claims.md. That document governs.
- This report states only that a named item was assessed, was inconclusive, or was not assessed, on the saved scan identified above. It states no safety score, no "no bugs found", and no coverage of the program.
- No coverage percentage is stated for this program.
- Held, violated, inapplicable, missing, unknown, untested, unsupported and inconclusive are kept apart. An unassessed item is not a pass.
- The automatic checks compare transfer-fee accounting on the instruction paths they could reach. They are not an assurance of any other extension or property.
- Confidential-transfer extensions are not supported for behavior. Amounts that may use confidential transfers are not covered.
- A digest match shows the same bytecode was observed. It shows nothing about behavior on any runtime or host that was not run.
- Framework's detectors were validated on owned synthetic programs only. This supports no claim of sensitivity or accuracy on this program.
- No certification and no discovery guarantee for unknown vulnerabilities is given.

## 5. Retest status

- The bytecode digest differs from the earlier assessment's. Earlier results are stale. A retest needs a person's approval.
