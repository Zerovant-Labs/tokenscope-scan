# Scanner API and compatibility

| Entry point | Behavior |
| --- | --- |
| [`scan`, `ScanOptions`, `ScanReport`](../crates/tokenscope-scan/src/lib.rs) | Resolve and profile an address or supported explorer URL. The options can restrict cluster, request profile-only output or supply an Anchor IDL. |
| [`AccountSource`, `HttpRpc`](../crates/tokenscope-scan/src/rpc.rs) | Read-only account interface and HTTP implementation. Tests can supply a mocked source. |
| [`ProgramProfile`](../crates/tokenscope-scan/src/lib.rs) | Loaded bytecode metadata, upgrade state, Token-2022 and SPL references, and local SVM load status. |
| [`AutoscanReport`](../crates/tokenscope-scan/src/autoscan.rs) | Comparison results, applicability evidence, and limits of recognized layouts and IDLs. |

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
