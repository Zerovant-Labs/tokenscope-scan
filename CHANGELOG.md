# Changelog

## Unreleased

- Add `r3::eligibility`: plan and run the PROPERTY-1 properties that are eligible on a TARGET-1
  target (`tokenscope.scan-assessment.v1`), with every omission, its reason and its source. Existing
  documents and commands are unchanged. See [the guide](docs/r3/s04.md).
- Add `r3::declarations`: decode Anchor and Codama IDL files into TARGET-1 declarations. Targets with an
  `anchor_idl` or `codama_idl` origin now resolve when they match the file, and were refused before.
  See [the guide](docs/r3/s03.md).
- Add `r3::hydration`: a bounded capture of finalized accounts (`tokenscope.snapshot.v1`) with its
  limitations, and the TARGET-1 setup made from it. Existing documents and commands are unchanged.
  See [the guide](docs/r3/s02.md).
- Move the Framework pin to `e9dce44` and add `r3::local`, which runs a TARGET-1 target on the
  Mollusk session backend. Existing documents and commands are unchanged. See
  [the guide](docs/r3/a1.md).
- Add TARGET-1, the frozen target description and manifest, with `r3::target` and
  `product::target_manifest`. Existing documents and commands are unchanged. See
  [the guide](docs/r3/s01.md).
