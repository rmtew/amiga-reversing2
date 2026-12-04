# Meteorite model: producer to projected face dispatch

This pass restores an actual raw game-code body rather than reopening the
parked Fusion proximity witness or renaming a nearby branch family.

## Entry provenance and boundary

The recognized `PopulateMeteoriteMissionRecords` initializer stores `$296FE`
in state+16, sets category 11 and clears each marker. DBF initialized to seven
writes eight state records. The existing packed builder copies state+16 into
view+6; the near draw path reloads that field for JSR(A1). This establishes the
intended model callback role. It does not establish a natural meteorite visit,
a global count bound or closure of the writable target set.

Normal scoped Restore classifies only the existing label at runtime `$296FE`
(source `$28EFE`), with unknown incoming registers. The native analyzer, rather
than a forced range, determines the accepted instructions and direct consumers.

| Span | Role |
| --- | --- |
| `$296F2..$296F8` | Three mutable orientation WORDs actually read/advanced by this body |
| `$296F8..$296FE` | Distinct existing generic entry-minus-six header |
| `$296FE..$299C0` | 706-byte model routine, including tail dispatch |
| `$299C0..$29AA0` | 224-byte inline face stream: 14 triangles, then 7 quads |
| `$29AA0..$29AA6` | Six separate trailing bytes, not part of the face stream |
| `$29AA6` onward | Distinct callback and storage, not admitted by this pass |

## Model work and consumers

The routine first copies its three orientation WORDs into the existing shared
model coefficient inputs and calls `BuildModelViewCoefficients` and
`BuildModelSignedScaleTable`. These reads use entry-minus-twelve, not the generic entry-minus-six header.
It then advances the three retained orientation
WORDs by 5, 10 and 7 modulo 512. Those stores affect a later call; this invocation
already prepared the shared coefficients. Generic object-header writes target the distinct entry-minus-six header;
other competing writers and initialization of the read/advanced view remain
separate obligations. These stores prove neither
private per-object orientation nor a continuously evolving visible rotation.

It constructs sixteen XYZ projection rows, with byte offsets 0..150 at ten-byte
stride, from the shared model position and signed scale blocks. The projection
argument is the last row's byte offset, 150. It then tail-dispatches to
`DrawProjectedPolygonFaces` with D0=20 (21 DBF-inclusive records) and the inline
stream pointer. The shared reader consumes style/count/vertex offsets, tests
facing, collects screen coordinates and invokes the established raster path.
This does not prove all faces pass culling or create visible pixels.

The existing read-only face auditor checks the explicit 224-byte extent and
21-record count: fourteen 10-byte triangles and seven 12-byte quads. Every
vertex reference is aligned to ten bytes and within 0..150; style indices fit
the existing 32-style reader. It does not scan for new tables, infer ownership
or decode/admit instructions. Existing record types and renderer behavior are
reused; no new pointer override, type, register seed or framework is introduced.

## What remains separate

The initializer's eight physical writes versus later count increment of seven
is retained exactly. This model admission does not repair it, establish mission
progress, prove the eighth row is scanned, or imply a player-visible defect.
Dynamic count/row validity, callback selection, shared header freshness and
IRQ/device interference remain conditional. There was no emulator run, forced
callback, state edit, repeated expiry or proximity search in this pass.


## Verification and limits

The [filtered receipt](../validation/foft-meteorite-model-restoration.json) binds
revision `563837a32b399325cf0f1ec7f1fd5f7d4bbd0347a53e032e499024b1b957cc9d` and source package
`30111e29f13f41a7877e23a3eafb8d87a4585985bd59b14517546763f6270a5a`. Thirty-six focused code-entry/face
audit tests pass. Native classification emitted 186 instruction lines and reused
existing scale/projection fields; old instruction/data text outside this body
is unchanged after the entry rename, aside from automatic label definitions.
Prior types, register seeds, imported citations, journal prefixes, all other
members and all 37 INCBINs are preserved.

A source review caught the newly drafted comment's entry-minus-six assumption:
actual reads and advances use entry-minus-twelve. The instruction-row correction was additive to the earlier data-row comment,
because row kind is part of the authored identity. The obsolete comment was
undone by its original journal action; the final source has exactly one correct
entry comment and all prior comments are intact. The intermediate receipt is
not reused as final proof. No stale locator or shape was submitted; the native
comment codec and catalog parameter codec ran first.

One independent gate on the final revision passes deterministic regeneration,
native/vasm byte identity, all five placements, independent re-decode and 287-sector template
rebuild with original-identical IPF hash. Fresh fact materialization reproduces
the new source, and the changed export is tested through normal build.py.
The two known scalar-footprint/address-copy baselines are unchanged and not rerun.

First inspection took 487.18 seconds (cold native preparation); the second took
10.38. Body acceptance took 593.76, including
532.10 candidate projection
and 1.60 assembly. Correcting the annotation took 540.29. Its obsolete data-row comment
required normal journal undo; that cost 916.30
seconds including waiting for the intermediate gate. The final independent gate took
575.68. There were two whole-media gates: one intermediate receipt was superseded
after comment cleanup, and one verifies the actual final revision. This was
avoidable annotation-review overhead, not required game analysis. No additional
benchmark or repeated live route was run.
