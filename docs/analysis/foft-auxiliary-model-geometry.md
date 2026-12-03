# Auxiliary model face and edge records

This joins the ordinary-object renderer's counted face stream and two
line-rendered sections. The existing `fShipUnknown1` identity is retained: no ship or gameplay
identity is inferred from this geometry. The two arrays occupy disjoint source
spans in the same main member:

| Type | Runtime span (half-open) | Source offsets (half-open) | Count × stride |
| --- | --- | --- | --- |
| `QuadFaceRecord` | `$26FCE..$27046` | `$267CE..$26846` | 10 × 12 bytes |
| `ProjectedEdgeOffsetPair` | `$2727A..$272B6` | `$26A7A..$26AB6` | 15 × 4 bytes |

The two admitted edge sections have distinct 36-WORD XYZ producers and each
projects twelve ten-byte rows. All three geometry sections overwrite the same
`$15BD0..$15C48` temporary row window before their own projection; no separate
allocation or global lifetime is inferred. Both edge sections load `$2727A`
into A6, set D7 to 14 and read two postincrementing WORDs per iteration. The first supplies screen XY to D0/D1;
the second supplies D2/D3. A6 and the low-WORD counter are saved around
`DrawClippedLineOnFourPlanes` and restored before DBF repeats. Under ordinary
calls/stack preservation this consumes exactly fifteen four-byte pairs.
All thirty source values are nonnegative multiples of ten through 110: scalar
byte offsets of projected rows, not APTRs, vertex ordinals or code addresses.
The exact 60-byte data span ends at the next admitted helper; no gap, code byte
or new allocation is included.

`foft_shared_edge_audit` rechecks both native readers, their projection producers
and the exact data span. Its unit fixtures reject partial/extra records,
one-past/misaligned/negative offsets and contradictory transfer sequences.
A projection of the existing original-JSR full-slot sidecars records 61 CPU
WORD reads and no writes or unknown directions. The first sixty are two exact
ordered scans of the thirty source WORDs; the last reads the first WORD again.
Every value matches the pinned member. The last read remains unattributed;
it is not silently discarded or labelled as prefetch. No new emulator run or
capture was performed for this source pass.

## Reconstructed source

The normal scoped Restore path declares one WORD-based owner and one
`ProjectedEdgeOffsetPair[15]` array with `firstRowOffset` and `secondRowOffset`.
It names the shared table `unknownModel1EdgePairs`, so both PC-relative loads
use the same source anchor. The three previously anonymous recovered helpers
are named `DrawUnknownModel1FaceSection`, `DrawUnknownModel1EdgeSectionA` and
`DrawUnknownModel1EdgeSectionB`. A/B distinguish source sections without
asserting front/back or a fixed runtime draw order. Original WORD leaves,
import provenance, all prior journal bytes and all assets are retained.
No per-cell references, pointer roles, register seeds or code admissions are added.
The WORD-facing annotation records that SUB.W's low-WORD flags control BMI;
zero proceeds to vertex collection. Original arithmetic remains unchanged.

## Counted quad-face stream

The face section's final four accepted instructions call the shared projection,
set D0 to nine, load `$26FCE` into A0 and jump to the polygon-face reader at
`$19824`. Its DBF loop consumes ten faces; the exact `$26FCE..$27046` span
contains ten twelve-byte quads and ends at the separately recognized edge helper.
The existing `QuadFaceRecord` is reused unchanged: six UWORD fields for style,
vertex count and four projected-row byte offsets. All initial counts are four,
style indices are below 32 and row offsets are aligned within 0..110. The
already qualified face-entry snapshot matches those pinned source bytes.
The two retained bus profiles exclude writes only in their recorded face window;
neither establishes permanent constness.

A second bounded owner and one shared `unknownModel1QuadFaces` anchor join this
stream to its reader automatically. Together the declarations present **25
records / 180 bytes**, using one new edge type and one existing quad type.
Ten normal scoped actions preserve all earlier journals. Existing entry seeds,
manual runtime address references and the quad definition are unchanged. The
three helper names expose both section orders in the parent; no new code or
callback target is admitted, no per-cell pointer override is used, and no
backing scratch allocation or continuous asynchronous preservation is inferred.

## Explicit local-label boundary

The two generated loop labels remain. Their new enclosing helper names are
runtime aliases; the scoped interface requires an explicit source-global owner
for `.name`. Runtime restatement must not manufacture that source identity
(`test_member_runtime_restatement_does_not_create_source_local_owner`). No
source-domain conversion or owner-check change is included. A future checked
source-global declaration for an admitted instruction would need exact member,
revision, code-boundary, collision and replay/undo validation. This optional
local spelling does not block the shared record and data-anchor reconstruction.

## Verification

At member revision `cac7966e8ee8a8a8ceec4d15278798828c017838c7789da5c7485b60a97ff822`, deterministic regeneration and both native and vasm assemblies reproduce main (489,472 bytes), boot (4,000 bytes), Bank 5 (29,578 bytes) and the shared 50,000-byte Bank 9 slice. The separately authenticated original IPF supports all four direct and one embedded placements; 287 regenerated sectors independently re-decode and the rebuilt image is byte-identical. All 37 INCBIN assets and every previous journal prefix remain unchanged. Boot and Bank 5 journals are unchanged. The standard export `build.py` entry verifies all three FoFT builds.

The focused suite passes 56 tests; the broader suite passes 1,964 with the known scalar-footprint `[partial]` case and the pre-existing missing review-document test deselected. The scalar failure was independently reproduced earlier in this pass; the historical alias/ORG baseline is not rerun or changed. All 33 new audit cases are included. No game/emulator run or new capture occurred in this source batch.

The earlier runtime observations remain pinned to their original analysis
revision. New source labels/types do not retrospectively create new runtime or
all-input callback/IRQ/DMA proof. This closes the ordinary receiver's known
face/edge data presentation. Other auxiliary callbacks and global scratch
lifetimes remain unresolved.
