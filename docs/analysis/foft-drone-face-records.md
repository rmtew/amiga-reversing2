# Drone counted face records

`DrawDroneModel` supplies one bounded stream at runtime `$29CD0..$29D30`
(source `$294D0..$29530`). This pass reconstructs its eight records in the
existing scoped owner, without changing game bytes, code admission or assets.
The [previous receiver proof](../runtime/foft-drone-pitch-call-return.md) remains
historical runtime evidence; no new emulator run is needed for this data typing.

## Consumer, indexing and end

The native source inspection confirms projection argument 90 at `$29CBA`,
`MOVEQ #7,D0` at `$29CC4`, a PC-relative face pointer at `$29CC6`, and the terminal
jump to `DrawProjectedPolygonFaces` at `$29CCA`. The reader at `$19824` sets its
projection base, uses the first three WORD offsets for orientation, and then
reads vertexCount at record+2. It collects that many projected screen pairs;
the raster call preserves the loop registers. Draw and backface paths rejoin
at `$198B0`, advance the cursor by `4 + 2*vertexCount`, and DBF D0 at `$198BA`.
There is **no sentinel** in this contract. A zero vertex offset addresses row 0;
it does not end the stream.

The initial source parses exactly as follows, using existing record types:

| Face indices | Record type | Count | Owner byte offset | Bytes |
| --- | --- | ---: | ---: | ---: |
| 0–2 | QuadFaceRecord | 3 | 0 | 36 |
| 3–4 | TriangleFaceRecord | 2 | 36 | 20 |
| 5–6 | QuadFaceRecord | 2 | 56 | 24 |
| 7 | HexagonFaceRecord | 1 | 80 | 16 |

All fields are two-byte UWORDs: styleIndex, vertexCount and vertex byte offsets.
The existing face checker validates styles inside the 32-WORD style table and
offsets 0,10,…,90 into the ten-byte projected-row protocol. The projection argument
covers those ten rows. These are bounded indices, not absolute pointers, so no
manual address references or pointer reinterpretations are added.

The eight records consume 96 bytes and stop before `fusionLaunchHeaderWords`.
Those following launch words belong to another model; neither their zeros nor
adjacency justify including them. The shared style table and projection types
were already reconstructed and are reused rather than re-declared.

The retained original-code callback return also has A0=`$29CD0`, D2=96 and
D0.W=`$FFFF`, agreeing with the counted traversal. That is a sampled return-state
observation, not a fresh capture of all 48 WORDs, proof of constant RAM, all-time
alias exclusion, every face being rasterized or visible hardware output.

## Checked representation

The normal scoped Restore path first created the 96-byte WORD owner, renamed
its actual data anchor `droneModelFaces`, and documented the counted caller.
A second atomic batch binds four ordinary record arrays with field presentation.
It reuses `QuadFaceRecord`, `TriangleFaceRecord` and `HexagonFaceRecord`; no new
types, per-face manual references or code entries are introduced. Both edits
authenticate the full main member and retain revision, context and native/vasm
checks. Their member-only receipts make no disk claim.

The final annotation revision is `a76cac25c568046a8be2606ecc4129184e50317bbebc8b8c680fdb5fac2b9eee`. Seven appended actions
preserve prior journal prefixes, earlier layouts and the three shared types.
The generated block now contains 48 field-labelled `dc.w` statements instead
of opaque byte rows; the following model remains distinct.

The synthetic control uses ordinary scoped commands on a separate 96-byte data
fixture. Four contiguous record arrays preserve an interior label and sibling
source, regenerate identically, and survive undo/redo. An overlapping run batch
is rejected without any target file change. The original face data stays in the
source member; no fixture contains game bytes and no guest state is injected.

## Where time went and what can safely be reused

The prior reported 34 minutes described three measured commands, not all elapsed
work. The full breakdown is:

| Previous command | Measured wall seconds | Work/proof |
| --- | ---: | --- |
| First grouped scenario compilation | 487.60 | One immutable native member analysis |
| Second compilation in same group | 1.38 | Same owner reused after identity checks |
| Two emulator sessions | 29.40 / 30.21 | Separate processes, checkpoint roots and receipts |
| Read-only catalog inspection | 476.45 | Another native owner; overlapped replay work |
| Guarded four-action edit | 1033.40 | Preimage validation, changed-metadata projection, native/vasm equality |
| Final full verification | 508.55 | Independent deterministic projection plus assembly and disk proof |

These overlapping command durations must not be summed as end-to-end elapsed
time. The edit total does not separately time its two native constructions;
source inspection establishes the call paths, not an invented timing split.
`_edit_member_entries` calls `_artifact` for canonical contexts, then
`_apply_member_change` → `_member_packages` constructs the changed-metadata
projection. `_assemble_members` separately assembles native and vasm outputs.
Final `verify` calls independent regeneration and the actual placement rebuild
and re-decode.

An unchanged revision can reuse one read-only artifact for multiple queries;
this pass does that for each query batch and measures preparation separately
where available. The changed metadata needs its own projection. Final independent
regeneration tests determinism, vasm tests an independent assembler, the media
gate tests physical placements, and the target reader tests export packaging:
none is removed or relabeled as equivalent proof.

The biggest remaining evidenced duplication is inspection followed by a fresh
preimage analysis for the same revision during HTTP edit submission. Disk-set
handlers currently build/close their own artifact; the existing runtime scope
cannot lend it across that server boundary. Safe reuse would need the existing
resident owner's target/member/revision, actual source and metadata hashes,
backend identity and target-lock/lifetime checks. This pass does not add a daemon,
persistent hash cache or API that trusts a stale pointer. That is a concrete
follow-up, not a reason to pause the data reconstruction.

A smaller improvement is already supported: a new empty WORD owner can receive
the four non-overlapping ordinary record-array bindings directly in one atomic
transaction. Creating a temporary packed primitive array solely to replace it
with a record-list action would introduce an unnecessary extra revision and
inspection/validation cycle. The existing record-list operation remains useful
when an established primitive owner's provenance must be retained; this shortcut
must not flatten such facts or evade its guards. No gate is skipped: both actual
edits retain their member native/vasm checks, and one full source/media gate runs
on the final typed source. No extra full-media verification is run on the
intermediate owner-only source, and the previous runtime route is not replayed.

This pass measured the initial six-query inspection at 476.93 seconds; the owner
edit at 949.89; the second preparation at 439.12,
followed by five warm queries totaling 3.06; the four-run edit at
1054.31; and the final full gate at 481.28. The measured edit totals include
preimage validation and changed projection; their internal phases were not
separately instrumented. There were no real-target rejected edits or retries.

The focused suite passed 104 tests. The previously recorded scalar-footprint
`[partial]` and alias/ORG baselines were not rerun, changed or claimed fixed.
At the final revision, independent regeneration matches all source packages;
native and vasm reproduce main, boot and bank 5, including main's shared bank 9
slice. All four direct plus one embedded placements were assembled and
independently re-decoded: 287 regenerated sectors, complete coverage and an
IPF identical to the authenticated original. All 37 INCBINs are unchanged.
No new emulator run or raw media/capture publication occurred.

The [compact receipt](../validation/foft-drone-face-records.json) binds the
revision, run extents, preserved state, final disk proof and measured commands.
The remaining major cost is the same-revision read-only/edit-preimage duplicate
analysis described above; the next useful tooling step is safe reuse by the
existing resident owner, rather than another cache or a weaker final gate.
