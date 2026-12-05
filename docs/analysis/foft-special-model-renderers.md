# Missile, satellite and lost-ship model bodies

This unit follows three original model identities from recognized state writers
through the existing packed-model receiver into previously raw renderer bodies.
It uses explicit classification of the three existing source labels, with unknown
incoming register state. Native control discovery decides the instructions; no
byte range, register value or closed callback set is forced. The
[receipt](../validation/foft-special-model-renderers.json) separates source/rebuild
proof from natural runtime evidence, which this pass does not collect.

## Entry provenance and separate storage

Main source offsets are runtime addresses minus `$800`:

| Entry | Source body | Producer/identity evidence | Output protocol |
|---|---|---|---|
| `DrawMissileModel` | `[$207F4,$20976)` | Player missile construction and the ordinary missile-emission branch store this identity at state+16 | Seven projected vertices; eleven triangles |
| `DrawSatelliteModel` | `[$237B8,$239FC)` | The paired category-10 append stores this identity; removal bookkeeping compares it separately | Sixteen projected vertices; nine faces |
| `DrawLostShipModel` | `[$2624A,$264FC)` | Lost-ship population stores this identity; distress, recovery and removal paths independently compare it | Ten face vertices and a separate 23-point pass |

The existing state+16 to packed+6 transport and near-draw JSR establish the
intended callback role. They do not prove a natural execution, current count
bound, record freshness or all writable targets. Satellite identity is not a
universal mission/category test: the existing removal consumer has its own
conditions. No mission progress, player-visible effect or damage rule is added.

All three bodies read the six-byte shared model orientation immediately before
the entry, copy its WORDs into `gModelOrientation0/1/2`, and call the established
`BuildModelViewCoefficients` and `BuildModelSignedScaleTable`. The prefix is
shared mutable model storage, not a per-object orientation record. Existing
`ModelOrientationPrefix` bindings and all original widths remain intact. The
missile and satellite source names now expose that role instead of Unknown2/6.

The placement/display-stride lead was checked first: its storage is already
bound, and the original code exchanges nine LONGs but removes a row with eight
LONGs at 32-byte indexing. That is not a new 36-byte row type. This pass leaves
those operations and the overview's gaps/tails unchanged and moves to the
larger, independently evidenced renderer bodies above.

## Shared projection and face contract

Missile and satellite bodies construct XYZ using the existing signed-scale
blocks and `gModelDrawInputX/Y/Z`, writing the shared ten-byte
`ProjectedVertexRecord` view. Their final projection arguments are 60 and 150,
the **last row's byte offset**, followed by face-count-minus-one arguments ten
and eight. They tail-dispatch to `DrawProjectedPolygonFaces`; that reader tests
facing, gathers screen coordinates and uses the established rasterizer. A face
record is style/count followed by WORD byte offsets, not a uniform pointer list.
No depth safety or actual visible output is inferred from the model identity.
A bounded check of the pinned native instruction decode finds exactly 21, 48 and 30
XYZ WORD stores before the missile, satellite and lost-ship face projections,
respectively, with one unchanged projection root per section. All seven/sixteen/ten
rows therefore have their three inputs written before that local call, subject
to the separate alias/IRQ premise. The final native discovery must agree with
those instruction boundaries; linear decoding alone is not code admission.

The existing read-only face auditor validates the explicitly supplied extents,
DBF-inclusive counts, 32-style range and ten-byte vertex alignment/bounds. It
neither scans for records nor admits code. Checked initial owner/record
composition reuses `TriangleFaceRecord`, `QuadFaceRecord` and
`HexagonFaceRecord` for the original consecutive runs:

| Stream, source span | Records | Bytes | Ordered runs |
|---|---:|---:|---|
| Missile `[$20976,$209E4)` | 11 | 110 | Eleven triangles |
| Satellite `[$239FC,$23A6C)` | 9 | 112 | Seven quads, one hexagon, one quad |
| Lost-ship faces `[$264FE,$26576)` | 11 | 120 | Four triangles, one quad, two triangles, four quads |
| Existing meteorite `[$291C0,$292A0)` | 21 | 224 | Fourteen triangles, seven quads |

These are ten adjacent-run bindings, **52 records / 566 bytes**, with exact
existing types and no per-cell address overrides. They keep differing lengths
and boundaries rather than flattening each mixed list to one record size.
The already recognized meteorite routine and its earlier source audit are reused;
there is no repeated meteorite runtime test. Its six trailing bytes after
`$292A0` remain outside the face declaration. No alias is counted twice.

## Lost-ship face/point ordering and scratch lifetime

The entry copies its orientation first, then XORs seven into the **last stored
orientation WORD** at runtime `$26A48`. Thus the current coefficient build uses
the copied values; the changed prefix is available to a later invocation. This
is not proof of an independently rotating instance or continuous runtime state.

A signed comparison of scale WORDs at +`$52` and +`$44` selects the order of two
calls: faces then points, or points then faces. With an intact freshly built
scale table these are the negative and positive shift-8 values of cell 2,
`modelViewCoefficientWords_m02`. For `q = signed coefficient ASR 8`, q is
-128..127, so its negation fits and the branch is exactly `-q >= q`.
Faces run first for q>0 (coefficient>=256); q<=0, including coefficients
0..255 that quantize to zero, runs points first. Exhaustively checking all
65,536 coefficient WORDs confirms the algebra without a game run. This is a
quantized ordering predicate, not a claimed world-axis/front-back identity.
The BSRs at source `$26286` and
`$26294` both reach `$2629A`, now named
`BuildAndDrawLostShipFaceSection`. That section writes ten XYZ rows, projects
through last offset 90, and dispatches eleven faces. The other section starts
at source `$2641C`; its direct BSR targets are established, but it lacked a
canonical pre-edit data row for a new name. No interior locator was fabricated.
Native discovery still supplies its actual boundary and calls in the final
listing.

The point section sets `gLostShipPointBuildRemaining` to 22. Each iteration
writes three XYZ WORDs, skips four bytes to the next ten-byte row, decrements
the WORD and repeats while nonnegative. This is 23 rows under the ordinary
helper-return contract, followed by projection through last byte offset 220.
Two masked random selections choose scale entries for each point, and the base
advances by the original scale WORDs between rows. All WORD arithmetic is kept.

A second DBF-inclusive loop draws 23 points. It writes a random low nibble to
only the **first/high BYTE** of `gClippedPointColorWord`, reads the projected
screen pair and calls `DrawClippedColoredPointFourPlanes`. The existing clipped
reader accepts X=27..294 and Y=16..127 before copying that BYTE to the active
color and drawing. A rejected point does not perform that color copy. The low
BYTE of the retained WORD is not newly interpreted.

Each section rebuilds the shared projection inputs before its synchronous
project/draw consumer. Calling the point section after the face section
therefore overwrites that temporary view; the reverse order rebuilds the face
view instead. This describes local caller ordering, not IRQ/DMA exclusion or
global scratch allocation/lifetime. The loop counter is the separate WORD
`[$264FC,$264FE)`, bound with existing `WordValueCell`; it is not part of either
the preceding executable body or the following face stream.

## Remaining limits and useful next question

Three intended draw bodies and their concrete projection/geometry/point
consumers become readable code and bounded fields. Original instructions,
mutable inputs, random call order and clipping stay unchanged. No game run,
state edit, runtime target admission or gameplay patch is part of this pass.

Natural callback selection for these identities, global object-count bounds,
shared-header freshness and concurrent IRQ/alias interference remain separate.
The strongest next question is a concrete consumer/entry in the remaining raw
model families or a missing caller-owned input, rather than repeating these
entry proofs or trying to resolve presentation-only typing counters. Opaque
media assets remain opaque; the overview's unassigned tail remains unassigned.

## Publication counts

| Main measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 219 | 216 | -3 |
| Unclassified bytes | 12,384 | 10,504 | -1,880 |
| Supported record-layout bytes | 45,720 | 46,288 | +568 |
| Blocks with no recorded synchronous inbound | 12 | 15 | +3 |
| Generic labels | 1,395 | 1,398 | +3 |
| Resolved typed operands | 7,024 | 7,281 | +257 |
| Unresolved typed operands | 239 | 239 | +0 |

Exact preimage/final-gate artifacts supply the paired counts without a reporting-only
analysis. The retained report records comparability rather than assuming it.
Generic labels include ordinary generated branch/fallthrough labels; no-inbound
is not deadness. Record extent and new accepted code are not a measured reviewed-code or runtime-byte total.

The 1,880-byte unknown reduction is 1,656 new code bytes plus 224 previously raw
meteorite face bytes. Another 344 previously primitive bytes gain record structure.
Resolved typed operands increase by 257; unresolved operands remain 239. Three
new explicit callback roots have no recorded synchronous inbound edge, and
new native branch labels produce a net increase of three generic labels. These
are retained analysis boundaries, not deadness or failed execution. The two
existing orientation layout names follow their requested root renames; their
fields, extents and provenance are unchanged. No target retry was needed.
