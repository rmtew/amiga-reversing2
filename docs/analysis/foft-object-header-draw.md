# Ordinary object state, shared model prefix and packed draw selection

This pass returns from the representative audio proof to the pending
[object-to-draw boundary](foft-next-rendering-boundary.md). It reuses the original
SPS 0613 cold boot and normal flight controls. It does not inject a state count,
object, orientation, model address or draw invocation. Original captures remain
private; published receipts contain typed values, addresses and hashes.

## Existing types, now checked against actual receiver views

| Receiver | Proven view | Observation and ownership limit |
| --- | --- | --- |
| State A0 | `ObjectStateRecord`, 20 bytes | Source slot 10 at `$4E8E0`, within the existing 64-record declaration |
| Orientation A2 | `ObjectOrientationRecord`, 10 bytes | `$2B9F8`, the corresponding ten-byte **view**; outside the five initialized declared records |
| Action A4 | `ObjectActionRecord`, 20 bytes | Slot 10 at `$4EDE0`; the untyped final four bytes remain hashed, not named |
| Packed output A1 | `PackedObjectViewRecord`, 12 bytes | Row 0 at `$E816`; callback +6 and normal state-byte key +10 remain distinct |
| Shared model prefix | `ModelOrientationPrefix`, 6 bytes | `$26D76`, preceding imported `fShipUnknown1` at `$26D7C`; no private per-object pose allocation |

The source slot is ordinary marker zero/category 12. Its imported model identity
also has other producers; this does not identify the encountered object's
gameplay role. In particular, the imported body remains raw in the reconstructed
source. A sampled address/window match is not general native code admission.

The reusable root-owner projector authenticates the complete main member at the
original handoff and freshly checks its real bytes and current revision at
interpretation time. No replacement-bank epoch is fabricated. It uses canonical
record types, including their existing WORD/UWORD/APTR spellings, and retains
unknown spans. The unbound orientation view is explicitly reported as such;
this pass does not extend five initialized rows into a presumed global array.
See [root observation contracts](../runtime-root-records.md).

## Caller, counters and the three actual prefix writes

The entry at `$2A662` has SP `$B3CA` and return LONG `$ED0`. In the observed
producer body SP is `$B3A4`: a separate accepted-count WORD precedes the saved
36-byte register frame and return LONG. For observed source/output indices i/j,
the checks establish:

* A0 = `$4E818 + 20*i`, A2 = `$2B994 + 10*i`, A4 = `$4ED18 + 20*i`;
* A1 = `$E816 + 12*j`, D4.W = `20*i`;
* D7.W = `N-1-i`, stacked accepted count = `N-i+j`.

Here N=12, i=10, j=0, so D7.W=1 and the stacked count is 2. This is a
caller-scoped observation within the existing state/output declarations,
not a bound for every producer or deployment. The live count `$4F218`, frozen
action-pass count `$2F094`, returned packed count and global render count
`$4E726` keep separate meanings. The initial warmup pass demonstrates why:
live count can be 12 while the frozen snapshot still says 10.

The real `$2A71A` copy produces LONG `$26D7C` at packed +6. The separate state
reload at `$2A720/$2A724` agrees in this sample. Three independently qualified
CPU writes then publish the orientation triple:

| Writer | Destination | Width |
| --- | --- | --- |
| `$2A72A` | `$26D76` | WORD |
| `$2A72E` | `$26D78` | WORD |
| `$2A732` | `$26D7A` | WORD, no postincrement |

Actual write order and values, not endpoint equality alone, are checked in the
receipt. The after-view retains A3 at model-minus-two. This still does not
exclude intervening IRQ/device writes, another row's later shared-prefix store,
or all possible aliases between samples.

## Bounded negative controls

An immediate post-launch pass returned before any callback copy. Its end
diagnostics are not promoted to a successful source observation. Waiting for the
next ordinary builder produces the full chain above.

The unsteered replay returns one packed row. After transformation/culling it
has signed XYZ `(255, 0, -419)`, callback `$26D7C`, state key 200. The unique
callback/key pair survives from the captured producer output, and the small
backup contains the actual `16*N = 16` source bytes. A twelve-byte packed
record is not thereby a sixteen-byte record. The helper reaches `$E814`
before `$E7B2`, rejecting negative depth; that run does not reach the call.

The existing 64-tap Hartley alignment route also rejects this ordinary row,
now `(255, -741, -117)`. Planet alignment is not object alignment. Both runs
retain the failed phase/status rather than consuming its diagnostic capture or
borrowing an invocation from a later frame.

The further-turn recipe uses only a bounded continuation of the same ordinary
pitch taps. It omits the now-inapplicable planet-alignment assertion and
acceleration, and makes no heading or successful draw claim in advance.

## Completed natural call and return

The further turn succeeds, with **321 retained successful anchors**. Its
[typed receipt](foft-object-header-draw.json) joins the same source slot 10,
state key 200 and callback `$26D7C` through the builder output, transformed/cull
input, selected row, separate callback reload, actual call and return. There is
one accepted packed row, so this case exercises the singleton draw arm rather
than claiming a multirow sort or restore.

| Stage | Actual frame / result |
| --- | --- |
| Builder entry and header publications | Frame 6292; N=12, i=10, j=0 |
| Returned producer row | Signed XYZ `(-761, 0, -256)`, callback `$26D7C`, key 200 |
| Post-transform draw input and selection | Signed XYZ `(255, 6, 760)`, same callback/key; positive frustum and near depth |
| Small snapshot | 16 bytes from `$E816` to `$EB16`, identical actual capture prefix |
| `$E80E` | Frame 6293, A1=`$26D7C`, A0=`$E816`, SP=`$B38A` |
| `$E810` | Frame 6295, SP still `$B38A`; all 64 saved frame bytes agree |

The three prefix writes occur at CCK 447,084,939 / 447,084,947 / 447,084,955.
All three values are zero, matching both the observed orientation triple and
the prefix at the call. The receiver's captured 64-byte window matches the
pinned main-member bytes. Neither equality establishes continuous freshness
or turns the still-raw imported body into an admitted native function.

Live/frozen/render count endpoint samples across the callback are respectively
12/12, 12/12 and 1/1. Backup preservation across the callback was **not** captured;
the earlier backup equality is kept separate. The outer MOVEM restore at
`$E810` has not yet executed at that stop, so the receipt does not claim restored
registers merely from intact saved bytes. The callback itself changes A0/A1 to
`$769C8`/`$15BD0`. A0 has no matching declaration in this crosswalk; A1 matches
the existing first `ProjectedVertexRecord`. These endpoints do not establish
which intermediate matrix/storage views were used. There is no new allocation
or active projection-count proof: only one projected record is declared at
that root, and the capture is not used to expand it.

No new target type or per-slot reference was needed. Existing state, action,
orientation, packed-view and model-prefix types are reused with their current
bindings and gaps; generated assembly and all target exports remain unchanged.

## Reproduction and remaining boundary

Generate a recipe with `foft_object_draw_scenario --output <private-json>`.
`--aligned` selects the established Hartley control route; adding
`--extra-pitch 64` instead stops after its original 64 pitch taps and continues
another 64 bounded taps while stationary. Run only through the documented
`copperline_session --original-media-prefix foft` with the pinned original
inputs and a fresh private state directory.

`foft_object_draw_receipt` takes that result, exact recipe, canonical target and
the full verified main-member file. Supply matching route options. It rejects
broken cursor/count/stack lineage, a different writer or width, wrong member
bytes/revision, changed controls, missing snapshot coverage and ambiguous row
joins. Successful phases before a bounded failure remain partial evidence;
failed diagnostics never become successful captures or a disk verification.

The actual near call is `$E80E`, its reload `$E7B2` and return `$E810`. Any
closure must retain the same selected row and its state-byte key through the
real draw, not merely encounter the same shared callback address. The static
four-candidate count/record-transport proof, continuous shared-header freshness,
other modes and wider CPU/IRQ/DMA effects remain separate obligations.

The next executable boundary is inside this now naturally reached receiver:
connect its real target entry and matrix/projection/raster calls
back to the retained outer frame. `$26D7C` is still raw source and has no
accepted instruction key for a canonical entry breakpoint. Do not invent one
or treat this receipt as static admission. The subsequent
[actual-entry observation](foft-object-entry.md) uses the existing JSR stack
access observer and closes that sampled entry without inventing a breakpoint.
The native record-transport/admission and broader memory-effect obligations
remain. No new disk or ROM input is missing.

The [verification receipt](foft-object-header-verification.json) records fresh
deterministic regeneration, both assemblers, every disk placement, unchanged
assets and focused/broad checks separately from the original-media runtime.
