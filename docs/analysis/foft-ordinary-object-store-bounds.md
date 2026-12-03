# Ordinary-object point/scale bounds and rendering synthesis

This closes the four specific indexed-store premises left by the
[face/span input pass](foft-face-span-tail.md), for the stated caller and sampled
inputs. It reuses the accepted native snapshot and the existing original-media
full-slot sidecars; no additional game execution or forced state is needed.
The full byte-bearing main and owner revision are checked again. The published
receipt contains source coordinates, hashes and counts, not original bytes or
private capture paths.

## Exact local bounds

| Writers | Native control and input witness | Half-open destination span |
| --- | --- | --- |
| `$1988E/$19894` | A2=`$1858C`; D6 starts at zero and advances four; each of the ten sampled faces has four vertices; D5 decrements to zero before repeating | `$1858C..$1859C`, eight WORDs per collected quad |
| `$EEA2/$EEA6` | D1 visits 12,10,8,6,4,2,0; stores are +D1 and +14+D1; A0 unchanged in helper | 28 bytes per supplied A0 |
| All nine scale invocations from `$EE18` | Root `$EEB0`; block offsets 0,84,168,28,112,196,56,140,224; eight BSRs followed by the ninth fall-through invocation | `$EEB0..$EFAC`, exactly 126 WORD stores |

The scale address bound needs no coefficient-value assumption. Sign extension,
arithmetic shifts and WORD negation also explain the observed seven positive/
negative pairs per block. The checker validates the caller's operand roots,
loads, call/return continuations, helper counter and lack of root clobbers.
The point contract checks the source/destination indexed widths, counter writers,
loop edges, count-driven collection and register-save set around the raster call.
It does not create a manual receiver or generalize the four-vertex caller to
arbitrary mutable face records. Other callers may have different counts.

## Complete retained transfer checks

Re-projecting four narrow operand windows from the original JSR profile retains
all 1,179 matching transfers, with zero omitted matches or dropped samples.
Every freshly read sidecar matches its original recorded hash. The scale range
has exactly **126 CPU WORD writes**: every cell once, in the nine-block/two-store
loop order. All observed half-scale and negated-pair relationships agree.

The independent face-entry profile has 664 matching transfers and the same
complete **40 CPU WORD point-write sequence**. Captured face and projected-row
inputs select face indices **3,4,7,8,9** and reject five others. The native facing
subtraction at `$19864` is WORD-sized; the branch tests that WORD result, not a
full LONG cross product. The sample's differences and result fit signed WORDs,
so its arithmetic check needs no wrap assumption. Index 9 has result zero and
is still collected. “Selected” means the source branch accepted it, not that
it produced visible pixels.

The entire ordered point sequence matches the captured projection data and
four offsets of each selected face, including all intermediate words. It is
not just an endpoint/hash comparison. Both profiles have no writes to the
sampled 120-byte face list. These projections count actual writes in the named
windows; they are not an inventory of arbitrary writes outside those windows.
No new capture or profiler configuration was executed.

## Producer-to-presentation result

The existing normal-control evidence now joins:

1. State slot 10, its separate callback copy/reload and shared orientation-prefix
   writes, through post-cull packed selection to the actual `$E80E` call.
2. The accepted `$26D7C` receiver, nine scale blocks, twelve-row geometry and
   projection, ten source faces, and five collected quads/40 point words.
3. The existing clipped edge, mask-fill/cleanup and four-plane submit contracts,
   with recorded framebuffer activity, ordinary `$E810` return and bank change.
4. The following frame's first view overwrite, independently attributed to
   `$2A6D2` in `BuildPackedObjectViewRecords`: state slot 3 to output row 0.

That last write is reuse by the next producer after return, not evidence that
the completed raster callback corrupted its input. The prior replay also records
sixteen view WORD writes and one count WORD write in the specifically targeted
old stop tail; it does not attribute every one of those later writes to the
first writer. Equal callback endpoint snapshots remain endpoint observations.
The geometry's different roots and the backup's 16*N copy are not merged into
one allocation, record stride or lifetime.

## Limits and next concrete source unit

| Established | Still conditional or unproved |
| --- | --- |
| Four local indexed writer bounds above; actual 126 scale and 40 point transfers | Code/register preservation and all mutable roots outside the checked caller/interval |
| Actual ordinary object's selected callback, source conversion and normal return | A closed set of all state-derived callback values, global live-count bound, or transitive alias exclusion |
| Exact old-tail replay and first subsequent producer attribution | Every later count/backup writer; IRQ stack effects, arbitrary indexed writes, active DMA quiescence and hardware-visible output |

Another broad trace of the same invocation would not settle those general
premises. The [following auxiliary geometry source unit](foft-auxiliary-model-geometry.md)
now reconstructs the **15-pair list at `$2727A..$272B6`**, the **ten quads at
`$26FCE..$27046`**, their admitted readers and the receiver's three geometry
sections through normal scoped declarations. The encoded vertex/endpoint
indices are scalar projected-row byte offsets. The next
unreconstructed auxiliary receiver is `fShip_29b16`, with explicit object-field
writers at `$2A0D4` and `$2DED4`; a qualified normal call must establish its
entry before native admission. No ship identity or general callback closure
follows from the immediate LONG values alone.

## Verification and reproduction

`foft_object_bounds_receipt` takes the exact original-JSR and face-entry
result/recipe pairs, the canonical owner/member and its accepted native snapshot.
It reuses both existing qualified receipts before deriving the new projections.
`foft_object_store_bounds` checks operands and arithmetic only; it is not another
instruction decoder, solver, renderer or admission path.

The observation/source snapshot is owner revision
`2b80333f226489ba29fc32e9a5022930ff63c7ec9286925dd4828351dd8ccf35`.
This proof-only checkpoint changes no generated package or INCBIN: the exact
native/vasm and five-placement/287-sector full-media build at that same revision
remains the applicable build evidence, not a newly claimed disk run. The two
known scalar-footprint `[partial]` and alias/ORG baselines are outside this suite.
The selected broad suite passes **1,940 tests**, with two optional skips and the
pre-existing missing review-document test deselected.

A complete positive receipt replay exposed a reporting regression in the previous
refactor: `summarize` used the moved local `phases` after qualification. It now
reads those phases from the already qualified runner. Both new hit/timeout tests
fail with `NameError` against exact preimage `820d8ba4` and pass with the fix.
This is separate from the historical baselines and does not change runtime
qualification, controls or captured observations.
