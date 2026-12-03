# Scenery count and snapshot ownership

This joins the source contracts with the natural Variant3 entry/return and
restore witness. It describes the canonical `amiga_raw_foft/main` member at
revision `20621bfa1a7e5b83a8a09975d30a88171e0496ba43d87edccc533267fa478a35`.
No instructions, typed record ownership or game behavior are changed.

## Three count roles, two independent snapshots

| Role | Producer and consumer | Lifetime / limitation |
| --- | --- | --- |
| Input N | Scenery's transform/cull leaves D7; `$4AEA6` writes its WORD to `$4E726`; `$4AEAC` calls `$E6E8` with D7 | These adjacent instructions agree under intact ordinary execution. This is a caller protocol, not a global invariant. |
| Ordering cursor | `$E6EE` retains N in D6 during the call-free snapshot; later D7 becomes `12*(N-1)` | The callback's D7 is a byte offset. It cannot recover input N after arbitrary callback effects. |
| Restore M | `$E778` rereads the mutable WORD at `$4E726`; `$E780..$E78A` copies four LONGs per iteration | The helper does not restore from retained N. M must be established separately; it is not an argument saved in the 64-byte register frame. |
| Small snapshot | `$E6FA..$E702` copies `16*N` bytes from `$E816` to `$EB16`; the multi-row epilogue copies `16*M` back | A shared snapshot view, not a recursive allocation, immutable object or sixteen-byte packed record format. N=1 bypasses copyback. |
| Outer work snapshot | Scenery copies 3,200 bytes from `$15084` to `$4AF80` before the outer 60-byte register save, restoring them after the scan | Distinct source, backup and frame from the small snapshot. Its survival is not implied by checking the small backup. |

The helper tests signed N before the backup. M is later decremented and used by
a body-first DBF loop without the same positive check. Thus a reloaded zero has
a different static consequence; neither a reachable zero nor a gameplay defect
is established by that observation. No such state is manufactured here.

## Named direct writers are contextual

The existing `tools.foft_draw_lifetime_audit` was rerun against the complete
hash-verified member and its byte-matching accepted native instruction rows.
Its direct-width inventory still finds exactly these eight absolute WORD
stores, all from D7:

| Store PC | Source path | Meaning at this store |
| --- | --- | --- |
| `$F0E` | Ordinary flight construction/cull | Post-cull count; shared state/overlay work runs before the later draw. |
| `$C646` | Gated `MaybeRebuildObjectsForOverlay` | Rebuild/cull result under `$4E712`; overlay work is not memory-pure. |
| `$2C00A` | `TitleRoundObjectFrame` | Pre-cull count; do not borrow scenery's post-cull contract. |
| `$2C286` | `TitleContractingRoundFrame` | Pre-cull count, likewise distinct. |
| `$47544` | Hartley own-model display | Count after its separate transform/cull. |
| `$49BCA` | Automatic takeoff display | Count after its own transform/cull. |
| `$49CAE` | Automatic landing display | Count after its own transform/cull. |
| `$4AEA6` | Scenery descriptor row | Post-cull count immediately before the shared draw call. |

`UpdateViewStateAndDrawOverlays` saves/restores fifteen registers, including D7,
but can reach `$C646`. A caller's restored D7 and the global WORD are therefore
different state channels. This source structure alone does not prove that an
ordinary-flight invocation actually enters that gated rebuild or that its new
count differs. It does prevent assigning one universal meaning to the global.

This inventory excludes indexed/bulk and unresolved writes. Existing callback
and interrupt source certificates remain conditional on their receiver, input,
frame and installed-code premises. They are not promoted to global alias,
callback-target or DMA closure.

## What the natural Variant3 witness establishes

The [levelled multi-row observation](foft-levelled-multirow-entry-observation.json)
checks current count 2 at the actual Variant3 call, entry and return. It then
independently observes M=2, both copy cursors advancing 32 bytes, unchanged
sampled backup and restored view bytes. Input N for that invocation was not
captured. The ordering-loop return proves the multi-row arm, not an unobserved
N=M equality.

The downstream scanner reloads the global again at `$4AEB8`; it reads XYZ
through a twelve-byte window and advances ten on a miss. Neither copyback nor
this count map converts that physical layout. The previously observed +10
cross-boundary scan and the later actual Variant3 callback are distinct sampled
invocations until linked by a new observation.

## Next bounded observations

Follow the established natural level-off route to its Variant3 restore, then
observe the next original `$4AEA6` count store, the actual `$E6E8` input, and
the following restore reload/init/completion without admitting a different
enclosing return. A CPU access watch can attribute that actual store; matching
snapshot values alone cannot.

A separate four-frame full chip-bus interval after the enclosing return can
distinguish real CPU, Copper and other DMA activity in the selected count,
view, backup and custom-register windows. Its negative results apply only to
those windows and frames. It cannot establish the complete earlier callback
lifetime, every display mode or a universal interrupt/DMA order.

## Recheck at this checkpoint

The [compact source receipt](foft-scenery-count-source.json) records the eight
stores and distinct copy/frame contracts without embedding original member
bytes. The existing source audit checked all 30,616 supplied accepted
instruction rows against the complete pinned member before interpreting them.
The draw-lifetime, record-copy, interrupt-frame, IRQ-write, bus-trace and approach
scenario tests passed **158 tests**.

The normal Restore build was rerun with the original IPF. Its receipt is
byte-identical to the [existing source verification](foft-natural-approach-source-verification.json):
native and vasm agree for boot, main and music-5; shared music-9 remains the
assembled main slice; all four direct placements plus the embedded placement
independently re-decode; 287 regenerated sectors produce the identical IPF.
All 37 existing INCBINs and public export identities remain unchanged. This is
source/media equivalence, not runtime testing of rebuilt media. The unrelated
recorded scalar-footprint and alias/ORG baselines were not changed or rerun by
this focused check.
