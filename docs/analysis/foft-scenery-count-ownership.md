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
| Outer work snapshot | Scenery copies 3,200 bytes from `$15BD0` to `$4AF80` before the outer 60-byte register save, restoring them after the scan | Distinct source, backup and frame from the small snapshot. Its survival is not implied by checking the small backup. |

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
invocations. The subsequent [linked Variant3 replay](foft-variant3-return-scanner.md)
now follows that later callback through its own first miss and second group;
it preserves the physical twelve-byte versus ten-byte distinction.

## Subsequent natural count and snapshot witness

The [filtered observation](foft-scenery-count-ownership-observation.json)
records 229 successful canonical phases from a fresh original-media boot.
The actual Variant3 prefix repeats. At frame 10473 the next `$4AEA6` stop has
D7.W=1 while the old global still holds 2. A confirmed CPU range watch records
the original **WORD store of 1** at `$4E726`, attributed to PC `$4AEA6`;
the paused PC is `$4AEAC`. Both PCs match pinned source bytes. The subsequent
capture reads global 1. This is a real writer observation, not a value inferred
from a matching endpoint.

The following helper's first capture has count 1. The bounded search then
qualifies its third visit at frame 10480 with D7.W=N=2 and global 2. It does
not pretend this is the same invocation as the first watched store:

| Stop | Actual result |
| --- | --- |
| `$E6E8`, helper input | N=2, SP=`$B382`, return LONG=`$4AEB2` |
| `$E706`, snapshot complete | D6.W=2; source/destination advanced 32 bytes; backup equals input view |
| `$E778`, restore reload | Global M=2; same helper SP and enclosing return |
| `$E780`, restore start | D7.W=1, A0=`$EB16`, A1=`$E816` |
| `$E78C`, restore complete | Both cursors advanced 32 bytes; restored view equals input |
| `$4AEB2`, enclosing return | SP=`$B386`; checked backup and restored view still agree |

This closes **sampled N=M=2** and actual snapshot/copyback for that later
invocation. It neither recovers the unobserved input of the earlier Variant3
invocation nor proves which callbacks the later invocation actually calls.
The checked 32-byte prefix fits within the 64-byte captures. The helper's source
and backing views are not retyped as sixteen-byte objects.

## Following four-frame bus interval

After the enclosing return at frame 10480, the profiler commits frames
10481–10484, the first marked partial, and stops at 10485. These labels are
retained separately from the arming stop. All 284,204 slots and their sidecar
extents pass the existing parser; no matching records are omitted and the
profile reports no dropped samples. The public summary uses corrected
`copperline-1.0.0-address-v2` semantics, independently re-decoded from the
retained sidecars after the framework fix.

The selected count/view/backup windows contain only CPU accesses in this
interval: two count reads, one WORD count write of 1, nine view WORD writes,
and eight backup WORD writes. Those eight physical writes cover sixteen
bytes, not eight architectural LONGs. This observes normal reuse of the small
snapshot after the checked restoration; it does not make that snapshot immutable
across frames. No non-CPU transfer intersects these three bounded windows in
the recorded interval. The 98 CPU custom-register records have **unknown
direction** under the pinned emitter; they are not reported as proved reads.

This interval begins after the earlier callback and restoration. It cannot
establish their continuous memory preservation, outer 3,200-byte backup
survival, all-input callback behavior or universal interrupt/DMA ordering.

## Reproduction and probe correction

Generate a fresh private recipe with
`python -m amiga_reversing.tools.foft_count_ownership_scenario --output <fresh.json>`.
Its JSON SHA-256 is
`b7c9a13b8d4f82f50f5fe506f06a6b7e19a3e98f04be2e50bf1fc09742c0d255`.
Run it through the documented `copperline_session --original-media-prefix foft`
command with the pinned original inputs and a fresh state directory. It adds
no input events or state injection to the existing levelled recipe.

The first draft unnecessarily guarded `$4AF62` while searching for a new row
invocation. It repeated all 222 prefix phases, then stopped at that normal
work-window return before arming a watch. The corrected probe permits ordinary
row returns between invocations while retaining the abort/mode guards and
strict enclosing-return guards inside the qualified snapshot/restore. A focused
regression preserves that distinction. No runner guard or permission is relaxed.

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

## Corrected outer-window source address

A subsequent operand recheck caught an error in this summary and its compact
JSON: the source starts at `$15BD0`, ending at `$16850`, not `$15084..$15D04`.
Both LEAs at `$4ADF0/$4AF6A` select `$15BD0`; `$4ADF6/$4AF66` select the
backup `$4AF80`. The existing `tools.foft_near_scenery_audit` already checked
those roots correctly and was rerun against the pinned complete member and
byte-matching native rows. The receipt now derives this span from that checked
result. No game instruction, original annotation, or mesh-translation receiver
facts at instruction PC `$15084` are changed. This corrects the summary; it is
not a newly found game buffer defect or an alias-lifetime proof.
