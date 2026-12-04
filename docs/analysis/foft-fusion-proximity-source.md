# Fusion proximity: four distinct receivers

This is a source reconstruction of the separate proximity branch, not another
expiry run. The [first Fusion update](../runtime/foft-fusion-tracker-lifecycle.md)
observed different origin tuples; no proximity hit was qualified there. The
[normal expiry](../runtime/foft-fusion-natural-expiry.md) remains its own result.
The established local flight and Fusion docked checkpoints bind older member
revisions; none is an eligible short proximity checkpoint for this pass.
No state is rebound, no lifetime sequence is replayed and no guest values are
edited to manufacture a hit.

## Caller, predicate and receiver transport

Installed type 5 dispatches `UpdateFusionChargeAndProjectile`. An active tracker
and nonnegative count-minus-one enter `FusionBeginProximityScan`: A0 is the saved
tracker address R, A1 is fixed state root B, D6 is zero, D7 is live count minus one.
`FusionCompareCursorAgainstFirstState` skips equal A0/A1, requires three matching
origin WORDs, then uses the original WORD subtraction/conditional negation and
signed comparisons 240/220/240 for local components. The original truncation
and sign behavior is preserved, without replacing it with unrestricted distance
arithmetic or inferring a gameplay hit.

On each miss, `FusionAdvanceProximityCursor` advances A0 and D6 by twenty;
A1 remains fixed. After k misses, direct routine flow therefore has
A0=R+20k, A1=B, D6.W=low16(20k). No callee is invoked in this comparison/miss
loop. There is no model/category test qualifying each advancing cursor before
the match; later scanned rows are not thereby proved to be Fusion objects.
This local relationship does not prove global count bounds, interrupt
preservation or that every scanned physical row is an active object.

A matched path has four distinct receivers:

1. Current A0 state: mark WORD +12 `$FFFF`; clear the separate tracker active
   WORD. The tracker pointer/count are not rewritten here.
2. Held A1 first state: category 7 becomes zero; category 1 becomes three.
   D0 retains the original category for the subsequent action-special tests;
   it is not a reread of the modified category. If the first state remains
   unmarked and reaches ordinary category dispatch, new category zero selects
   `ObjectMotionSteerToReference`; new category three selects
   `ObjectMotionTurnCategory3`. A later marker or mode guard can still skip it.
3. `FusionSelectIndexedActionRecord`: A0 becomes action root plus signed D6.W.
   Original category 10/12 can mark action +12; category 12 also sets its flag.
   The action index is k, not the tracked row index plus k.
4. `FusionApplyNegativePoolRemainder`: a negative reserve result passes D6.W to
   `MarkObjectForRemovalAndBookkeep`, selecting state B+signed D6.W. This is not
   necessarily the current matched cursor or the held first state. Otherwise
   the existing sound-9 arm runs before `FusionHitHandlingReturn`.

`FusionDebitPoolBySignedSide` forms the WORD debit `grade << 5`. D1 retains the
signed local1 WORD difference before its conditional negation. Negative selects
action pool +0; otherwise +2. A negative low-WORD subtraction result is clamped
to zero and retained as D3; only that remainder is added to reserve +6. The
encoded WORD/sign operations, rather than an unbounded financial or damage
model, define this contract. No action write is newly observed at runtime.

For the prior measured launch R=B+5×20, a **conditional** hit after one miss
would mark physical state six, read/change category at state zero, debit action
one and potentially invoke bookkeeping for state one. This example states the
source index relation; it does not establish a reachable matching row, a hit,
a bug, intent, compaction or reuse. Scanned slots beyond the live prefix are not
promoted to active objects.

## Restored source and remaining evidence

Eight existing branch labels now name this complete scan-to-hit handling chain,
and one existing authored comment states the signed side/pool/remainder contract.
No new entrypoint, callback target, type, register seed or memory reference is
forced. Code/data text is unchanged after label substitution, original journals
and all assets are preserved. The buildable listing uses the same verified bytes.

The exact remaining live premise is a naturally qualified proximity match with
the cursor, fixed-first-state origin/local WORDs, D6 and active tracker recorded,
followed by the actual marker, category/action effects and ordinary return. A
count or expired marker alone cannot establish that path. Current local receipts
cannot supply such a checkpoint, so this pass stays source-backed.

## Why the comment-only batch fell back

The earlier three-comment transaction was rejected **from the fast path**, not
from normal editing. Its anchors and provenance remained intact. Read-only
inspection identifies three concrete single-edit boundaries:

- `disk_member_artifacts.existing_authored_comment_edit` requires exactly one
  prepared `create_manual_comment` action.
- `CListingArtifact.comment_projection_payload` requires exactly one differing
  existing comment and rechecks the compiled policy/provenance.
- Native `platform_file_facts_v2_listing_artifact_comment_projection_json_alloc`
  accepts one section/offset/before/after tuple and clones/replaces one frozen
  render-plan row.

Thus removing the Python batch-count check alone cannot project a batch. Calling
the native single-edit function repeatedly against the same immutable baseline
would produce separate one-edit packages, not a safely composed result. A proper
extension needs checked native multi-row projection plus exact metadata/policy,
unique-point/provenance, source/backend/settings checks and clean-parity tests.
That exceeds a trivial dispatch repair. No new benchmark, cache, daemon, native
ABI or guard change is introduced here; normal candidate and independent final
verification remain in place. This game pass also changes labels, so a
comment-only projection would not apply even with batch support.

## Verification, corrected request and cost

The [filtered receipt](../validation/foft-fusion-proximity-source.json) records
the nine normal scoped actions, protected metadata/journal checks and one
independent final gate. Native and vasm match all three assembly owners; bank 9
remains a shared main slice. All four direct plus one embedded placements pass,
287 sectors are regenerated, independent re-decode succeeds and rebuilt media
matches original SHA-256
`da33fc1e068d73078094fc4cb6f72ab69a9c2f30f4094b8321033aedb6237b93`.
All 37 INCBINs and other members are unchanged. Fresh fact materialization and
derived checkpoints reproduce the new annotations without adding raw bytes.

One initial label request used the command preview context, which included
`element_kind: null`. The exact-context guard rejected it before mutation.
This is **separate from the prior three-comment fallback**. The target revision
and journal were checked unchanged, then the saved canonical inspection
contexts at that same revision were used. No locator or revision check was
removed. The rejection took approximately 10.96 s by file timestamps, but also
released the resident preimage, costing a **472.46 s** rebuild in corrected
preflight. Accepted validation therefore took **999.22 s**, including
**466.95 s** candidate projection and **1.53 s** candidate assembly. The final
independent gate took **463.95 s**. There was no additional benchmark or
repeated full gate. One comment-length preflight correction occurred before RPC.

The existing native comment codec and the protected-source/type/journal/asset
checks are the focused checks for this target-only edit. The two known
scalar-footprint/address-copy baseline failures are unchanged and not rerun.
No live hit, visible effect, compaction/reuse or general alias/callback lifetime
closure is added by this source pass.
