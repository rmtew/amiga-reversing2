# Object steering readiness and the indexed action consumer

This source-only pass follows the Fusion indexed action write into its ordinary
consumer and the steering writer that prepares the same gate. It does not add
a proximity-hit witness or replay expiry. No qualified short checkpoint at the
current revision reaches that hit; earlier flight/expiry checkpoints retain
their own revisions and cannot silently be rebound.

## Three different receivers

`FusionSelectIndexedActionRecord` selects action storage plus signed D6.W.
The original first-state categories 10/12 can write FFFF to that action's +12.
This is distinct from the marked tracked state and from the first state held
in A1. It is also distinct from the optional removal bookkeeping receiver.

`UpdateNearbyObjectActions` walks paired state/action rows in 20-byte steps
using the frozen `gObjectActionPassCount`, rather than extending the pass to
include subsequently appended rows. State+12 must be zero; action+12 must be
FFFF. Thus equal bit patterns have opposite admission roles in separate
records. The existing ObjectStateRecord and ObjectActionRecord remain separate.

Category admission is 0, 3 or 12, or category 10 with model pointer 159100
($26D7C). Action+14 must be nonzero. Per-axis relative displacement combines
signed coarse-origin differences shifted by 14 with signed local differences;
absolute LONG comparisons then require each displacement no greater than
8000, preserving the original arithmetic. A view-record lookup and subsequent
random/mode/effect-specific gates remain. A Fusion gate store alone proves
neither eligibility nor a rendered or damaging effect.

## Steering builds the gate

The recognized `ObjectMotionSteerToReference` chain initializes action+12 to
000F, then updates orientation WORDs +0/+2 using step WORD +6. These are neutral
first/second angle names; this pass does not infer world axes or a global step
bound. Both updated angles are masked to 511.

| Arm | Additional gate bits |
| --- | --- |
| First angle already equal | 00F0 |
| First angle positive difference within step | 00F0 |
| First angle negative/subtract, including arrival | none |
| Second angle already equal | FF00 |
| Second angle difference within step, either direction | FF00 |
| Second angle still beyond step | none |

The first-angle subtract arm's omitted OR is an exact source observation. It
can leave the gate incomplete on that pass; this is not a demonstrated visible
bug, a proof that the branch is reached for a particular object, or a proposed
behavior change. The next invocation may take different comparisons. FFFF is
reached only when the executed gate arms supply all required bits, or another
writer (including the category-qualified Fusion path) stores it directly.

The nine scoped branch names expose this entire stepping chain. Two comments
bind writer and consumer semantics without adding callback edges, layouts,
register seeds, live count bounds or manual address references. Existing typed
records and their provenance are preserved.

## Locator precheck

Before the batch, each action context was taken directly from the saved current
inspection, not from a command preview. The local check required exact context
equality, current revision/projection hash, selected and analysis member main,
owner artifact SHA-256, source offset and row kind. Every command had to be
present and enabled. Both comments passed the existing native metadata codec
and its 191-byte bound before submission.

That exact comparison would have caught the previous request's extra top-level
`element_kind: null`: the preview context is not the inspected context. No
stale revision is refreshed automatically and no locator guard is removed.


## Verification and cost

The [filtered receipt](../validation/foft-object-action-readiness.json) binds
revision `e36f1762b8bb2f18f7498e00e306f91fd7c854fe2978b05221b3d566c7e540b3` and source package
`8a6c76be2f07a35c73291f8a373c3234a9cf7eb2be33162ae3d8cf71a0b3aefa`. Native deterministic regeneration
and independent native/vasm assembly match the original owners. All four direct
and one embedded placements pass independent re-decode; 287 regenerated sectors
produce the original-identical IPF. All 37 assets, other members, imported facts
and prior journal prefixes are unchanged. Fresh fact materialization reproduces
the changed source. The exported listing is tested through its normal build.py.

The preview-context guard is a separate reusable change: reject the known-invalid
display-only field before entering the mutation scope. Existing failure cleanup,
revision, byte authentication, ownership and native exact-context checks remain.
Synthetic single/batch null/non-null cases prove no native artifact access, no
mutation and retained preimage reuse after correction. The focused suites pass
39 tests and the disk-set state suite passes 28. During development an incorrect
fixture import and then the outer cleanup interaction were caught and corrected;
there were zero failed target requests.

Inspections took 112.67 seconds; accepted validation
took 570.97, including 503.72
for changed candidate projection and 1.43 for assembly.
The pre-edit native artifact was reused. The single independent final gate took
472.79 seconds. No new batching/cache benchmark or duplicate final
member verification was run. The known scalar-footprint [partial] and address-copy
baseline failures are unchanged and not rerun. No runtime hit, visible effect,
continuous callback preservation or complete alias closure is inferred.
