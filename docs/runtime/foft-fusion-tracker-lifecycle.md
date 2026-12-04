# Fusion tracker update and removal ownership

This milestone follows Fusion's own launched row, not the separate Sand
Dispenser or Drone tracker. The same authenticated docked root and reviewed
150→4,040 credit-only fork provide the normal purchase/install/departure/launch
prefix. There are no tracker, timer, object, count, orientation or register
edits. The callback witness is not replayed as an observation phase.

## Observed result

The [filtered receipt](../validation/foft-fusion-tracker-lifecycle.json) records
one complete bounded attempt, with no costly execution retry. The staged run
reaches the first ordinary update and scan but intentionally ends **incomplete**
on `frame_budget_completed_no_access`; it does not qualify a removal witness.

Launch again loads count five and row `$4E87C`. At the next `$2E6FA` entry,
the saved tracker still names that row, installed types read `[1,0,5]`, and the
actual stack return LONG is `$2DFE2`. Countdown **11→10** takes the non-recharge
path: lifetime stays **200**. At `$2E772`, A0 is `$4E87C`, A1 `$4E818`, D6=0,
D7=5 and live count six. This is a sampled receiver relationship, not proof
through every intervening IRQ or all future row reuse.

The captured A0 origin tuple is `(2594,200,26336)`; held A1's is
`(2591,203,26335)`. Thus the first origin-equality input already differs. The
source would reject that row at `$2E780` if these values remain through its
immediate reads; this attempt does not separately trace that branch or all
later scan rows.

The filter-confirmed CPU watch covers CCK **206,944,322→249,535,130**, frames
**2912→3512**, and records no CPU write to `$2DE5C.W`. At the endpoint, active
is still `$FF00`, tracker pointer `$4E87C`, count six, lifetime **193**, charge
**7**, and countdown **1**. The timer/charge endpoints agree with the source's
recharge-gated progression, but seven individual ticks were not captured.
The watch does not cover DMA engines, other fields or writes outside its window.
The planned dispatcher-return phase is not executed after the negative watch.

The preceding fresh clean control passes. The edited process then restores the
untouched baseline, checks saved CPU/source identity, credit 150 and unchanged
snapshot. Funding remains the only host edit. No state is forced to create a
removal.

## Ordinary caller and first update

The ordinary flight caller draws depth-ordered object views before calling
`UpdateInstalledShipSystems`. That dispatcher reads the first unnamed, secondary and
tertiary type WORDs and calls `systemUpdateEntries[type]` for nonnegative values.
Entry 5 is `UpdateFusionChargeAndProjectile`, runtime `$2E6FA` / source `$2DEFA`.
A tertiary call returns to `$2DFE2` before the dispatcher's shared register restore.
This is a source order, not an IRQ/DMA or universal frame-order claim.

The launch tracker is a saved state-address LONG, lifetime WORD and active WORD
at `$2DE56..$2DE5E`. The launch writes the actual pre-increment row address,
lifetime 200 and active high BYTE `$FF`; it clears charge. The first update must
check the saved address against that same launch's measured row. A pointer
field is a current receiver, not allocation ownership or a lifetime guarantee
through future compaction and reuse.

## Two distinct removal paths

1. `$2E6FA` decrements the recharge countdown WORD. Only a negative low-WORD
   result enters `$2E708`: reload `15 - grade`, increment/cap charge, then
   decrement lifetime at `$2E730`. A negative result clears lifetime, clears
   active at `$2E740`, loads the saved tracker address into A0, and marks its
   WORD +12 `$FFFF` at `$2E74C`. The active test follows these writes. The saved
   receiver's validity is a separate premise; active is not tested first.
2. An active scan loads A1 with the first physical state root `$4E818`, D7 with
   live count minus one, D6 with zero and A0 with the saved tracker pointer.
   A negative D7 returns. Otherwise `$2E772` skips equal A0/A1 and compares three
   origin WORDs. Local differences use WORD subtraction, conditional WORD
   negation and signed comparisons against 240 / 220 / 240. This is the exact
   encoded predicate; it is not an unqualified mathematical absolute-distance
   test at overflow or the `$8000` corner.

On a miss, `$2E872` increments **A0 and D6** by twenty and DBF decrements D7.
A1 does not advance. Therefore the source does not scan fixed projectile A0
against successive A1 candidates. With launched row index five and live count
six, an uninterrupted all-miss scan would inspect physical rows five through
ten against row zero. This conditional address calculation does not claim all
those rows are live objects or infer a general count bound.

On a match, `$2E7DC` marks **current A0 +12**, and `$2E7E2` clears active. That
can be a later physical row rather than the tracker's original row. Subsequent
category reads/writes still use held A1 (7→0, 1→3). The action receiver becomes
`objectActionStateStorage + signed D6.W`, without adding the launched-row offset.
Grade shifted by five debits one action pool according to the retained local-1
sign (negative chooses +0, otherwise +2), clamps it to zero and applies its negative remainder to reserve +6. A
negative reserve invokes removal bookkeeping with D6 as the state offset;
otherwise sound 9 is requested. These are separate source receivers, not one
aliased ownership declaration or an observed damage outcome.

For stable grade one and no competing writes, reload 14 gives fifteen update
calls per recharge tick. Lifetime 200 needs **201 qualifying decrements** to
reach the expiry branch. That is not a measured frame count, and proximity may
clear active earlier. Inactive expiry, broad aliases and future saved-row reuse
remain outside the sampled first-update proof.

## Reproduce one bounded question

The source-only fragment `runtime/scenarios/fragments/foft-fusion-tracker.json`
pins the previous Fusion recipe. Retain through `fusion_dispatch_return`, keep
only input events whose two endpoints survive, append the fragment's four
phases, and replace the identifier/description. Verify the base SHA-256 before
composition. The focused recipe test performs the complete declaration checks
and reproduces the exact private scenario bytes.

Use the existing session-group CLI with two fresh processes loading the same
private root: first the unedited Fusion clean-control recipe, then the composed
scenario with explicit `--checkpoint-experiment foft-credit-4040`. The edited
case also reloads the untouched root on completion/failure. A clean control is
not the full unfunded purchase suffix or a new cold boot.

The new phases record first update, active test and first scan, then arm a
600-frame / 120-second CPU write watch over `$2DE5C.W`. All changing tracker,
charge, countdown and count reads stay factual both before and after the watch.
The actual writer PC, width, value, A0/A1 and bounded row snapshots distinguish
expiry from proximity. The return phase records the ordinary dispatcher return
only if the watch succeeds. A completed no-access window is retained as a
bounded negative result, not removal or general preservation proof.

ROM, disk, snapshots and raw captures stay private. No source annotation,
assembly, original asset or target export changes here; unchanged callback,
native/vasm and disk checks are not repeated.

## Exact residual and cost

The first missing live edge is an actual active-clear/removal transition. The
first captured proximity candidate lacks matching origins, and the natural
lifetime is still 193 when this finite window ends. Neither a future collision
nor expiry is inferred. To close expiry, a source-led unforced replay must reach
`$2E740→$2E746→$2E74C`, retaining the saved pointer, actual +12 write and ordinary
return. To close proximity, capture `$2E7DC→$2E7E2` with actual current A0, held
A1, D6 and the predicate inputs; do not assume the marked row equals the
tracker row. This run is not extended with arbitrary extra frame waits.

The bounded instruction query took **484.14 s**; the resident return-anchor
inspection **11.60 s**. Canonical native preparation took **506.40 s** for the
clean case and **1.20 s** for the staged case borrowing the same immutable
artifact. Fresh emulator sessions took **5.66 s / 32.37 s**, including the
**12.009 s** watch wait; group wall time was **561.64 s**. The focused declaration
test passed in **0.57 s**. One overly broad cheap preflight assertion was narrowed
before preparation; there were zero costly execution retries. Read-only query
and runtime compilation remain distinct artifact lifetimes; the query did not
borrow the resident inspection owner. No cache or runner rewrite was attempted.

The known scalar-footprint `[partial]` and address-copy/alias baseline failures
are unchanged and not rerun. Previous exact native/vasm, five-placement and
37-INCBIN verification still describes the unchanged buildable target, not a
new gate or a source-built runtime comparison.
