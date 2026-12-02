# FoFT natural Hartley approach and scenery observation plan

This is an original-media, normal-control experiment, not a claim that the
scenery handoff has been observed. Use the pinned SPS 0613 IPF, supplied 34.5 ROM
and Copperline 1.0.0 through `copperline_session --original-media-prefix foft`.
The main member remains revision
`20621bfa1a7e5b83a8a09975d30a88171e0496ba43d87edccc533267fa478a35`.
Cold boot must compare all boot/main bytes before input. No guest memory,
register, callback, count, PC or checkpoint injection is part of the run.

## Control evidence and navigation plan

Richard's `FOFT-Guide.txt`, **LANDING**, gives a starting-game route: launch
with Backspace, use ALT to reduce speed 20 to zero, pitch down with joystick up
until the directional cue becomes a diamond, then travel at 10 and use J to
approach. Its **TIME SKIP** section warns that zero speed makes no progress and
that stations can prevent skipping. `FOFT-Manual.txt`, **Landing on Planets**
(lines 631–707), corroborates launch speed 20, alignment before time skip and
the transition to an external view in atmosphere. These are reference claims,
not proof of this disk's current scene or an exact input duration.

The verified Amiga English maps give raw ALT 100 -> logical 56 -> keyboard
WORD offset `$70`, CTRL 99 -> logical 29 -> offset `$3A`, and J 38 -> logical
36 -> offset `$48`. The ordinary key reader sets the respective translation
requests. `UpdateFlightTranslationAndTurnInputs` consumes/clears them and uses
separate held-input ramps; a continuous ALT hold can skip zero. Discrete ALT
press/release frames are therefore measured, not assumed to stop exactly.
Scenario `port1 up` is Copperline's physical port 2, read through JOY1DAT by
the original game; the documented dive direction must still be confirmed in
the observed view coordinates.

Use the already verified English/Space/Backspace sequence. At the post-panel
frame root, measure speed `$C1FE`, turn increments `$C206..$C20A`, approach
state/cue `$B41A..$B41E`, reference-body XYZ `$4F2F8..$4F2FC`, local position
`$14DE6..$14DEA` and drive turn step `$4E332`. Pitch only after confirming
stationary state. Record first/final alignment observations and the response
after releasing the stick: the original turn increments decay rather than
vanishing immediately. If the heading drifts, use the measured response to plan
another normal-control trial; do not suppress inertia or change the basis.
Require a current forward reference and settled diamond before time skip.

Accelerate normally to 10, recheck alignment and use bounded J input. Measure
the coarse origin as well as local coordinates, since time skip uses a distinct
translation arm. Record any original encounter/station restriction and actual
progress. Watch the normal pending-transition gates and `$472EE` Hartley entry;
a timeout must retain the last navigation state and input trace. It is not
evidence of an impossible approach. Do not force a pending flag or keep flying
blindly after an alignment failure.

## Scenery proof after natural entry

Follow the normal producers through `ProcessSceneryObjectRow` at `$4ADC2`.
For a natural nonempty multi-row invocation, record produced/post-cull count,
actual view and backup roots, the selected callback at `$E80E`, its real entry
and `$E810` return, count reload and completed restore. Snapshot size follows
the observed count and actual copy instructions, not a guessed allocation.

At the downstream scanner, retain the reloaded count and the first two groups'
effective addresses, WORD values and pointer deltas. Compare these reads with
the preserved twelve-byte producer rows. The first early proximity test must
actually miss before claiming a second ten-byte group. If count is at least
four and three preceding tests miss, the fourth divisor read has its own
conditional crosswalk; never manufacture that case or force a zero divisor.
Keep caller/return and intervening IRQ/device writes distinct. Neither the
existing title invocation nor a scenery singleton proves this handoff.

Private receipts retain media role/path, complete input hashes, captures and
input cleanup. Publish filtered source-coordinate/proof results only. Native
and vasm equality remains a source gate; original-media observations cannot
stand in for a source-built-media run or physical-placement verification.

## First measured control trial

The [filtered control probe](foft-normal-approach-control-probe.json) confirms
each of twenty ALT taps reduced speed by one, ending at zero. Holding joystick
up then reached a forward diamond on visit 63, but with a nonzero turn
increment. After twenty neutral visits the increment was zero and the reference
was behind the camera. The final heading expectation failed and no J input was
sent. This closes the braking/input-routing questions for that run and exposes
the practical steering limitation of waiting for the first diamond before
releasing a long hold. It is not an atmospheric-entry test or a gameplay bug.

The next trial uses short pitch taps separated by neutral visits and records
each resting heading before checking the final alignment. The guide's general
**PLANET** paragraph also mentions pulling back; its **LANDING** instructions
specifically describe the initial down-arrow case and joystick up. The observed
forward reference under up input supports that choice here, without making it
a universal steering direction for other starting attitudes.

## Settled alignment and first approach result

The [second filtered observation](foft-settled-approach-observation.json)
verifies all 64 short pitch taps: each three-visit hold is followed by three
neutral visits with zero pitch increment. The coarse origin stays unchanged
while stationary. The final reference is centered and forward with the diamond
cue. Ten separate CTRL taps each add one speed unit, reaching 10 while retaining
that settled alignment. No initial turn rate or pointer is supplied by the host.

The generated alignment prefix reproduces the measured phase/input declarations:

```sh
python -m amiga_reversing.tools.foft_approach_scenario \
  --output /private/fresh-alignment.json
python -m amiga_reversing.tools.copperline_session \
  --target amiga_raw_foft --original-media-prefix foft \
  --rom /private/kick13.rom --floppy0 /private/FederationOfFreeTraders.ipf \
  --copperline /private/copperline-1.0.0 \
  --state-directory /private/fresh-alignment-run \
  --scenario /private/fresh-alignment.json --run
```

It stops at checked speed/alignment and contains no J input. Its 199 phase
declarations comprise the cold handoff plus 198 source phases, all reached in
the measured trial. The subsequent held-J experiment did not enter Hartley:
its final PC `$2F472` maps to the original loss-report key wait. That identifies
the stopping path, not the specific loss message or cause; those were not
captured. The follow-up uses individual J taps, fresh post-skip navigation reads
and accepted Hartley/loss-entry guards rather than holding J blindly after a
heading change. This follows the guide/manual warning to recheck alignment at
each skip and leaves the original failure behavior intact.

The [seven-tap navigation probe](foft-j-navigation-observation.json) then
observed a coarse-origin field delta of (-1, -5, 0) on each J tap. Fresh
reference-body views remained forward, but the cross-direction component grew
and the seventh fresh cue was an arrow rather than a diamond. The check stopped
at `$AA0`, before another skip, with neither approach-pending nor the loss flag
set. Thus this is an actual navigation drift, not a missing J input or an
unavailable disk/emulator. It is consistent with the documented warning to
recheck course after each skip; the specific cause of the prior loss report
remains unobserved.

The next controlled trial added one ordinary short pitch tap to the already
measured 64-tap schedule. It checks the resulting resting diamond before J,
checks fresh cues throughout the bounded approach, and watches the original
pending flag before releasing J and waiting for the natural Hartley call. This
tests a steering correction suggested by the measured drift, without editing
orientation, origins, flags or arithmetic. The
[filtered correction result](foft-steering-correction-observation.json) rejects
that hypothesis: the cross-component coarse movement remained and the heading
gate stopped on its sixth visit, with neither approach nor loss flagged. The
following trial therefore uses the already measured 63-tap resting heading,
on the opposite side of center, with the same normal-control gates. A proposed
correction is not reported as successful merely because its initial cue is a
diamond.

## Natural entry and singleton boundary

The [63-tap run](foft-natural-hartley-singleton-observation.json) reached the
original pending flag after nine approach observations with the diamond intact.
It released J, reached `RunHartleyControlView` at `$472EE` naturally, and then
`ProcessSceneryObjectRow` at `$4ADC2`. The first post-cull row had N=1, retained
M=1 across the depth helper, and restored the exact 16-byte snapshot prefix.
That is one twelve-byte produced row plus the copy algorithm's additional four
bytes, not evidence of a sixteen-byte object layout or a wider allocation.

The first scanner's three WORD loads agree with their source bytes and low
register WORDs. Its proximity test missed and A0 advanced by ten. The next DBF
exhausted this singleton and reached `$4AF62`; the owned guard stopped the probe
instead of attributing a later row's reads to this one. Thus natural scene entry
is verified, but the singleton does not close the multi-row handoff.

The [first bounded search](foft-scenery-masked-search-observation.json) selected
counts with bit 1 set and exhausted 512 frames after 15 qualifying call visits.
That mask omitted other multi-row counts and therefore could not establish
their absence. The shared runner now supports checked unsigned scalar ranges;
its positive/negative regressions cover every count 0..17 and conservative width,
bound, mixed-assertion, byte-order and short-read cases. The preimage at
`c6c9c30a` rejects this representation. No identity/admission/capture/budget guard
was removed, and existing exact/masked assertions are unchanged.

The reproducible scenery probe now observes any original count in 2..15, still
requiring the separate count-below-16 capture check. It reads the count; it does
not supply or change it. Search is bounded by 128 call visits, 2,048 frames and
120 wall seconds, all within existing caps. The selected invocation must retain
its count/snapshot and actually reach both scanner groups without taking the
row-restoration exit first.

```sh
python -m amiga_reversing.tools.foft_approach_scenario \
  --stage scenery --output /private/fresh-scenery.json
```

Run that declaration with the same canonical original-media CLI and a new state
directory. The generator authors normal input/observation metadata only; its
existence does not certify that the final multi-row goal was reached.

The [range retry](foft-scenery-range-search-observation.json) again reached
Hartley naturally and exhausted its 2,048-frame observation window after 27
qualifying calls. No 2..15 goal matched; the stored first/last counts were 1.
The final paused PC still mapped to normal rendering code. This is a bounded
negative observation, not a proof that multi-row cases cannot occur elsewhere.
The single-row call proves its small snapshot and first miss/advance; it neither
proves a second group nor the outer 3,200-byte work-window restoration/lifetime.

The remaining test prerequisite is a normal terrain/course/view that yields at
least two post-cull scenery rows, with the first near-point check missing. The
smallest diagnostic before choosing another course is to compare D7 immediately
before `TransformAndCullObjectViewRecords` at `$4AE9A` with the stored count at
`$4AEAC`, retaining the descriptor cursor and original sixteen-WORD descriptor
row. That distinguishes sparse production from visibility rejection. It needs
no replacement media or forced callback/count. The renderer/object/display slice
is not declared fully closed by these observations.

## Paired production/culling diagnostic

The [sixteen-pair observation](foft-scenery-cull-count-observation.json) reaches
the same Hartley route naturally and stops immediately before the culler at
`$4AE9A` and immediately after the caller stores its result, at `$4AEAC`.
Every captured sixteen-WORD descriptor row contains exactly one nonzero entry;
every pre-cull D7.W is 1, and every post-cull D7.W and stored count is 1.
The sampled missing multi-row case is therefore explained by sparse production,
with no observed net count reduction at the transform/cull boundary. Changing
only the framing to avoid culling does not address that sampled prerequisite.
This does not bound all possible scenery windows or prove individual callback
and interrupt non-writes.

The descriptor address equals both the captured LONG cursor and pre-call
A2 minus 32 in every pair. Cursor and SP agree at both stops, each PC has
unique loaded-byte identity at its canonical source offset, and the post-call
phase refuses the original row-restoration exit. The observations span PAL
frames 5183..5320 and seven distinct descriptor-row roots, `$4DAAC..$4DB6C`.
The vertical offset stays -8000 and all three Hartley control WORDs are zero;
the depth offset changes normally. Neither the second scanner group nor the
larger backup lifetime is exercised by this diagnostic.

```sh
python -m amiga_reversing.tools.foft_approach_scenario \
  --stage cull-counts --output /private/fresh-cull-counts.json
```

The generator reproduces the executed declaration apart from its private trial
identifier. Raw descriptor/view captures remain private; the published receipt
contains counts, bounded state, source coordinates and the private receipt hash.
The next bounded normal-control trial steers laterally for four control-view
iterations, releases the stick, then searches for a natural 2..15 post-cull
count. Its purpose is to move the source window across columns, not to supply
a count or alter the original descriptor builder.

## Natural two-row handoff

That [lateral trial](foft-natural-lateral-scenery-observation.json) succeeded.
Original joystick-left input spans four naturally reached
`HartleyControlViewIteration` entries, then releases. The observed header's
third WORD advances from 6 to 30; the first two remain zero. At the multi-row
goal the third WORD is still 30, vertical offset is -8000, and the column/row
selectors are 13/6. These are observed states, not values installed by the host.

The 78th qualifying call reaches `$4AEAC` with post-cull D7.W and global count
both 2. At `$4AEB2`, the count is still 2, SP agrees, and the first 32 bytes of
both restored view `$E816` and small backup `$EB16` equal the pre-draw view.
This checks the helper's sixteen bytes per count; two produced rows occupy
only 24 bytes. The extra eight checked bytes do not become part of a new
record or allocation declaration.

At PAL frame 7384, the first probe loads at `$E816`, takes its actual miss
branch, advances to `$E820`, and reaches the second load with DBF.W now zero:

| Probe | Effective address | D0.W / D1.W / D2.W, interpreted signed | Producer relationship |
| --- | --- | --- | --- |
| First | `$E816` | -577 / -7726 / 5424 | row 0 X / Y / Z |
| Second | `$E820` | 0 / 622 / -7570 | row 0 tail / row 1 X / row 1 Y |

The second group's three loaded WORDs match bytes 10..15 of the retained
pre-draw view. This closes the missing **sampled natural multi-row handoff**:
the ten-byte scanner step really crosses the twelve-byte producer boundary.
The capture stops after the second load; it does not claim its subsequent
projection/result, a fourth probe, a zero-divisor encounter, or a gameplay bug.

```sh
python -m amiga_reversing.tools.foft_approach_scenario \
  --stage lateral-scenery --output /private/fresh-lateral-scenery.json
```

The 3,600-frame/256-visit search is bounded and self-gated by the naturally
stored count. All 206 source phases matched loaded bytes and source offsets;
normal input and cleanup acknowledgments succeeded, with no debugger memory or
register writes. ROM, runtime and original IPF hashes matched afterward. The
published generator reproduces the successful declaration except its private
trial identifier. One lateral cold run is verified; an identical second cold
replay had not been tested at that checkpoint. The subsequent repeatability
result below supersedes that remaining test. This is not universal callback preservation,
complete outer 3,200-byte lifetime closure, live Copper/IRQ/DMA ordering, or
source-built-media runtime equivalence.

## Fresh cold-boot repeatability

The [repeat observation](foft-lateral-cold-repeat-observation.json) records
three additional, separate canonical CLI invocations of the published
`lateral-scenery` declaration. Each starts a new factory-configured Copperline
process, private temporary machine base, ephemeral endpoint and previously
absent state directory. Each cold-boots the original write-protected IPF and
compares the complete boot and main payloads; no guest snapshot is reused.

All three pass. Their 206 phase results match the earlier successful cold run
exactly: the count-two goal occurs on qualifying visit 78 at frame 7384,
32 bytes of view/backup agree at return, the first probe actually misses and
the second loads the same three WORDs at `$E820`. Both stack continuity and
the loaded-byte/source-offset identities pass. All 198 input/cleanup events
are acknowledged, with zero debugger memory/register writes and unchanged
ROM, backend and original-media identities afterward.

The three separately created receipt files have identical hashes: the receipt
is deterministic and omits transient PIDs and state-directory paths. Hash
equality alone is not evidence of three launches; the distinct CLI invocations,
new processes, absent-directory admission and full cold handoffs supply that
provenance. No transient process logs or guest captures are published.

This establishes repeatability of the sampled route and captured handoff under
the pinned configuration. It is not whole-machine trace parity or proof that a
scenery callback executed: these two rows' signed Y magnitudes exceed their
depths, so the existing frustum tests can return before the indirect call.
The next bounded probe therefore seeks an actual `$E80E` scenery call, its
`$E810` return and the enclosing `$4AEB2` return, retaining current target,
count, saved draw frame and small-backup evidence.

## Scenery callback interval and the later multi-row limit

The [first count-filtered search](foft-multirow-callback-search-observation.json)
applied one normal joystick-up interval, released at the next control-view
iteration, and measured control WORDs 0/7/30. It exhausted 256 call-site visits
without a count in 2..15. The last captured call was Hartley at count 1 and
vertical offset -3002. This does not show that every visit called Hartley or
that singleton scenery calls were absent.

The [refined observation](foft-natural-scenery-callback-lifetimes.json) instead
filters the current row's already-proved callback LONG for the scenery address
range before a separate multi-row search. This range is an observation filter,
not code admission: the actual value must still match a recognized entry and
the checked source bytes. On visit 137, at frame 8414 and vertical offset
-5144, the captured `(A0+6).L` and A1 both equal `$283FC`, the previously
recognized `DrawSceneryVariant0`. Its 64-byte address prefix matches pinned
main bytes. Current table cells 0 and 8 share that value; equality does not
identify which cell originally supplied the row or close competing writers.

The `$E80E` call-site and `$E810` return have equal SP, equal saved 64-byte
draw frames, equal sampled 16-byte small-backup prefixes and current global
count 1. The enclosing `$4AEB2` return retains those count/backup observations;
the view prefix also matches. Its SP is call-site SP +68, and the return LONG at
the saved-frame end is directly `$4AEB2`. This is the singleton tail-entry path:
**the original helper skips its backup-restore loop**. Endpoint equality must
not be described as an executed restore or a universal callback effect summary.
The callback has other documented orientation, rendering and feedback writes.
This receipt did not capture the callee entry PC; that is a separate follow-up.

The [fresh entry replay](foft-scenery-variant0-entry-lifetime.json) closes that
narrower gap. The actual PC reaches `$283FC` at its accepted source identity
`s0:00027BFC:instruction`, with A1 equal to the captured call target. Entry SP
is call-site SP -4; the return LONG at entry SP is `$E810`. The caller's saved
64 bytes at entry SP +4 and sampled backup prefix match the call capture.
The entry, `$E810` return and enclosing `$4AEB2` return all occur in frame 8414;
the existing singleton count/frame/backup checks pass again. All 211 source
phases pass byte identity, full original boot/main handoffs and input cleanup.

```sh
python -m amiga_reversing.tools.foft_approach_scenario \
  --stage scenery-callback --output /private/fresh-scenery-callback.json
```

This generator emits the exact executed declaration. It expects the measured
Variant0 path and stops if execution returns before that entry; it never forces
the callee. Its verified primary recipe ends at the enclosing singleton return,
separately from the unsuccessful later multi-row search below. One current
row/A1/entry value and endpoint memory equality do not prove every writer,
every callback input, continuous immutability, or IRQ/DMA order.

The later multi-row search permits 512 visits and 3,600 frames, but stops on
recognized Hartley exits. It encounters `AbortHartleyControlView` at `$49AD4`
after 257 call-site visits, before its multi-row goal. The last sampled call
still has count 1 and vertical offset -104. The particular failure producer
was not captured, so no collision/runway explanation or gameplay defect is
asserted. The run's overall status remains incomplete despite the verified
earlier singleton interval.

The remaining multi-row callback prerequisite is a normal visible scene with
at least two rows before the mode exits; the earlier four cold runs only prove
the separate multi-row draw/restore/scan witness. A useful next normal-control
experiment would level off before the original exit and retain that view while
the window moves. It must measure its actual control/height response, not force
altitude or count. For an authenticated multi-row restore width, also capture
the actual count reload and DBF initialization, rather than infer initial N or
reload M from the global count at a later callback or return.

## Later levelled multi-row witness

The [normal level-off and callback report](foft-levelled-multirow-callback.md)
now supplies that concrete missing witness. The original IRQ decrement reaches
pitch zero after seven normal down-input visits. Residual movement settles at
vertical offset -3152; the checked pitch and vertical step stay zero. A later
call naturally reaches Variant3 (`$28080`) with current count 2, then the
accepted callee entry, `$E810` return and the actual restore reload/init/end.
M=2 is measured from D7 initialization, both cursors advance 32 and the copied
view matches the backup. A fresh confirmation agrees with the first run.

This closes the specific levelled multi-row call/restore prerequisite, not
the unobserved initial N, a universal M=N invariant, all writable-target
provenance or IRQ/DMA/lifetime closure. The earlier negative flights remain
bounded negatives for their different inputs. The new recipe is available as
`foft_approach_scenario --stage levelled-scenery`; exports remain unchanged.

## Independent source and disk check

The normal Restore `build` entry point was rerun with the original IPF at the
unchanged member revision. The [filtered source check](foft-natural-approach-source-verification.json)
records byte-exact native and vasm main/boot/music-5 output and the shared
music-9 slice, all four direct placements plus its embedded fifth placement,
independent re-decode, 287 regenerated sectors and an original-identical IPF.
All 37 assembly assets and public export identities remain unchanged; all three
public FoFT builds also reproduce their expected hashes. This does not claim a
source-built-image runtime run, and the build's disk proof is kept separate from
the runtime observations above. No generated source or asset change requires an
outputs-repository publication in this pass.

Focused runtime/recipe/launch checks: 508 passed, two opt-in synthetic transport
tests skipped. Eleven resource checks passed at the preceding checkpoint. The known inert music
plan file is absent, so its already reproduced preimage failure remains separate;
this pass does not fabricate that plan or claim a clean global test suite.
