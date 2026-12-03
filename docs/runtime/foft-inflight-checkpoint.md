# Unedited departure checkpoint and flight-context suffixes

This extends the [qualified clean docked baseline](foft-checkpoints.md), using
ordinary game controls. It does not inject position, velocity, registers, objects
or code. Every saved/resumed stop retains the original-media member/revision,
ROM/runtime/media hashes and canonical source checks. Resumes inherit the earlier
cold boot; a descendant checkpoint is not a new cold-boot qualification.

## Source contract and bounded route

The [departure recipe](../../runtime/scenarios/foft-unedited-departure-checkpoint.json)
first restores the docked `$AA0` frame anchor and waits for inward panel shifting
to finish. Raw Backspace 65 maps to logical `$0E` in the original English map.
The poll at `$13DC` tests keyboard WORD offset `$1C`, requires mode bit 4 (docked),
and sets bit 6. The ordinary frame dispatcher calls `RunPanelOutwardShift` at
`$6CE0`; input releases at that accepted instruction. Its ordinary `$6F14` tail
clears bits 6/4, initializes local position/basis, writes translation step 20 and
initializes encounter objects. The wider alternate branch remains distinct.

The final save waits three neutral `$AA0` visits and checks bits 4/5/6 are clear,
Backspace's keyboard WORD is released, and the account remains150. Observed
position after those live frames need not equal the initializer's raw tuple.
Save and load use fresh private paths and the existing canonical CLI:

```sh
python -m amiga_reversing.tools.copperline_session \
  --target amiga_raw_foft --original-media-prefix foft \
  --rom "$COPPERLINE_ROM" --floppy0 "$FOFT_ORIGINAL_IPF" \
  --checkpoint-load "$PRIVATE_DOCKED_RECEIPT" \
  --checkpoint-save "$PRIVATE_INFLIGHT_RECEIPT" \
  --state-directory "$FRESH_DEPARTURE_RUN" \
  --scenario runtime/scenarios/foft-unedited-departure-checkpoint.json --run
```

## Fresh-process controls and one source-led test

Use a [session group](copperline-session-groups.md) with two normal argument
lists loading the same new in-flight receipt in different fresh directories:

1. [Neutral flight](../../runtime/scenarios/foft-inflight-clean-neutral.json):
   saved single-visit `$AA0`, then three neutral visits; check flight bits,
   translation step 20, account150 and released keys.
2. [First Alt deceleration](../../runtime/scenarios/foft-inflight-alt-first-decrease.json):
   saved `$AA0`, ordinary raw Alt 100, writer `$15A4` / post-store `$15AA`,
   first-decrease `$BEA8`, post-arithmetic `$BED6`, then a bounded observed-release goal and the source zero-request ramp-clear path.
   Release Alt at `$BEA8`, before executing the arithmetic.

The source keyboard map takes raw 100 to logical `$38` / WORD offset `$70`.
With mode bit 2 clear, the ordinary poll sets the high BYTE of the decrease-request
WORD at `$C214`. `UpdateFlightTranslationAndTurnInputs` has its own skip and
request gates. The `$BEA8` zero-ramp branch increments `$C210` from 0 to 1 and
subtracts one from translation step `$C1FE`; `$BED6` is before the request clears.
The recipe checks 20→19 and ramp 0→1 at those exact instructions, then waits for the keyboard WORD to report release and observes the zero-request
clear at `$BE4E`, followed by ramp zero at `$BED6`. It does not infer every held-input case,
all competing writers or universal frame timing from one pulse.

The source already names/types these fields; this experiment adds reproducible
execution coverage, not speculative source annotations. No rendered listing or
asset changes are required. Raw states, memory captures and runtime receipts
remain private; only recipes and a filtered qualification are published.

## Verified result and turnaround

The [filtered qualification](../validation/foft-inflight-checkpoint.json) records
successful ordinary departure and save at frame 2501 / CCK 177741540 / `$AA0`.
The saved mode BYTE is `$08` (bits 4/5/6 clear), translation step 20 and credits 150.
The new snapshot retains the docked snapshot as its parent and preserves the
original authenticated cold root. Fresh restore checks all CPU registers and
canonical PC; eight overlapping source-field reads and the frame/CCK match the
saved point exactly. The independent neutral suffix passed.

The Alt test reached the request writer with zero request, observed `$FF00`
after the BYTE store, then step 20/ramp 0 at `$BEA8` and step 19/ramp 1 at `$BED6`.
The corrected release-goal suffix reached all eight canonical stops, observed
keyboard release, entered the zero-request clear at `$BE4E` and recorded ramp 0
at the subsequent `$BED6`. By observed release/reset the step was 17, so
20→19 describes the first arithmetic stop, not the entire pulse effect. The
intervening write to 17 was not separately traced. This is unedited original-game execution inherited
from the checkpoint, not a direct relocation or an edited-state experiment.

One initial final guard failed and remains recorded: a counted three-visit
phase expected released input/ramp 0 at **every** visit, so its first visit in
frame 2509 failed while the keyboard WORD was still 0 and ramp 1. It did not wait
three visits. Source inspection confirmed the runner evaluates capture
expectations before its goal check. The correction uses a bounded keyboard
release goal without premature expectations on changing fields, then checks the
actual consumer. No failed save/restore or lost-input claim follows.

Departure preparation/runtime took 446.47/10.22 wall seconds. The two fresh
validation processes shared one native artifact: compile 422.58→0.40 seconds,
with runtime 4.80/4.78 seconds (the latter retained the failed eager guard).
The source-corrected single suffix took 478.97/5.87 seconds for separate
preparation/execution; an unplanned correction starts a new invocation
under the current owner lifetime. No native cache or admission checks were
bypassed. The baseline and prior balance, assembler and disk-placement tests
were not repeated. Game source, journals, all 37 assets and target exports are
unchanged; no new disk-level proof is claimed.

A useful next candidate is a short normal pitch input measured across the
existing basis-refresh boundary. Direct position relocation and spawning remain
separate proposals requiring source-backed coordinate, allocation and dependent
state contracts; this milestone implements neither.
