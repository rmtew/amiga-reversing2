# Fusion launch to callback: bounded edited-funding replay

The [filtered receipt](../validation/foft-fusion-launch-call-return.json) records
**both successful fresh-process suffixes** on the pinned Copperline 1.3.0.

This experiment uses Fusion's own Mk I purchase, tertiary type 5, charged launch
at `$2DD8A` and model `$29D3C`. Sand Dispenser's separate type 4 / `$29DF8`
witness is not substituted. The only host edit is the reviewed credit LONG
150→4,040 at the authenticated clean docked checkpoint. Price 4,000 and fee 40
are checked before tracing deployment. Installation, departure, selection,
activation and any pitch input then use normal game controls.

The clean root was newly cold-booted on the current member revision; an older
revision's checkpoint was not rebased. It observes Fusion charge/grade/damage
all zero, even though the source's initial data has different defaults. The
fresh-process control must compare those actual root values, not initial bytes.

## Observed producer and execution

The actual price was 4,000, fee 40 and debit 4,040. The CPU write event identifies
`$327AE` writing the low WORD at `$4E75E`; the complete balance then reads zero.
Normal tertiary installation gives type 5 and Fusion charge 100 / grade 1 /
damage 0. Launch subsequently clears charge through the original code.

The constructor loads count **5**, selecting state `$4E87C = $4E818 + 5×20`
and orientation `$2B9C6 = $2B994 + 5×10`; the count becomes six. The same state
row supplies `$29D3C` to view +6 at construction address `$E822`, then A3 reloads
it. The later selected view is separately sampled rather than equated with the
construction address after sorting.

At the real call, XYZ is `(0,0,88)`, already eligible. Joy1 bits read 2, but pitch
increment is still zero; no causal pitch effect is inferred. A1 is `$29D3C`.
The actual receiver entry has a **unique 128-byte** match at source `$2953C`,
not a borrowed Sand Dispenser match. Entry SP `$B382` is four below call SP
`$B386`, with return `$E810`; the saved frame agrees at entry and return.
The wrapper restores all sixteen recorded D/A registers; SR is not included.
Call to return spans frames 2916→2917 and **42,608 emulated CCK**.

Both automatic clean reload and the subsequent fresh unedited process pass.
The snapshot stays unchanged, credit returns to 150, and the clean control
checks the original Fusion state, tracker, slots, mode and count. These are
endpoint observations, not continuous memory-write exclusion.

## Qualification and scope

The source-only recipe records count before allocation, the resulting 20-byte
state row and ten-byte orientation row, model store, view +6 copy and reload,
header writes, selected view, actual indirect call, receiver entry and return.
A count observation is bounded to the known physical prefix; it is not an edit
or an invariant on all future counts. The launch header and generic entry-minus-six
header stay distinct. The receiver consumes shared XYZ, not either header.

The selected near view must have positive signed depth exceeding the lateral
magnitudes and at most `$4000`. One normal down/pitch hold is scheduled after
selection and released at the call. If an already eligible view calls first,
queued input alone cannot prove that pitch was sampled or necessary.

Call/entry/return checks compare the 64-byte saved register frame, JSR's return
LONG and SP changes, then all sixteen restored registers. SR is outside that
frame. Equal endpoints do not exclude intervening writes or prove global
callback, IRQ/DMA, scratch or alias lifetimes. No visible output or rebuilt-media
execution parity follows from this sample.

## Reproduction and failed instrumentation control

Use `runtime/scenarios/foft-fusion-clean-root.json` with the canonical original
media cold-boot CLI and private `--checkpoint-save`. Then use the session-group
CLI with two fresh processes: the full
`runtime/scenarios/foft-staged-fusion-launch-call-return.json` and explicit
`--checkpoint-experiment foft-credit-4040`, followed by
`runtime/scenarios/foft-fusion-clean-control.json` without an experiment selector.
Both load the same private authenticated root. Never publish the media, ROM,
snapshot or raw captures. This is inherited cold-root execution, not another
cold boot or naturally earned funding. The clean control checks the root fields;
it does not repeat the entire purchase suffix without funding.

The first attempt reached the correct purchase and observed its CPU debit to
zero, but stopped on an authoring error: a phase's capture is used both before
and after its watch. Expecting balance 4,040 in both was contradictory. The
corrected recipe records balance factually at both stops, retains the unchanged
price expectation and checks pre/post values in the filtered result. The focused
recipe regression preserves this distinction. No game prerequisite was bypassed
and no additional guest state was edited to correct the observation.

No target annotation, source, original asset or buildable output changes in this
pass. Native/vasm and five-placement checks already cover that unchanged target
revision; they are not rerun or represented as new runtime parity. The two known
scalar-footprint and address-copy baselines are unrelated and not rerun here.

## Cost and next boundary

The successful fork compiled in **453.64 s** and ran in **20.66 s**. The fresh
clean process reused the same immutable preparation: **0.43 s** compile and
**5.43 s** runtime; whole group **493.39 s**. The one failed instrumentation
attempt separately cost **455.54 s** compile / **12.25 s** runtime, **473.97 s**
group wall. Six accepted native anchor inspections totalled 63.63 s; there was
no Restore mutation/candidate validation or final target build in this pass.
The 113 changed-runner tests and two new recipe tests passed.

Fusion's single launch→view→actual callback→return question is closed for this
funding-only experiment. General writable model/IRQ alias bounds, continuous
backup preservation and visible output remain separate. The next concrete
source-supported question is Fusion's tracker update/removal lifecycle after
this successful launch, not another Sand/Fusion identity comparison or longer
arbitrary callback wait.
