# FoFT unedited original-media checkpoints

The existing `copperline_session` CLI can save a completed FoFT cold original-media
scenario and resume it in a fresh process. This uses the same owned process,
scenario engine, canonical member compilation and private checkpoint service as
other supported targets. It adds no guest RAM/register edit or alternate launcher.
SGII original-media checkpoint admission remains unavailable.

## Root and suffix

Use the [reviewed runtime provisioning](../copperline-provisioning.md), the bound
SPS 0613 IPF, the authorized Kickstart, and the current canonical FoFT owner.
The [root recipe](../../runtime/scenarios/foft-docked-checkpoint-root.json) uses
normal English/Space inputs and waits three neutral frame-loop visits after title
exit. It checks the original docked bit, factual 150-credit balance, empty system
state and released English/Space key WORDs. This is not a funded purchase trial.

```sh
python -m amiga_reversing.tools.copperline_session \
  --target amiga_raw_foft --original-media-prefix foft \
  --rom "$COPPERLINE_ROM" --floppy0 "$FOFT_ORIGINAL_IPF" \
  --state-directory "$FRESH_ROOT_RUN" \
  --scenario runtime/scenarios/foft-docked-checkpoint-root.json \
  --checkpoint-save "$PRIVATE_DOCKED_RECEIPT" --run
```

Use fresh private paths; save refuses an existing receipt or snapshot. Save occurs
only after all phases pass, exact final source-PC identity and acknowledged input
release. A failed phase cannot produce a root checkpoint.

```sh
python -m amiga_reversing.tools.copperline_session \
  --target amiga_raw_foft --original-media-prefix foft \
  --rom "$COPPERLINE_ROM" --floppy0 "$FOFT_ORIGINAL_IPF" \
  --state-directory "$FRESH_RESUMED_RUN" \
  --checkpoint-load "$PRIVATE_DOCKED_RECEIPT" \
  --scenario runtime/scenarios/foft-docked-checkpoint-resume-edi.json --run
```

The [suffix](../../runtime/scenarios/foft-docked-checkpoint-resume-edi.json) starts
with `verified_checkpoint`, then exactly the saved single-visit source instruction
at runtime `$AA0`. It waits for mode bits 4/5 to become `$10` (docked, panel shift finished).
Only then does it press F8 (raw 87), release at EDI entry and
observe the ordinary empty input loop. No purchase, funding or guest edit occurs.
Input queued before state load would be lost; the scenario schedules it afterward.

## Evidence contract

Original-media checkpoints use schema 2, separate from schema 1 direct-adapter
receipts. Actual file hashes bind ROM, runtime, IPF and main member; scope binds
the member identity/revision, A500 profile, reviewed source contracts and runtime
view. The root retains both complete byte-checked boot/main handoffs and read-only
original mount provenance. Snapshot bytes are hashed at receipt validation and
again immediately before loading. All CPU registers and canonical PC bytes must
match after load, then a new reverse-history anchor is established. Checkpoints
are trusted local receipts, not signed claims authenticating a third party's state.

A resumed report has kind `foft_checkpoint_resume_scenario`, origin
`checkpoint_resume`, no newly observed `loaded_payloads`, and a separate
`inherited_root`. It cannot satisfy `RootMemberRecordCatalog`'s existing fresh
original-media qualifier. It inherits a previous cold boot; it does not perform
another. It cannot establish source-built parity, media reconstruction, disk
placements, continuous preservation or naturally reachable behavior after an edit.

Only the independently owned canonical main member is supported in this first
slice. Loaded-member/overlay phases, function injection, host/derived mounts and
mixed launch modes remain rejected. The saved root still has mode `$30`: it is docked but the original panel-inward
transition has not finished. A short suffix must observe its completion rather
than assume an idle panel. The first attempted raw Tab (66) suffix missed EDI;
source inspection shows raw `$42` → logical `$0F`, whereas the EDI reader tests
logical `$42` (keyboard WORD offset `$84`). The original English identity map
and raw-to-layout table give raw `$57` (F8) → logical `$42`. Keep raw keycodes,
layout indices and logical keyboard offsets distinct.

A different emulator build, source revision,
member, ROM, media or runtime view requires a new root. Keep snapshots, receipts,
raw captures and media private; only these source-only recipes belong in Git.

## Next experiments

The clean suffix answers whether an unedited docked checkpoint can reproducibly
resume ordinary terminal input. The next separate experiment is the confirmed
credit LONG at `$4E75C`: expected 150, changed 3,000, followed by normal shop input
and clean-base reload. This requires a separately labelled, checked experiment
adapter; the clean original-media path exposes no write operation. Its result
would test conditional purchase arithmetic and initialization, not natural funding
or deployment reachability. A normal departure/in-flight checkpoint is the next
candidate; spawning must wait for proved allocation/initialization dependencies.

## Qualified 1.3.0 result and cost

The [filtered qualification](../validation/foft-unedited-checkpoint.json) records
a successful cold save and fresh-process F8 suffix at the same owner revision.
All saved CPU registers match immediately after load; all ten selected memory
reads match at frame 2228 / CCK 158304640. The saved point is `$AA0`; neutral
settling reaches docked mode `$10`, F8 reaches `$2FFBE`, and the empty EDI input
loop reaches `$366E6`. This is a sampled scenario, not general timing or callback
closure. The retired-instruction debugger counter resets on load.

Measured compilation / runtime-through-receipt wall seconds were **427.43 / 69.95**
for the cold root and **428.68 / 6.65** for the corrected fresh-process suffix.
The prefix's 44.63 emulated seconds are skipped. Runtime setup/observation drops
by about 63 wall seconds here, but native compilation still dominates total cost.
An actual failed Tab suffix cost **408.65 / 9.33** before source correction;
there was no failed checkpoint save or register/PC restore. These timestamp-based
figures include wrapper overhead and compare different execution intervals.

The next highest-value performance follow-up is checked reuse of native scenario
materialization keyed by all source/member/revision/native-backend dependencies,
while still freshly authenticating input bytes and live source windows. No such
cache is implemented here. Do not bypass invalidation to make a suffix faster.
The present workflow's reliable saving is reusing gameplay state, not compile time.

Native and vasm assembly still exactly reproduce all three independent exports;
all 37 assets are unchanged. No member/journal/listing changed, so no new target
export is needed. The earlier complete five-placement gate is at the same source
revision; it was not rerun or inferred from this checkpoint.

## Separate one-balance experiment

The registered balance adapter has two fixed selectors: `foft-credit-3000`
(3,000 credits) and `foft-credit-4040` (4,040, the Fusion Mk I price of 4,000
plus its 40-credit fee). Each requires the
explicit same selector in its scenario, a clean checkpoint load, and no save.
It checks the effective source's `gCreditBalance` LONG at source `$4DF5C` /
runtime `$4E75C`, current owner/revision, actual stopped PC `$AA0`, docked mode,
and actual old value 150. It writes exactly the selected fixed balance, re-reads
it, starts a new
reverse-history boundary and labels the entire fork `edited_state_experiment`.
There is no arbitrary-address/value or register-edit command. Original cold-boot
admission is unchanged; an experiment cannot save a contaminated clean root.

Use the same CLI invocation as the unedited resume, adding
`--checkpoint-experiment foft-credit-3000` and selecting
`runtime/scenarios/foft-edited-balance-drone-purchase.json` in a fresh directory.
The normal F8 → NET → new identity without reset → Trading → Stores → Standard
Drone → tertiary input suffix passed all 46 canonical phases. The
[filtered result](../validation/foft-balance-purchase-experiment.json) records the
one edit, source binding and observed debit 2,020 (2,000 + 20 fee), balance 980,
tertiary type 6 and stock 2/grade 1. The same process then loaded the untouched
base again, checked all saved CPU registers/source PC and re-read balance 150.
Other memory fields after this final reload were not separately sampled.

This answers whether the reconstructed shop code's conditional arithmetic and
initialization agree with this controlled input. It does not prove naturally
earned funds, a natural purchase/deployment, audible/visible output, or changed
source parity. It changes no game source, output or assets. A failed suffix
retains its failure; an isolated fork can be discarded without altering the base.


## Accepted-code boundary limitation

The [natural title return](../analysis/foft-title-row4-line-return.md) passed
all 31 canonical stops but checkpoint save refused at `$E810`. Phase/terminal identity
uses a fresh native accepted-code window ending at `$E816`; save still uses the
broad mapped member view and samples adjacent mutable view bytes. No snapshot
was written. Do not lower the 16-byte uniqueness threshold, rebind a receipt or
call that run a saved/reload-qualified checkpoint. Save/restore need a separate
regression-backed composition with the existing canonical identity mechanism;
the title witness did not change admission or retry the cold root.
