---
name: copperline-game-reversing
description: Investigate Amiga game code and behavior with a reviewed Copperline release. Use for fast repeated input suffixes, canonical checkpoints, field-writer questions, rare branches, bounded timing or original/reconstructed comparisons, and explicitly separate edited-state experiments.
---

# Copperline game reversing

Use this question-driven loop with the existing runner. Read
[Headless Amiga Runtime](../headless-amiga-runtime/SKILL.md) and
[the runtime guide](../../../docs/copperline-runtime.md) first. Follow the
[normal reconstruction workflow](../target-reversing-workflow/SKILL.md) for
source changes. This skill adds investigation strategy, not another launcher,
protocol endpoint or admission policy.

Use [repo-managed provisioning](../../../docs/copperline-provisioning.md) for the
current 1.3.0 pin and its qualified scope; retain 1.0.0 for old receipts. Stage
future releases beside the pin and qualify them before switching defaults.

## Choose the cheapest discriminating observation

| Question | First technique | Evidence limit |
| --- | --- | --- |
| Who changes this field? | Start at its known producer/consumer; arm a bounded CPU write-range watch, or an address watch for the appropriate DMA engine. Retain filter readback and actual access. | The next observed writer is not the complete writer set. A paused PC may follow the writing instruction; DMA stop PC is not its programmer. |
| How can this rare branch be reached? | Reuse a qualified baseline and a short normal-input suffix. Use counted canonical visits and an exact/masked/range memory goal. | A goal observes a predicate; it never sets it. Timeout means not reached within those bounds. |
| Is this saved value still intact? | Compare precise entry/exit windows; add a targeted write watch if continuous exclusion matters. | Equal endpoints alone do not exclude intervening writes. |
| Does reconstruction behave the same? | First verify assembled bytes. For runtime, record each mounted role independently and compare the same inputs at matching canonical checkpoints. | Exact bytes are not a fresh boot or runtime comparison. An original checkpoint cannot qualify a changed payload or a source-built-media boot. |
| Where do two runs diverge? | Compare the smallest phase/register/RAM summaries first; narrow the first differing interval. | The pin has a native divergence tool, but the canonical runner has no integrated two-run admission/first-divergence command. |
| Is timing the cause? | Capture a bounded profile or targeted CPU/chip-bus interval around the disputed event, with a known positive control. | Check dropped/omitted records and clock domains. A snapshot is not an access; DMA/register activity is not audible or visible output. |

See the [pinned capability audit](references/capabilities.md) before choosing a
native feature. Prefer a checked runner operation over an emulator-only feature.
Do not use raw RPC to work around a missing runner operation.

## Establish a reusable baseline

1. State one question, competing explanations, the discriminating values and a
   stop budget. Inspect native source offsets/xrefs before runtime. Require the
   real input bytes, their hashes, member identity, source revision, runtime
   view, emulator version and machine profile. Do not replace a failed input.
2. Reach the baseline through the target's admitted launch path and normal
   controls. Stop at an accepted canonical instruction with a fresh payload
   match. Record receiver roots, widths, relevant fields, input state and
   frame/CCK/retired-instruction position; keep unrelated RAM out of captures.
3. Where supported, save with `copperline_session --checkpoint-save` after a
   complete scenario and acknowledged input release. Resume only through
   `--checkpoint-load`, the matching contract and `verified_checkpoint` followed
   by the saved single-visit canonical anchor. Use fresh run directories. Schedule suffix input only after restore: state load
   discards queued input.
4. Keep the baseline immutable. Hash its snapshot and receipt. Retain parent/root
   provenance: a resumed direct-payload checkpoint inherits that adapter's
   handoff; it does not become an original-media cold boot. Restore checks exact
   registers and PC bytes as well as input/profile/media bindings.
5. If checkpoint admission is unavailable for that target, replay its bounded
   normal prefix. **FoFT original-disk mode now supports unedited main-member checkpoint save/load**
   through the [distinct original-media root/resume contract](../../../docs/runtime/foft-checkpoints.md).
   SGII admission is unchanged. A resume inherits a cold root; it is not another cold boot.
   Do not copy direct-adapter root claims into original-media receipts.

Use the [short examples](references/examples.md). The Pandora chain is a proven
repository workflow, but its historical route files and target are not shipped
in every checkout. Check dependencies before spending time on compilation.

## Reuse preparation for several unchanged-state questions

For two to four planned FoFT main-member checkpoint suffixes, use the existing
CLI's [bounded session group](../../../docs/runtime/copperline-session-groups.md).
It borrows one existing invocation-owned native artifact but starts a fresh
emulator and rechecks inputs, revision and live source identity for every case.
The measured first/subsequent compilation was 415.69/1.00 seconds; emulator time
was measured separately. This is not a new daemon or a persistent cache across
commands. Changing source/member/revision invalidates the group. Never keep a
stale owner merely to avoid preparation.

For source inspection and action preflight, use the normal resident Restore
interface: it now [borrows the exact immutable pre-edit owner](../../../docs/analysis/resident-disk-member-preflight.md)
across requests after fresh input/revision checks. The FoFT test measured 471.41
seconds of cold native preparation and 6.33 seconds for the subsequent edit
preflight, with no second native construction. Input authentication still ran.
Batch supported actions at one inspected revision; the preimage is released before
the changed candidate, and candidate assembly and final verification stay fresh.
After a successful raw-owner member edit, the validated candidate can now serve
the next unchanged-revision inspection: the colored-point case measured 9.28 s
versus 528.22 s cold. Check `candidate_retention` and the next `reused` flag;
this avoids rebuilding the same final input, not analysis of a changed type.
Full-media verification still constructs its own independent artifact.
This Restore owner is separate from runtime invocation-group preparation; do not
assume an artifact can cross those lifetimes. Keep critical runner files unchanged
while a measured group is in flight; source fingerprint changes invalidate it.

## Iterate one suffix

- Reload the clean baseline separately for each comparison. Give each suffix a
  fresh result directory and a fixed input schedule with releases. Start with
  one breakpoint and the smallest useful captures; add one watch or short trace
  only when it separates the explanations. Avoid all-RAM/all-bus tracing by default.
- Wait for an asynchronous state with a bounded goal, not an assumed number of
  breakpoint visits. Capture expectations apply at every visit before goal
  evaluation. Keep changing predicates in `until_memory`, retain invariant
  checks, then verify the actual consumer. The
  [in-flight release case](../../../docs/runtime/foft-inflight-checkpoint.md)
  demonstrated a same-frame visit before queued key-up, followed by a successful
  observed-release/zero-request-clear suffix.
- Bound wall seconds, visits and frames independently. Verify source identity
  on each retained canonical stop. Leave a failed guard failed; preserve why it
  stopped and do not quietly continue into later phases.
- For a raw indirect receiver, stop at the accepted call site and watch a narrow
  CPU data-read region used by the receiver. Check the access PC and
  `payload_at_access`, then the canonical return. This establishes sampled
  execution without first admitting the raw target as code; pointer selection
  alone does not. The [Drone comparison](../../../docs/runtime/foft-drone-pitch-call-return.md)
  exercised this path with normal input.
- For a writer watch, resolve the live base/register-relative address while
  paused; retain the armed ID, filter readback, access PC/address/width/value and
  event position. Remove owned watches on every exit. Run a known writer control
  before interpreting a missing DMA hit as meaningful non-use.
- Treat native last-writer/reverse operations as state-moving queries. Last-writer
  is a WORD-delta search: same-value stores are invisible, and its PC alone does
  not attribute CPU versus DMA activity. They are
  not exposed by the canonical scenario API today. Never reverse across host
  disk effects, state loads or injected writes and call the result natural.
- Inspect whether a slow action is pending or persisted before retrying. Keep
  native inspection/compilation, execution, accepted validation, failed retries
  and final rebuild time separate. A checkpoint saves gameplay-prefix work;
  the current runner may still rebuild native analysis during scenario compilation.
- Stop a bounded search when a prerequisite is absent. Continue source-backed
  analysis of that prerequisite; do not manufacture the branch with an edit.

## Keep edited-state experiments in a separate fork

Use the protocol below **only with an explicitly supported, separately reviewed
experimental adapter**. The pin can edit RAM/registers, but the current canonical
game runner exposes no general edited-checkpoint experiment operation. The
synthetic test linked below validates engine mechanics, not a game adapter.
FoFT now has one [reviewed fixed balance adapter](../../../docs/runtime/foft-checkpoints.md#separate-one-balance-experiment),
with fixed selectors `foft-credit-3000` and `foft-credit-4040`, each selected
explicitly in both CLI and scenario. Inspect the actual item price and fee before
choosing a preset; a larger arbitrary balance is not exposed. It has no
arbitrary edit surface and cannot save a descendant. The
[qualified plan](references/foft-balance-plan.json) is separate from clean execution.
Do not edit a `.clstate`, use raw RPC or weaken original-media checks.

1. Reload a fresh copy of the qualified baseline into an isolated scratch
   process. Record root/snapshot/receipt, payload, ROM, emulator and profile
   identities and the exact canonical stop. Do not overwrite the natural root.
2. Read and record the actual original scalar/register. Require the expected
   value, address domain, width and endianness before editing. Change exactly
   one RAM scalar or one data register; record the new value and read it back.
   Treat PC/SP/SR changes or multiple fields as a different, reviewed experiment.
3. Start a new reverse-history boundary after the edit. Mark all subsequent
   results `edited_state_experiment`, including any saved descendants. A new
   anchor does not erase the experiment's provenance.
4. Apply the same bounded suffix as the clean control and compare the first
   differing decision/output. Reload the original baseline again for a clean
   repeat; undoing the scalar alone does not restore devices, stack or time.
5. Report a conditional effect of the changed input. Never use it as proof that
   normal play reaches the state, that an original-media gate passed, that the
   whole callback set is closed, or that source-built media ran.

## Close a useful checkpoint

Report three separate evidence classes:

- **Unmodified execution:** launch kind, inherited root if any, actual inputs,
  matched source/member revision, observed values and bounded failures.
- **Edited-state experiment:** baseline identity, original → changed value,
  exact edit boundary, same suffix, clean repeat and conditional result.
- **Source/rebuild proof:** durable checked annotations and deterministic assembly
  or physical placements actually verified at that revision. Do not copy an old
  disk receipt onto a new member edit or infer disk proof from a member receipt.

After reconstruction, test intentional changes with the same versioned input suffix
and separate expected differences. Preserve the original baseline; a changed
payload needs its own qualified root. Do not reuse an original checkpoint to
claim source-rebuilt parity or natural reachability of an edited-state result.

Keep ROM/media, endpoint tokens, raw RAM/register dumps, states and captures in
ignored private storage. Publish only reproducible recipes, filtered evidence
and checked source changes. Run focused checks during iteration and the final
required byte-exact gate once per coherent output change. Publish an export only
when the buildable listing changes. Record the next exact action and its missing
prerequisite rather than starting a speculative trace.

For audited examples/tests and remaining implementation work, read
[the capability audit](references/capabilities.md) and
[examples](references/examples.md). Do not treat documentation or a synthetic
fixture as evidence that a particular game run completed.

When native preparation dominates a short experiment, retain the existing numeric
profile and input identities rather than repeat an unchanged run for timing.
Separate wall time from nested CPU-clock counters; they may omit entire proof
loops, and `decode_seconds` can measure section setup rather than instruction
decoding. Reuse only an exact resident artifact or a dependency-proved phase
product. Keep changed-candidate checks and independent final verification distinct.
See the measured [native-stage finding](../../../docs/analysis/native-analysis-stage-profile.md).

For an ordinary overwrite of an existing authored source comment, the normal
Restore owner may now prove and use a frozen-plan view. Check
`workflow_profile.comment_projection.used`; additions, imported replacements and
non-comment dependencies still take the full path. Preserve the inspected revision
and journal identity rather than requesting a skip. The final verifier remains
independent. See the [checked transition](../../../docs/analysis/resident-comment-edit.md).

### Capture preconditions at the right stop

A phase's `capture` also runs after its memory-access watch. If the watched
instruction changes a field, a pre-write `expect_hex` cannot simultaneously be
its post-write expectation. Keep that field as a factual read and check both
snapshots against the source operation, or split the canonical phases. The
[Fusion purchase replay](../../../docs/runtime/foft-fusion-launch-call-return.md)
exercised this: 4,040 before debit and zero afterward, with the CPU access PC
qualified separately. Check live root fields rather than assuming initial source
data survived initialization. Its clean comparison reused preparation in 0.43 s
versus 453.64 s for the first case; a failed group invoked again still pays cold
preparation, so cheap recipe checks should precede the run.

### Follow a natural counter without editing it

Use monotone source-counter goals with separate visit/frame/wall budgets when
an ordinary timeout is predictable. The [Fusion expiry case](../../../docs/runtime/foft-fusion-natural-expiry.md)
used seven milestones and reached all 201 qualifying visits without a timer
edit. Put the decisive write watch on the zero-goal phase itself: the runner
arms it after the goal matches and before executing that instruction. Starting
another same-PC phase could step past the very write being investigated.
Keep changing fields factual in the shared pre/post-watch capture, and preserve
the earlier bounded negative as a separate result. This is an observation
workflow, not permission to rebind stale checkpoints or introduce a state edit.

### Preserve the scoped inspection context

Submit `inspection["context"]` unchanged for a scoped edit. A command's preview
`target_context` can contain display-only `element_kind: null`; forwarding it
fails exact context equality. After a refusal, verify the actual revision and
journal before using saved inspections; changed revisions require reinspection.
The [proximity source pass](../../../docs/analysis/foft-fusion-proximity-source.md)
confirmed that a refusal can release the resident preimage and make corrected
preflight cold. A cheap exact-context check prevents that whole repeated setup;
it does not replace the server's ownership/revision validation.

The disk-set entry point now rejects that preview-only field before entering
the mutation/artifact scope. Synthetic single/batch cases verify no artifact
access or journal mutation, retained preimage reuse after correction, and
unchanged member authentication. This narrow early refusal does not replace
exact native context checking or alter failed-mutation cleanup. Still compare
every proposed context with its pinned inspection before sending the batch.

When admitting a raw body, separate producer-proven entry facts from contracts
that still need decoded operand review. After a data-to-instruction change,
check all rendered comments and their authored IDs: `comment.edit` is additive,
and row kind is part of its identity. Editing at the same offset can create a
second comment. Undo an obsolete annotation by its original history action,
then verify that only the intended comment remains before the final gate.
