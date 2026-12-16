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

For physical-cell exclusion in the fixed A500OCS/512-KiB profile, account for
Chip RAM mirrors as well as the nominal address. A CPU watch is not an
all-engine exclusion; full slot files can be reprojected without replay. Keep
architectural LONG watches separate from physical WORD transfers and do not
invent instruction-PC tags for slot records. The
[return-to-load case](../../../docs/validation/definition-a2-observed-cell-context.json)
links one source-qualified store, continuous slot interval and getter evidence.
It remains an observed context, not a global pointee or an editor fact.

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
The current group contract requires checkpoint loads and forbids saves; a cold
case uses the ordinary single-session CLI. Preflight the complete phase grammar
and reuse proved normal-input prerequisites before native preparation: capture
validation alone does not check frame-budget predecessors, and avoid-breakpoints
remain armed during phase hooks.

It borrows one existing invocation-owned native artifact but starts a fresh
emulator and rechecks inputs, revision and live source identity for every case.
The measured first/subsequent compilation was 415.69/1.00 seconds; emulator time
was measured separately. This is not a new daemon or a persistent cache across
commands. Changing source/member/revision invalidates the group. Never keep a
stale owner merely to avoid preparation.

The [target workflow](../target-reversing-workflow/SKILL.md#reuse-wider-analysis-and-failure-diagnosis)
owns resident Restore inspection/edit reuse, cheap catalog/comment prechecks,
changed-fact invalidation and source verification. Runtime invocation-group
preparation is a different lifetime; there is no HTTP native-artifact borrowing
endpoint. Keep critical runner files and source bindings fixed while a group is
in flight. Record compile time separately from emulator time; do not repeat
unchanged preparation merely to benchmark it.

### Ready stock baselines and independent cases

Keep a qualified immutable clean checkpoint ready, with its original root,
source binding and receipt, rather than replaying boot for each question.
The current CLI creates/closes a fresh emulator for each case; it is not a
persistent stock-session service. Existing session groups are **sequential**.
Each case has its own process, private state/result directory and receipt;
input is scheduled after restore. The clean comparator and reviewed edited fork
never share mutable guest state. A changed reconstruction revision can invalidate
checkpoint admission even when game bytes are identical; never rebind the receipt.

Parallel fork scheduling, a persistent ready stock session, automatic draft
promotion and first-divergence orchestration remain **experimental/unimplemented**
until separately qualified. The target skill describes opt-in authored draft
snapshots and private source jobs; those do not change the stock runtime binding.
Test process/output isolation and unchanged source,
ROM/media/emulator/root identities before claiming time saved; parallel native
work may make CPU-bound preparation slower. Use the existing bounded group first,
not another daemon or raw RPC. Original-media questions need no rebuild between
observations on the same qualified binding. They still cannot certify changed or
source-rebuilt execution.

Before a long checkpoint-producing prefix, check the final canonical anchor and
its identity window: `copperline_checkpoint.save` requires a fresh `pc_matched`
result at the exact final source offset and PC **before** `state.save`. An accepted
PC alone is insufficient if the sampled window includes mutable adjacent storage.
The [title case](../../../docs/analysis/foft-title-row4-line-return.md) completed
all observations but failed that guard; preserve those observations and the exact
failure, not a fabricated checkpoint. A reviewed code-window improvement is still
a follow-up; do not replay the long route or weaken fingerprint uniqueness merely
to obtain a save receipt.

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
