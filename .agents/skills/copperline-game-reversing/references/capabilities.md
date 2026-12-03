# Pinned capability audit

- [Supported paths](#question--supported-path)
- [Pinned references](#pin-references-and-implementation-evidence)
- [Executed checks and cost](#what-ran-and-what-it-saves)
- [Ranked follow-ups](#ranked-follow-ups-outside-this-skill-change)
- [Review corrections](#review-corrections)

## 1.3.0 qualification update

The project provisioning pin is now 1.3.0; see the
[separate qualification](../../../../docs/copperline-provisioning.md). Fresh
reverse history is explicitly armed, and the synthetic native D0-condition
control now reads D0 correctly. The original-media docked-state comparison has
matching selected fields and the same failed funding guard; retired-instruction
counts differ. The final focused suite passes 331 tests on each release,
including three real-emulator fixture cases per version. No old states or
screenshots were reused. The table below is the
retained **1.0.0 baseline audit**, not a claim that its parser trap persists in
1.3.0. Its workflow and evidence separation remain applicable.

Audit the executable and integration separately. This review used Copperline
**1.0.0**, protocol 1, A500OCS/PAL/68000, 512K chip +512K slow. The local
executable SHA-256 was
`e92e5d527369ae7565e8d8b16f978da7c6868f41aa4b0d8e01a9e7f4956eea3c`;
that is this platform's executable, not a universal release-file hash.
The peeled v1.0.0 source is `1a284cde0ff5ff6e460e906dbc98cf5b903e7c87`.
No current-main or 1.1.0 capability is assumed.

## Original-media checkpoint extension

The [FoFT main-member checkpoint workflow](../../../../docs/runtime/foft-checkpoints.md)
extends the same checkpoint service with a distinct original-media root. It is
not a direct-payload adapter or fresh cold boot on resume. The retained 1.0.0
audit table below describes the historical baseline; its FoFT checkpoint
restriction is superseded only by this reviewed unedited path. Edited-state
experiments still require a separate adapter.

## Question → supported path

| Workflow | Canonical runner today | Native pin / separate scratch | Integration or evidence limit |
| --- | --- | --- | --- |
| Known field's next writer | `memory_access_watch`, CPU ranges, engine-filtered address watches and qualified `access_writer_stable_key` | Synthetic CPU watch saw both a changing WORD store and a same-value store, with writer-byte checks. | Read back filters; distinguish event writer from stopped PC. Single-address DMA granularity is not an asserted byte range. |
| Earlier writer | No scenario last-writer/reverse query | `last_writer`, reverse steps/frames/continue, anchors | Requires a checked state-moving query adapter; WORD-change search misses same-value stores and does not by itself attribute CPU versus DMA. |
| Rare branch | Canonical `occurrences`, `max_frames`, memory `until_memory` goals and bounded normal input | Native PC `cond` / `ignore` | Memory-condition positive control passed. **`"d0"` parses as hex `$D0`** in this pin; do not assume a data/address-register condition works. No native-expression passthrough exists in scenarios. |
| Repeated suffix | Direct-payload `--checkpoint-save` / `--checkpoint-load` and `verified_checkpoint` | Native state save/load | Receipt/context/register/PC validation is essential; `state.load` drops queued input, so schedule the suffix afterward. FoFT original-media mode rejects these flags. |
| One-variable experiment | No general game-state edit operation | Synthetic save → clean suffix → reload → D0 42→99 → same suffix → clean reload/repeat passed | A reviewed game experiment adapter is still needed. Existing raw transport tests are not a game admission surface. |
| Original/rebuilt comparison | Separate qualified runs, same-input phase and field comparison; separate source/physical rebuild checks | Native `copperline-ctl diverge` can narrow frame/register/RAM differences | This AppImage contains only `copperline`, not `copperline-ctl`. No live A/B divergence test or canonical role-bound two-run wrapper was performed. |
| Timing/traffic | `chip_bus_trace`, bounded profiles/sidecar re-decode, access watches | Native instruction trace/profile/waveform facilities | Use the runner's supported subset; reject losses/omissions for complete-window claims. Do not collect timing traces for a simple value question. |
| Unknown address | Inspect source/xrefs first; no scenario delta-search operation | Desktop console `HUNT` narrows writable-RAM candidates by value/change | Source-verified, not exercised here. A separate discovery technique, not a headless runner feature or semantic ownership proof; do not start a visible emulator under this skill. |

## Pin references and implementation evidence

Read the immutable [control contract](https://github.com/CopperlineHQ/Copperline/blob/1a284cde0ff5ff6e460e906dbc98cf5b903e7c87/docs/debugger/control.md),
[profiling format](https://github.com/CopperlineHQ/Copperline/blob/1a284cde0ff5ff6e460e906dbc98cf5b903e7c87/docs/debugger/profiling.md),
[reverse limits](https://github.com/CopperlineHQ/Copperline/blob/1a284cde0ff5ff6e460e906dbc98cf5b903e7c87/docs/debugger/reverse.md),
[divergence tool](https://github.com/CopperlineHQ/Copperline/blob/1a284cde0ff5ff6e460e906dbc98cf5b903e7c87/docs/debugger/diverge.md)
and [console HUNT](https://github.com/CopperlineHQ/Copperline/blob/1a284cde0ff5ff6e460e906dbc98cf5b903e7c87/docs/debugger/console.md).

The [last-writer implementation](https://github.com/CopperlineHQ/Copperline/blob/1a284cde0ff5ff6e460e906dbc98cf5b903e7c87/src/emulator.rs#L2102-L2187)
compares WORD values between CPU steps and relocates the machine on a found
change. Its PC alone is not an engine-attribution certificate. The
[condition parser](https://github.com/CopperlineHQ/Copperline/blob/1a284cde0ff5ff6e460e906dbc98cf5b903e7c87/src/control/exec.rs#L2150-L2215)
tries numeric parsing before register names, explaining the D0 ambiguity.
Read back the actual condition instead of trusting successful registration.

The existing repository operations remain authoritative:
[copperline_session.py](../../../../amiga_reversing/tools/copperline_session.py),
[copperline_runtime.py](../../../../amiga_reversing/tools/copperline_runtime.py),
[copperline_checkpoint.py](../../../../amiga_reversing/tools/copperline_checkpoint.py)
and the [runtime guide](../../../../docs/copperline-runtime.md).
No runner, handshake, profile, media or evidence guard was changed for this skill.

## What ran and what it saves

- The real pinned toolchain ran the new
  [synthetic fixture](../../../../tests/test_copperline_game_reversing_skill.py):
  CPU write positive controls, equal-store contrast, state-moving last-writer,
  native memory condition, and isolated one-register differential replay.
  Injected synthetic instructions/PC are fixture setup, explicitly not game evidence.
- **214 tests passed with no skips**, including three opt-in real-emulator cases
  (two existing lifecycle cases and the new synthetic audit). Existing
  control/runtime/session/checkpoint tests exercise admission, cleanup,
  counted goals, watch filter readback and loss handling. Synthetic service tests
  do not establish a fresh Pandora playthrough.
- The one natural FoFT cold probe at source revision
  `7647ec33a47186ad7eff1f4ab6267e824fd452a28f4ddadb1f2e7dc984f487ab`
  observed mode `$30`, credits 150, slots `0/-1`, stock 0. Only English/Space ran;
  the 2,020-credit guard stopped before Tab/shop input. No purchase or deployment
  was observed. File timestamps place native inspection/compile at about 450s
  and execution/report at 67s; these are approximate stage times, not exclusive
  source-analysis timings. There were no target edits, accepted mutation waits
  or target retries in this probe.
- The documented Pandora rifle chain avoids repeating a 61-canonical-phase
  corridor prefix when testing its short suffixes. That is a phase-count saving,
  not a newly measured speedup. This checkout has only the FoFT target; missing
  Pandora target/route material prevents a live Pandora checkpoint smoke run.
- The fixture reuses one saved baseline for clean/edited/clean suffixes. This
  demonstrates isolation mechanics cheaply; it does not solve game navigation.

## Ranked follow-ups, outside this skill change

1. Add a narrow reviewed experiment adapter: one expected-value RAM scalar or
   data-register edit, immutable root binding, readback, post-edit reverse anchor,
   explicit taint and clean-repeat comparison. Keep original-media admission
   exclusive and test that an edited descendant can never satisfy it.
2. Add a checked last-writer query with explicit WORD-delta semantics, retained
   history bounds, before/after position and a mandatory independent access-writer
   control for CPU/DMA attribution. Do not call `never_written` global evidence.
3. Integrate a role-bound A/B comparison/first-divergence workflow if repeated
   phase comparisons justify it. Pin the auxiliary tool/version separately.
4. Consider bounded delta search or safe native conditional expressions only
   after concrete use cases; reject register/immediate ambiguity and read back
   compiled predicates. Preserve canonical source anchors and finite budgets.

Do not implement these by adding arbitrary RPC to scenario JSON or weakening the
FoFT cold-original route. Keep the limitations visible when a feature is only
source-audited, fixture-tested or planned.

## Review corrections

The fresh-read review kept historical Pandora route dependencies explicit, marked
the bundled short suffix schema-tested rather than live-verified, and separated
the unavailable FoFT edited-state adapter from native engine ability. The first
synthetic condition control failed because `d0` was a hex immediate; filter
readback and pinned parser inspection identified it, and the positive control
uses an explicit memory predicate. Equal-store coverage comes from the CPU watch,
not last-writer. Schedule input after load and preserve root launch roles.

## Measured FoFT checkpoint workflow

The [1.3.0 checkpoint qualification](../../../../docs/runtime/foft-checkpoints.md#qualified-130-result-and-cost)
measured cold compilation/runtime 427.43/69.95 seconds and fresh resumed
compilation/runtime 428.68/6.65 seconds. The checkpoint removes gameplay lead-in;
it does not remove native compilation. Check the process's CPU activity and the
compiled-scenario file before classifying that interval as an emulator stall.
Do not repeat pending materialization or cache around proof invalidation.

One failed Tab suffix (408.65/9.33 seconds) exposed a useful source-first check:
translate raw keycode → layout index → active logical index → actual reader.
The EDI WORD at keyboard offset `$84` is logical `$42`, not raw Tab `$42`;
English maps raw F8 `$57` to that logical index. The corrected input passed.
Treat draft control sequences as unverified until their mapping is checked.

The highest-value follow-up is a checked native compilation-reuse contract with
complete dependency/invalidation keys and fresh live-byte checks. It is not an
implemented technique or permission to reuse stale analysis.


## Validated preparation reuse

The [session-group workflow](../../../../docs/runtime/copperline-session-groups.md)
now implements the narrow in-process reuse follow-up. It uses `runtime_analysis`'s
existing immutable owner, not a persistent cache or new server. On the actual
clean/edited pair, compilation was 415.69/1.00 seconds and emulator time 5.66/11.95.
One artifact served both fresh processes; all original-media, source-window,
revision, snapshot and experiment distinctions remain checked. Disk-set Restore
currently dispatches through `execute_owner`/member query rather than the legacy
server listing projection; cross-HTTP runtime borrowing remains unimplemented.
For multiple unchanged-state hypotheses, group suffixes rather than repeatedly
invoke the full preparation. Do not generalize this to changed facts or other
admission paths not supported by the group.
