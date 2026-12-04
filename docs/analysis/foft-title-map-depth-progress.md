# Title map-pass depth progression

This bounded original-media case follows the first enabling edge for the title
saved-point line model. It replaces a long model-writer wait with explicit
completed-pass counting and a before/after observation of the actual depth
subtraction. It does not instrument the later model callback.

## Source contract and declared counters

The initial all-set title-phase flags select the ordinary map arm. At runtime
`$2BCF8` the arm calls `$2D41E`, then at `$2BCFE` calls `GalaxyMapBeginFrame`.
Its canonical return is `$2BD04`, which calls the complementary helper `$2D46E`.
The helpers exchange/sign-change the same orientation row pairs in opposite
directions. Neither helper directly writes the depth WORD. The actual depth
writer is `SUBQ.W #3,$1E334` at `$2BD0A`, followed by `BPL` at `$2BD10`.
The title map's nonzero intro WORD returns before ordinary cursor/zoom handling.
This is a completed-map-pass update, not a guaranteed per-frame decrement.

The scenario declares all observations before native preparation or emulator
launch:

1. Stop at the active map arm and its map call; read depth and phase flags.
2. Count three returns at `$2BD04`, retaining the first and third depth captures.
   This phase has independent limits of three visits, 120 frames and 20 seconds.
3. Stop immediately before the third pass's subtraction at `$2BD0A` and after it
   at `$2BD10`, retaining the depth WORD and SR.

There are no checkpoint loads, state writes, alternate inputs, model probes,
watchpoint-derived code admissions or extended 1,200-frame wait. Each new source
window and all capture/visit/frame declarations were cheaply checked against
current authenticated bytes before invoking the existing canonical runner.

`GalaxyMapBeginFrame` projects a catalogue with a mutable last-index WORD and
per-point helper calls before it returns. Thus an instruction inside its point
loop at the end of an arbitrary frame budget does not tell how many whole map
passes completed. The previous 1,200-frame negative is retained unchanged.

## Scope

The source initial depth is 1,200. Conditional on that value, successive completed
passes and no competing depth writer, the signed negative transition first
occurs on subtraction 401 (`1200 - 401*3 = -3`). The source then clears the next
title-phase WORD and initializes expansion; the separate expansion threshold
must also be crossed before the connection-model writer. This arithmetic is not
an observed transition, a per-frame timing estimate, or proof of global writer
exclusion. No model probe is justified merely by a count of elapsed frames.

The next discriminating test after observing ordinary depth progress is a bounded
memory goal at the subtraction's branch for the real signed transition, before
arming the model writer. A full model/line entry and return, saved-point freshness,
current count balance and visible line remain separate obligations.

## Natural result

The [tested scenario](../../runtime/scenarios/foft-original-title-map-depth-progress.json)
passed in one fresh Copperline 1.3.0 original-media cold boot, using only normal
English selection/release. Boot and main loaded byte-exact; every canonical stop
matched its pinned source. There were no guest edits or checkpoint loads.

| Stop | Completed-pass position | Depth WORD | Frame |
| --- | --- | ---: | ---: |
| Active map arm `$2BCF8` | Before first map call | 1200 | 2221 |
| First `$2BD04` visit | First completed return | 1200 | Not retained separately |
| Third `$2BD04` visit | Third completed return | 1194 | 2235 |
| `$2BD0A` | Before third subtraction | 1194 | 2235 |
| `$2BD10` | After third subtraction | 1191 | 2235 |

The counted phase observed all three requested returns. The intro WORD was
`$FF00` at first and third returns. SR was `$2000` at the branch stop, with N
clear; the probe stops before executing the BPL. This proves sampled ordinary
progress through the first map stage and the actual three-unit subtraction. It
does not observe the later signed-negative transition or connection-model setup,
establish a universal frame rate, or exclude all competing writers.

The [filtered receipt](../validation/foft-title-map-depth-progress.json) binds
executed analysis `5612866708763a076dbddbc9a43d086a26ba45d1` and member revision
`e2e1ce3cb2ca3839f8a0389150e345d105648f6af8da12a2cfd59bfcfd9d608d`.
The earlier 1,200-frame model-writer absence remains a bounded negative, not a
stuck-title diagnosis. No callback, line, saved-point freshness or count-balance
claim is added.

## Unchanged reconstruction and measured cost

The member revision, complete source-package hash, main source and 37 assets
match the published background checkpoint and its independent native/vasm and
five-placement receipt. No reconstruction fact, source or target export changes;
no unchanged build or disk gate is rerun. The two existing scalar-footprint and
address-copy baseline failures are not rerun or presented as passing.

The CLI took 542.81 seconds. The compiled scenario was written 469.06 seconds
after start; that interval includes preparation/setup/compilation, not a pure
native CPU timer. The remaining 73.75 seconds includes cold boot, observation
and cleanup. The short observation used only fourteen frames from the active
map-arm stop through the third return; this is one sample, not a rate guarantee.
No failed admission, retry, state edit or alternate route was used. Raw media,
ROM, runtime state and captures remain private.
