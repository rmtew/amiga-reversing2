# Replacement-sample DMA boundary

The [filtered receipt](foft-natural-retrigger-fetch.json) comes from a fresh
original-media cold run with the same normal controls as the
[one-file retrigger](foft-natural-retrigger.md). All 251 canonical phases
match current member bytes. The only scenario change is the existing bus
capture length, from one file to two. There are no guest register or memory
assignments, forced notes, changed sample bytes or checkpoint loads.

## Actual fetch order

The source-qualified `$58292` programmer again clears channel 1 with WORD
mask 2: DMACONR `$07EE` becomes `$07EC`. The watch stop and `$58296` profile
anchor have identical PC, CCK and retired-instruction count. Current header,
track and voice evidence identifies replacement header `$59140`, sample
`$5F84A`, length 1,675 WORDs; the old sample is `$5F462`, 500 WORDs.

Both native slot files independently re-decode exactly, without dropped or
omitted matching records. Their selected-window reads are:

| Native file | Old sample | New sample |
| --- | --- | --- |
| 10538, partial | none | none |
| 10539, full | one WORD at offset 786, row 3 | 75 WORDs, offsets 0 through 148, rows 4 through 311 |

All 76 records are channel 1, register `$BA`, two-byte reads at hpos `$F`.
Each fetched value matches its corresponding existing INCBIN asset. The new
sample addresses advance by exactly two bytes from `$5F84A` through `$5F8DE`:
a contiguous **150-byte prefix**, exclusive end `$5F8E0`, of the 3,350-byte
sample. The old read precedes the first new read in the ordered bus records.
No further old-window read and no write to either sample window is recorded
inside the retained interval. Other addresses and future intervals are not
excluded by these selected ranges.

The first partial sidecar hash is identical to the previous independent cold
run. That earlier observation was correct for its shorter window; extending it
exposes the additional old read and the new prefix. The later ordinary frame
10542 again has instrument `$59140`, LC `$5F84A`, LEN 1,675 WORDs and channel
1 enabled. These programmed latches are checked separately from actual reads.

## Clear does not establish immediate drain

The old sample is actually fetched after the programmer clear and before the
new address stream. This closes a useful negative claim: a cleared DMACONR
bit alone cannot certify that the old buffer is already unused.

The cached pinned Copperline 1.0.0 `step_audio_dma_slot` requests the current
Paula DMA request and reads its address before granting it; there is no new
DMACON enable test in that slot body. Its source blob is
`656e347bcea09b454cf4f446761e43b203b8c888`, SHA-256
`8cd1c13dca0ae85f1445e1d97a1e96b3b4d01e86df57b4dc5866c8d70608791b`.
This is consistent with servicing a retained request. The capture does not
expose when that internal request was latched, so its precise cause is not
promoted to an observed internal-state fact or a real-hardware timing claim.

This interval proves the replacement fetch starts at offset zero and bounds
its sampled contiguous prefix. It does not cover the full sample, establish
natural completion, final audible drain, safe bank replacement or all future
old-buffer lifetimes. No audible comparison was performed.

## Reproduce the exact bounded variant

Author the existing scenario into fresh private storage:

```python
import json
from pathlib import Path
from amiga_reversing.tools.foft_count_ownership_scenario import build_music_retrigger_scenario
recipe = build_music_retrigger_scenario()
phase = next(p for p in recipe['phases'] if p['name'] == 'retrigger_program_resume')
phase['chip_bus_trace']['frames'] = 2
Path('fresh-private-scenario.json').write_text(json.dumps(recipe, indent=2) + '\n')
```

Recipe SHA-256:
`c9df4c85aab2fa4e6071258f73f0a003be74efb302596fd41c303338270d757c`.
Use the canonical original-media CLI, pinned disk/ROM/runtime, and a fresh
private state directory as in the preceding report. Independently call
`read_bus_profile` with the returned profile path, ranges and `max_frames=2`;
compare it with the runner profile before interpreting records. Raw bus files,
ROM, disk, private result and sample values remain outside Git.

## Verification

The fresh normal Restore build result is byte-identical to the preceding
result: native and vasm match all three independent members, with music 9
from its canonical main slice. All four direct plus one embedded placement
independently re-decode; 287 sectors rebuild to the exact original IPF. All
37 INCBIN assets and target exports are unchanged. The current on-disk build
receipt hash and serialized build-result hash are distinguished in the JSON.
The focused aggregate suite reports **713 passed, 2 optional skips**. The
unrelated scalar-footprint `[partial]`, alias/ORG and missing inert-plan
baselines were not rerun. Runtime uses the original media; the rebuilt image
has not thereby been executed.

## Audio path and remaining proof boundaries

| Stage | Evidence | Status and limit |
| --- | --- | --- |
| Foreground interruption and tick return | `foft-natural-audio-dma.md` | Natural pre-save, 68000 synthetic SR/PC frame and RTE successor agree. This is the pinned bank and sampled invocation. |
| Current instrument selection | `foft-natural-instrument-index.md` | Track 1 base 8 + selector 3 reads map index 11, yielding offset-table index 12 and header `$59124`. No all-input index bound or full mutable-bank identity. |
| Selected instrument consumer | `foft-selected-instrument-consumption.md` | Same track's due row reaches voice 1 and programs sample `$5F462`, 500 WORDs; 108 source-matching PCM WORD fetches. |
| Replacement and selected-channel clear | `foft-natural-retrigger.md` | Next normal track-1 note selects `$59140`; actual `$58292` WORD mask 2 clears channel 1. Current headers and old/new asset spans match the pinned owner. |
| Replacement DMA consumption | This two-file capture | Actual old offset 786, then new offsets 0..148. New 150-byte prefix is contiguous; completion and future exclusion remain unproved. |
| Terminal IRQ and drain | [Later channel-three pair](foft-natural-terminal-dma-window.md) | Channel three now has ordered terminal-tail/vector/handler and later-note evidence. This does not retroactively complete channel one; original enable/full-iteration and audible drain remain open. |
| Bank replacement and display/IRQ coupling | Still open | No complete live-bank hash, all-writer closure or proof that every replacement is safe. A pinned callback invocation and source-exact build do not supply those facts. |

The next concrete question should change the evidence domain: qualify an actual
channel-1 completion IRQ (mask 2) versus the next ordinary note's programmer
clear, and retain the last sample-read interval across that event. Another
short replay of already captured initial fetches would not close completion.
Any such case must occur naturally; bounded failure to observe it is a negative
result for that search, not permission to force a phase, count or IRQ.

The [subsequent paired IRQ/bus pass](foft-natural-terminal-dma-window.md)
advances a different, naturally reached channel-three note through its final
source-address reads and interrupt traffic before the next note. The same
voice's earlier enable/request-clear sequence is the concrete remaining proof;
this does not turn the channel-one replacement prefix into completion evidence.
