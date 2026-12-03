# Music IRQ return to rasterization and bounded PCM use

This follows the [saved-frame checkpoint](foft-natural-music-irq.md) with a fresh
cold replay. All 241 canonical phases pass on the original media. The
[IRQ receipt](foft-natural-music-irq-dma.json) and
[independently decoded bus receipt](foft-natural-audio-dma.json) contain filtered
facts and hashes, without original bytes, raw slot files or a waveform.

## Immediate return, not just a later frame

The new `$108A6` stop captures all fifteen GPRs before the original MOVEM save.
Those values equal the saved LONGs, the registers restored at `$10A94`, and
the registers at the immediate `$15E60` successor. The six-byte SR/PC frame
agrees before the save, after music, after MOVEM and before RTE. At that
successor SR is the saved `$2004` and SP is `$B36E`, exactly six bytes above
RTE's `$B368`. Exactly **one instruction retires** between `$10A9A` and
`$15E60`. No PC, SR or stack was assigned to obtain this result.

The successor is `RasterizeProjectedPolygon`. Its current stack return LONG
is `$198AC`: the byte-checked native row at `$198A6` is the original JSR from
`DrawProjectedPolygonFaces` to this rasterizer. The restored D7.W is 4, A0
is the established `sceneryQuadFaceTemplate` address `$4AC04`, and D2.W is
`$3C`. This connects the enabled tick's complete return to a concrete scenery
face submission. It does not identify current face contents or prove the
eventual visible pixels merely from those pointers.

The original controls and code are unchanged. Count 2 and the sampled
view/backup/pose values agree across pre-save and immediate return. The saved
registers are not a substitute for these separate memory observations, and
neither is a continuous write exclusion or an all-callback rule.

## What actually fetches the sample

The following normal frame at `$4744C` arms the existing bounded profiler.
The four files carry native frame labels 10479–10482, first marked partial;
the arming stop is frame 10478. File labels and arming/stopping events are
retained separately. All **284,204** slots and sidecar extents independently
re-decode to the runner's result, with zero dropped samples and zero omitted
matching records. Coverage claims apply to those recorded slots and selected
ranges, not every cycle between the host's arm and final pause.

There are **332 audio-channel-0 WORD reads** in the instrument-zero window:

| Native frame label | WORD reads |
| --- | ---: |
| 10479, partial | 80 |
| 10480 | 84 |
| 10481 | 84 |
| 10482 | 84 |

Their addresses advance by two from `$591BA` through `$59450`, exclusive end
`$59452`. Every fetched WORD equals the corresponding bytes of the existing
2,000-byte `audioInstrument0Sample.bin`; the complete asset is not recopied or
exported. No recorded transfer writes the selected sample window. The first
eight bytes and the rest of the full sample are not authenticated by these
332 reads, and address filtering cannot exclude channel-0 reads elsewhere.

The programmed LC/LEN remain `$591B2`/1,000 WORDs at the interval's frame
anchors. The [earlier current header check](foft-natural-music-irq.md) derives
that same span from table `$590B0` plus offset `$102`. These observations link
a particular live voice/header/programmed receiver to actual PCM fetches;
programmed register latches alone would not establish them.

## Voice storage is live, not immutable

The same recorded slots contain eleven CPU WORD writes in voice zero:

| Existing Audio2 field | Offset | Recorded writes |
| --- | ---: | ---: |
| playback_phase | +6 | 2 |
| hold_ticks | +14 | 3 |
| alternating_countdown | +20 | 3 |
| period_modulation | +22 | 3 |

There are no recorded writes to its first six header bytes or callback LONG
at +26. This is a bounded cell-lifetime observation, not global writer closure.
The slot format supplies addresses/widths, not a source-qualified CPU store PC;
the table does not attribute each actual write to a particular routine.
Likewise the 92 CPU custom-register events retain **unknown direction** under
the pinned emitter and are not promoted to measured writes.

## Decoder provenance and boundary

The existing parser's `copperline-1.0.0-address-v2` semantics are unchanged.
The cached official [audio-slot emitter](https://github.com/CopperlineHQ/Copperline/blob/v1.0.0/src/bus/dma_slots.rs#L730-L758)
was checked against Git blob `656e347bcea09b454cf4f446761e43b203b8c888`.
It records kind 4, subtype channel, register `$AA+16*channel`, request address,
the fetched WORD, size 2 and flags 0. All selected channel-0 events match
subtype 0, register `$AA`, size 2 and hpos `$D`. Source-file hashes are retained
in the receipt. Debugger LC/LEN values are latches, not the internal fetch cursor.

This proves bounded source-compatible sample use without recorded writes to
that selected window. It does not establish audible parity, all four channel
domains, a complete mutable live-bank hash, or sample completion and safe
release/replacement. The pinned emitter can service an already latched audio
request after a DMA-disable write; observing a cleared bit alone would not
prove that the old buffer is no longer used.

## Reproduction and next bound

```sh
python -m amiga_reversing.tools.foft_count_ownership_scenario \
  --stage music-dma --return-pc 0x15e60 --output <fresh-private-scenario.json>
```

Recipe SHA-256:
`201df7b86968fa2ee318d726850b826c21556a5e2aec9f4aa296876c834b7e6b`.
Run the canonical original-media CLI with pinned inputs and fresh private
state. The supplied PC was read from the preceding natural exception frame;
this replay independently checks it, the restored state and the one-instruction
RTE transition. Every breakpoint still requires native accepted-code identity.
Read counts, read sizes, bus windows and frame limits are unchanged. A final
plain normal-frame anchor follows the profile.

The next useful index measurement is the ordinary pattern instrument selection:
qualify an actual `$58EC6` map read, `$58ECE` instrument-offset read and
`$58ED2` track-pointer publication, capturing the packet cursor, A4's current
map-base WORD and actual D0.W at both indexed reads. Initial map sizes and
source-stream bounds do not prove those current values. Alternatively, a
completion/drain probe needs a natural audio IRQ and its qualified disable
writer, followed by subsequent fetch evidence; this four-file window does not
claim that case. No input or emulator prerequisite is missing.
