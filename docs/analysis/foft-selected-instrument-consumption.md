# Selected instrument consumption and the IRQ-mask boundary

The [second selection receipt](foft-natural-selected-instrument.json) follows
the previously observed track-1 instrument selection into its own note-start.
All 248 canonical phases pass. This is a fresh original-media replay with
unchanged normal controls, not an assigned track, countdown or instrument.

## Due row and same receiver

At the real `$58CD2` caller, the bounded observer waits 23 visits until track
1's row-countdown BYTE is 1 at frame 10525. A4 is `$58A34`, A1 is voice 1
`$5821A`, and the selected track header remains `$59124`. The ordinary helper
decrements the countdown and reaches `$58E8E`; the current instrument then
reaches `AudioStartVoice` at `$58280`. Both track and header agree with the
earlier map read and publication. This closes the receiver mismatch in the
first experiment without discarding that earlier result.

The source derives sample `$5F462` from table `$590B0` plus `$63B2`. At `$582A4`,
A3 holds that sample address and A2 is `$DFF0B0`; at `$582AC` the channel-1
programmed LC/LEN agree: `$5F462`, 500 WORDs. The live 64-byte prefix agrees
with the existing instrument-3 sample. The selected header, map/table indices,
packet boundary and package-owned sample are rechecked by the receipt.

The original startup masks interrupts while programming. Its callback-store
and phase-publication bracket reinstalls `$58458` and changes phase `$8000`
to 2, with instrument pointer `$59124`. The old callback already had that
same value: endpoint equality must not be described as absence of a store.
No unresolved callback is admitted as static code or as a closed target set.

## Selected sample reaches actual DMA

After the track returns at `$58CD6`, the existing four-file bus capture is
independently re-decoded from retained sidecars. It records **108 channel-1
WORD reads**, all matching the approved `audioInstrument3Sample.bin` bytes:

| Native file label | Selected-sample WORD reads |
| --- | ---: |
| 10526, partial | 0 |
| 10527 | 36 |
| 10528 | 36 |
| 10529 | 36 |

Addresses cover `$5F462..$5F538`, exclusive end `$5F53A`: 216 bytes of the
1,000-byte sample. Records identify subtype 1, register `$BA`, hpos `$F` and
two-byte reads. No recorded write touches that selected PCM window. There
are no dropped samples or omitted matching records. These are selected-window
observations; other sample addresses and channels are not excluded.

## The later disable is a different channel

The next natural audio-acknowledge DMA store is not until frame 10668.
A CPU MMIO watch at `$DFF096` records a WORD write **8** from the original
`$584FE` instruction. Backend filter readback, current writer bytes and native
source offset all verify. DMACONR reads `$07EF` before and `$07E7` afterward;
the current level-4 vector is `$584DE`.

That mask clears **channel 3**, not selected channel 1. Its following four
files have no reads in the selected instrument-3 window, but the large elapsed
interval and wrong channel prevent attributing that absence to completion or
drain of this note. It also does not prove that channel 1 fetches no other
sample. The [lifetime receipt](foft-selected-sample-lifetime.json) explicitly
records `matches_selected_voice: false` and leaves selected completion/drain
unproved. The first fetch interval and qualified disable are separate facts.

## Reproduction and next lifetime edge

```sh
python -m amiga_reversing.tools.foft_count_ownership_scenario \
  --stage music-index-follow --output <fresh-private-scenario.json>
```

Recipe SHA-256:
`00f2e3a418b5c265ec8224b27bec3b200187ab749e10f15ed4af794743a428f4`.
Use the canonical original-media CLI with pinned inputs and fresh private
state. The due-row search is capped at 128 visits/512 frames, each profile at
four frames and four ranges, with existing source-identity checks unchanged.
The source/build verification remains linked from the first selection report;
all original assets, generated assembly and target exports remain unchanged.

The next useful lifetime edge is the **same voice's next normal note**, rather
than assuming the next audio IRQ belongs to it. `music-retrigger` qualifies
the next track-1 due caller again, observes the new note/header, and watches
the stock `$58292` DMA-clear before new LC/LEN programming. Its one-frame
old/new sample window starts at `$58296`, after that watched write. Even a
zero-read result there would not cover the write-to-arm gap or establish
universal bank-replacement safety. No sample ending, note or IRQ is forced.

That [retrigger follow-up](foft-natural-retrigger.md) now records mask 2 for
the correct voice and the old/new programmed references. Its measured
two-CCK write-to-arm gap has no channel-1 slot under the pinned emitter;
the single partial bus file has no old/new fetch. The first fetch after
re-enable is still a separate missing observation.
