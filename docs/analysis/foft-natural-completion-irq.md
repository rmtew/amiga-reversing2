# Natural audio IRQ versus note replacement

The [filtered original-media receipt](foft-natural-completion-irq.json) records
257 successful canonical phases. It extends the unchanged normal replay with
one bounded qualification at the channel-three track selector `$58CE6`:
voice `$5825E` must naturally have hold WORD 2 at +14. That takes 125 visits,
ending at frame 10667, within the 256-visit/512-frame bound.

## What the IRQ witness establishes

The next `$584DE` entry, at frame 10668, is guarded against **any** intervening
`AudioStartVoice` entry at `$58280`. The same guard remains installed through
the enabled-mask and DMA-clear anchors. It is never hit. No note, counter,
callback, interrupt or memory/register value is assigned by the observer.

| Boundary | Selected request / enable | Channel-three DMA / voice |
| --- | --- | --- |
| Hold 2, frame 10667 | INTREQ `$0080`, INTENA `$4678`: selected request bit `$0400` is clear and enabled | DMACONR `$07EC`, phase `$FFFF`, hold 2 |
| IRQ entry, frame 10668 | INTREQ `$0580`, INTENA `$4678`: selected request is now set | DMACONR `$07EF`, phase `$8000`, hold 1 |
| `$584F0` after intersection | D0.W is `$0400`; other pending audio bits do not survive INTENA intersection | Same header `$590EC`, callback `$58458` |
| `$584FE` actual DMA store | Earlier source instructions have cleared INTENA/INTREQ bit `$0400`; D0.W is now 8 | Backend-confirmed CPU WORD write 8 to `$DFF096`, DMACONR `$07EF` → `$07E7` |

The actual writer's fresh bytes and canonical source offset verify. This is
an **interrupt-handler clear**, distinct from the earlier channel-one
**note-programmer clear** at `$58292`. It is not inferred merely from a vector
or a DMA flag. The current level-4 vector is `$584DE`. Entry and RTE have the
same six-byte 68000 SR/PC frame, the original full D0 and SP are restored, and
normal foreground execution follows. This pass does not add an exact
single-retirement RTE-successor observation.

## Terminal-word evidence and its limit

Current LC is `$59982`, LEN 9,500 WORDs, PER 713, volume 64. The live instrument
header, sample head and sample tail match the pinned owner and existing
`audioInstrument1Sample.bin`: 19,000 bytes ending at `$5E3BA`.
At IRQ entry AUD3DAT equals the last asset WORD. That value occurs at just
one aligned WORD position in this asset: offset **18,998**.

Pinned Copperline's debugger exposes `dat_latch`; both CPU data writes and DMA
arrivals can update it. Thus the unique value is useful evidence, but it is
**not an observed terminal bus address**, working-pointer reload or full
sample lifetime. The earlier DMA-enable edge and current ADKCON attachment
state are not captured here. Startup-versus-rollover causality remains
conditional until the complementary bus/enable ordering is established.

## After the handler

Four retained native bus files independently re-decode exactly. They contain
five channel-three head reads at offsets **0, 2, 0, 2, 4**, with no tail read
or recorded write in the selected sample windows. Every value matches the
existing asset. The first head read is before every recorded voice-three
write in the interval. Later CPU stores publish hold 192 and phase 2, followed
by the original phase 1 and `$FFFF` sequence: the following natural note is
present in this window. Its header pointer is stored again even though its
value remains `$590EC`.

Those later head reads therefore cannot all be described as uninterrupted
continuation of the IRQ's note. They are not evidence of audible drain. The
separate complementary cold run profiles across the hold-two/IRQ boundary;
its result must retain its own provenance rather than being inserted into
this earlier run's receipt.

## Reproduce

```sh
python -m amiga_reversing.tools.foft_count_ownership_scenario \
  --stage music-completion --output <fresh-private-scenario.json>
```

Recipe SHA-256:
`f92e32d4107238c34c8ebae17f6bd18e513163dc5b576d443f2ca978559bbcd7`.
The committed author reproduces the actually executed private recipe exactly.
Run through the canonical original-media CLI with pinned inputs and fresh
private state. Preserve raw captures privately. This is an observer recipe,
not an assertion that every naturally reached audio IRQ is sample completion.

## Control inventory and distinct outcomes

| Original site or field | Width / role | What it does not prove |
| --- | --- | --- |
| `AudioStartVoice` `$58280`, DMA write `$58292` | Saves SR, masks interrupts; clears the voice's INTENA mask and DMA bit; programs LC/LEN and publishes instrument/callback/phase 2 | This is a tracker note start or replacement, not a Paula-completion acknowledgment. DMA clear alone does not immediately exclude a retained request. |
| `Audio2` +0 / +2 / +4 | WORD DMA mask / WORD IRQ mask / WORD channel offset | Current values need checking; arbitrary masks or offsets are not automatically audio-only. |
| `Audio2` +6 / +14 / +26 / +30 | WORD phase / WORD hold ticks / LONG callback / LONG instrument pointer | A phase or hold value is player state, not the internal Paula length counter. |
| `AudioUpdateOneShotVoice` `$58458` | Phase 2 sets DMA and becomes 1; phase 1 clears the current pending IRQ, enables its IRQ mask and becomes `$FFFF` | This suppresses the initial-start IRQ under the stock two-tick sequence; actual current request timing and competing writes still matter. |
| Same negative-phase consumer | Tests hold and DMACONR; zeroes volume when its DMA bit is off | It does not wait for the analogue/DAC/filter output to drain. |
| `MusicBankAudioInterruptAcknowledge` `$584DE..$58506` | Reads INTREQR, intersects `$0780` and INTENAR; clears those enabled/request bits, shifts right seven, clears corresponding DMA bits, restores D0.W and RTE | The vector or an IRQ flag alone does not identify a terminal sample fetch. Start-up and CPU-fed audio can also request an audio interrupt. |
| Level-4 vector `$70` | LONG entry address | Current vector bytes must agree with the source being attributed. |
| INTENA / INTREQ | Audio bits 7..10; channel 1 mask `$0100`, channel 3 mask `$0400`; master INTENA bit 14 | Request versus enable must be kept separate. The handler can acknowledge more than one audio channel. |
| DMACON / DMACONR | Audio bits 0..3, DMA master bit 9; channel 1 mask `$0002`, channel 3 mask `$0008` | Programmed LC/LEN are latches, not the live fetch pointer or length. |
| ADKCON audio attachment controls | Bits 0..7 choose volume/period attachment; the stock bank initializer clears them | The current live attachment state is not captured by this probe. |

Pinned Copperline 1.0.0 Paula source distinguishes the first DMA-arrival IRQ
from a length-rollover IRQ and CPU-fed word IRQs. Its first DMA fetch may use
the stale pointer; the subsequent transition resets the pointer to LC, and
that first startup word is not output. On rollover, an internal `intreq2`
flag is consumed at a later output transition. Pending Agnus requests can
survive a DMACON clear. These are implementation contracts, not observations
of hidden state in this run; a fetched WORD cannot be equated with an audible
WORD or final output drain.

Source provenance: official v1.0.0 `src/chipset/paula.rs`, independently matched
to cached release-tree Git blob `0c66bfac5d9d6f613c2a1e64f5c675c8349ebeb7`,
SHA-256 `e8d67b605c717ef45a451c846e01c48eb2b299a39702a701c3cf15dbf9129363`.
Relevant transitions are at lines 1873–1976, DMACON/request handling at
2010–2053 and 2117–2144. The source is read for interpretation, not compiled
or substituted for the pinned executable. The raw source cache is private.

The [completed complementary bus replay](foft-natural-terminal-dma-window.md)
now records the terminal source-address sequence, level-four vector traffic,
head restart and later note setup. It preserves both runs' provenance and the
remaining original-enable/full-iteration/audible-output boundaries.
