# Natural instrument-map indexing

The [filtered first observation](foft-natural-instrument-index.json) records
244 successful canonical phases on the original disk. It follows the actual
map BYTE read, bank-relative LONG read and track-pointer store without setting
an index, packet, track, note or guest register.

## Actual lookup and publication

At frame 10502, the current receiver is track 1 at `$58A34`, voice `$5821A`.
The packet at `$5865E` is opcode `$83`. The existing initial-audio parser places
it exactly at pattern 7, event offset 77, a one-byte instrument-selection
packet. The observed 32-byte packet window matches the pinned member; it is
not classified as one 32-byte packet.

| Source stop | Current evidence |
| --- | --- |
| `$58EC6`, map read | Track base WORD 8 plus masked selector 3 gives D0.W=11; A0=`$58B00`, effective address `$58B0B`. |
| `$58ECE`, offset read | The map byte is 12, so D0.W=12; A0=`$590B0`, effective address `$590BC`. |
| `$58ED2`, before publication | The selected relative LONG is `$74`, producing header `$59124`. |
| `$58ED6`, after publication | Track field +14 at `$58A42` now contains `$59124`, replacing `$59140`. |

The retirement deltas are 2, 1 and 1 respectively, and A3/A4/SP remain equal
across those stops. The source store is a LONG; this is an instruction-boundary
observation, not an independent assertion of one four-byte physical bus event.

Full D0 is `$B080000B` at the map read and `$B080000C` at the LONG read.
The original addressing uses **D0.W**, so its upper sixteen bits do not belong
to either index. The current map matches the initializer's four repetitions of
`0,4,...,28`; the current eight-LONG offset table matches the original bytes.
The map is initialized runtime state, not the zero-filled map in the pre-init
payload. These are current observations, not a global invariant for every
future base, remap or packet cursor.

## Map-to-sample reference

The selected 28-byte header matches original instrument 3. Its sample offset
is `$63B2` relative to table `$590B0`, yielding `$5F462`; length is 500 WORDs,
or 1,000 bytes. Repeat length and volume delta are zero. This derived span
exactly belongs to the existing `audioInstrument3Sample.bin`, SHA-256
`d3c8e33c8aa204754af2c49fb240c12ac7c918b34baebbdcc0b514095678976d`.
The package file, complete pinned member and source offset agree; no new asset
or opaque bank is exported. The first run has not yet measured live DMA from
that selected span.

## Why the following note is a separate result

The next observed note starts at frame 10513 on **track 0**, not track 1.
It programs original instrument 0 at `$590D0`: LC=`$591B2`, LEN=1,000 WORDs,
and the checked 64-byte live prefix matches that existing sample. Its original
setup publishes callback `$58458` and phase 2 before the stock synthetic RTE.
This is useful note-start evidence, but it is not consumption of track 1's
new `$59124` pointer. The receipt explicitly records the receiver mismatch.

At track 1's selection the row countdown is still 23. The next probe therefore
uses the real track-1 caller `$58CD2` and observes the BYTE at `$58A49` until
it is 1, within 128 visits and 512 frames. The ordinary helper then decrements
it into the due-row branch. Its local return `$58CD6` and any new instrument
selection guard the expected note/setup chain. Nothing assigns the countdown
or forces a note. Current pointer continuity must still be checked afterward.

## Reproduction and checks

```sh
python -m amiga_reversing.tools.foft_count_ownership_scenario \
  --stage music-index --output <fresh-private-scenario.json>
```

Recipe SHA-256:
`7898de85c8d929d781af653e045cd7abfeec248e2f3c54acfc42539b2c92e6e9`.
Use the canonical original-media CLI, pinned inputs and fresh private state.
The existing natural control events are unchanged. Map/note searches have
512-frame budgets; subsequent anchors retain their source guards.

`--stage music-index-follow` authors the bounded track-1 follow-up and two
four-frame selected-sample bus intervals around a source-qualified natural
audio-IRQ DMA-disable. Its channel mask must be examined before assigning
that acknowledgement to the selected voice. A draft handler-entry guard was
removed before boot because later ordinary audio IRQs must remain permitted
during the post-disable interval; capture, frame and validation limits stay
unchanged. This first receipt does not claim the follow-up's result.

The [verification receipt](foft-instrument-index-verification.json) records
focused tests, exact native/vasm builds and all five independently re-decoded
placements. All 37 INCBINs and target exports remain unchanged. Static names,
types and native target sets are unchanged: a current lookup witness does not
admit code or prove a complete mutable live-bank identity.
