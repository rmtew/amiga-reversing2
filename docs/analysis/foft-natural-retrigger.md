# Same-voice sample replacement

The [retrigger receipt](foft-natural-retrigger.json) records 251 successful
canonical phases. It continues from the selected track-1 note into that same
track's next naturally due note. Unlike the earlier channel-3 IRQ observation,
this watches the selected voice's own programmer and DMA mask.

## Actual old and new owners

At frame 10537, track 1 and voice 1 still identify `$58A34` and `$5821A`.
The voice's latched instrument is the preceding `$59124` while the current
track and new `AudioStartVoice` argument identify `$59140`. Both current
headers match the pinned member. Their existing package-owned sample spans
are adjacent and distinct:

| Role | Header | Sample | Bytes | Existing asset |
| --- | --- | --- | ---: | --- |
| Old note | `$59124` | `$5F462` | 1,000 | `audioInstrument3Sample.bin` |
| New note | `$59140` | `$5F84A` | 3,350 | `audioInstrument4Sample.bin` |

The new argument is observed directly; this experiment does not claim to have
captured the intervening packet's map lookup. The preceding instrument-3
selection and consumption remain independently verified by the earlier receipt.

## The selected voice's DMA clear

At `$58292`, a backend-confirmed CPU MMIO watch records the original WORD
write **2** to `$DFF096`. Native writer identity verifies at source offset
`$57A92`. The value equals voice 1's current DMA mask. DMACONR is `$07EE`
before and `$07EC` after: the selected channel's bit was on and is now off.
The old instrument pointer is still present at that boundary; LC/LEN
programming and the new voice publication follow in the original code.

The watch pauses at `$58296`. The next canonical anchor is the same PC,
CCK and retired-instruction count, so it belongs to this invocation rather
than a later voice-start. That anchor begins the existing one-frame bus
capture before the remaining programmer instructions.

The recorded store position is frame 10537, line 10, hpos 155; the profile
anchor is the same line at hpos 157, two CCK later. In pinned Copperline
1.0.0, channel 1's fixed audio slot is hpos `$F`. Thus that two-CCK gap has
no eligible channel-1 slot under this emitter's schedule. This is a bounded
source-supported timing exclusion, not a statement about other engines or
physical Amiga timing.

## What the short bus interval does and does not show

The retained partial file is labelled native frame 10538. Its **71,051** slots
independently re-decode with no dropped or omitted matching records. Neither
old nor new sample window has a recorded fetch or write in that file. CPU
voice-record writes and custom-register accesses are retained as counts;
the latter still have unknown direction in this emitter.

The later normal frame at 10542 shows voice instrument `$59140`, programmed
LC=`$5F84A` and LEN=1,675 WORDs. The selected DMA bit is enabled again there.
That frame is later than the retained slot interval. These results establish
the same-voice clear and the subsequent programmed replacement, with a
sampled no-fetch interval between them. They do not observe the first new
sample fetch, an audible drain, or an unrestricted future lifetime of the old
buffer. No original bytes, input controls or player behavior were changed.

## Reproduction and exact next observation

```sh
python -m amiga_reversing.tools.foft_count_ownership_scenario \
  --stage music-retrigger --output <fresh-private-scenario.json>
```

Recipe SHA-256:
`01f0fece2b5b228e02eb58bd7e62224aa42e9f320436a0d8d2802da76d272158`.
Run the canonical original-media CLI with pinned inputs and fresh private
state. Both due-row qualifications remain bounded at 128 visits/512 frames;
the original writer, read sizes, four bus ranges and normal controls remain
checked. The scenario performs no register or memory assignment.

The smallest next measurement is a two-frame variant of
`retrigger_program_resume`'s existing bus interval. It should follow the
first fetch after re-enable, checking its channel, address and WORD against
the new asset while checking for any old-window fetch. A longer profile
remains within the existing four-frame limit; no watch/profile combination
or runner guard change is required. Full live-bank identity and safe bank
replacement remain separate obligations.

The [completed two-file extension](foft-natural-retrigger-fetch.md) observes
one old-window WORD followed by the first 150 bytes of the new sample. It
closes the initial-fetch question and preserves the earlier short-window
negative result. Natural completion and audible drain remain separate.
