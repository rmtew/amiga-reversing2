# Bank 5: typed voice receiver to Paula

Two normal cold-load continuations extend the [replacement-bank identity
proof](foft-replacement-music-bank-identity.md). The first observes the typed
receiver, pointer reload, callback call/return and register readbacks. The second
adds the actual callback entry, source-qualified CPU writes and a short DMA
interval. Both use the existing Copperline 1.0.0 original-media runner, pinned
read-only SPS 0613 disk and supplied Kickstart, with no guest state injection.
Raw captures and PCM values remain private.

## Reuse of existing source facts

No new record layout, source label, per-cell reference or code entry is invented.
The new [member-scoped record projector](../runtime-record-observations.md) reads
the current member's declared schemas and checks actual owner input bytes and
revision. It joins the captured addresses to the existing bounded bindings:

| Observed object | Existing declaration | Actual position |
| --- | --- | --- |
| A3 voice `$581F8` | `Bank5Voice`, four records, stride 40 | physical row 0 |
| A2 header `$596A8` | `AudioInstrument`, seven records, stride 28 | physical row 6 |
| Sample `$5E2A0..$5F388` | existing `bank5Sample5` INCBIN, 4,328 bytes | source offset `$62A0` |

The eight logical instrument-offset entries share seven physical headers; row 6
is not asserted to be logical instrument index 6. The source's existing
unsigned LONG base-relative interpretation gives `$595E0 + $4CC0 = $5E2A0`.
LEN is 2,164 WORDs. The span and SHA-256 match the existing assembly-owned PCM
asset, not a newly exported module or guessed sample boundary.

Member identity is essential: initial-bank-9 code has `JSR (A0)` at `$583D0`,
where bank 5 has a `BLE.B` in its voice updater. Neither code nor the incompatible
initial-bank-9 34-byte voice layout is inherited by address alone.

## Observed receiver and callback chain

The [33-anchor register observation](foft-bank5-voice-registers.json) reaches
`Bank5UpdateVoice` at `$583C0` with A3 `$581F8`, playback phase 2, hold 144,
volume 255 and base period 530. `$583C8` reloads LONG +36 into A2 `$596A8`.
After the normal helpers, hold is 143. LONG +32 becomes actual A0 `$58470` at
`$583EA`; A1 is `$DFF0A0`. The return at `$583EC` retains A1/A2/A3 and the
normal caller stack pointer, with phase now 1. These are sampled preservation
facts for this invocation, not a global callback effect summary.

The [extended observation](foft-bank5-voice-dma.json) passes all 37 anchors. It
also stops at actual `Bank5UpdateOneShotVoice` entry `$58470`, with stack successor
`$583EC` and the four-byte call-stack delta. The current header's zero volume
change agrees with that source-selected callback. This does not close all
writers of the callback cell or all possible target values.

Three actual two-byte CPU writes have fresh bank-5 writer identity, not merely
matching addresses or register values:

| Source PC | Destination | Value | Emulated CCK |
| --- | --- | --- | --- |
| `$584A0` | DMACON `$DFF096` | `$8001` | 194,822,262 |
| `$58408` | AUD0VOL `$DFF0A8` | 64 | 194,822,298 |
| `$58418` | AUD0PER `$DFF0A6` | 530 | 194,822,322 |

The current voice's DMA/IRQ masks are 1/`$80`, and custom offset is `$A0`.
The phase decreases from 2 to 1 before the enable write. The updater clamps
voice volume 255 to 64 without rewriting that stored volume. AUD0VOL already
read 64 before the write, so unchanged readbacks alone would not prove its
publication; the source-qualified access watch supplies that missing fact.
AUD0PER changes from 15 to 530 and agrees with the observed base/slide/modulation
sum. LC/LEN agree with the instrument fields, but this does not observe the
original LC/LEN programmer instruction itself.

## Actual DMA reads, distinct from audible output

A separate ordinary tick at frame 2743, CCK 194,893,120 starts the bounded bus
observation. The single-voice next-receiver guard remains around its call/write
chain; the later frame-wide observation intentionally permits other receivers.
Its two native slot files have labels 2744 (partial) and 2745 (full). Independent
re-decoding exactly reproduces the report with no dropped or omitted matching
records. All **134 channel-zero WORD reads**, register `$AA`, agree with the
existing PCM asset. Their selected sequence is contiguous at sample offsets
136 through 402, an exclusive end of 404: **268 observed bytes of 4,328**.

The initial sample prefix and remaining tail are outside this retained sequence.
The capture does not establish the first startup fetch, the complete sample,
all buffers or channels, final drain, continuous alias exclusion or audible
playback. Other engine transfers in the profile are not mistaken for channel-zero
sample reads. Fresh source qualification resumes at the ordinary bank-5 tick
body after the interval.

## Reproduction and verification

Author either continuation with the existing module:

```sh
python -m amiga_reversing.tools.foft_music_load_scenario \
  --stage voice-dma --output <private-scenario.json>
```

Run it through the canonical `copperline_session --original-media-prefix foft`
route with the pinned original inputs and a fresh private state directory. Use
`--stage voice` for the earlier register-only continuation. Produce a byte-free
summary using the actual canonical owner input and metadata:

```sh
python -m amiga_reversing.tools.foft_music_voice_receipt \
  --result <private-result.json> --scenario <private-scenario.json> \
  --output <safe-receipt.json>
```

The reducer retains the checked full load prefix, uses member-owned record types
and bindings, checks the exact PCM asset span, verifies actual write provenance,
and independently re-decodes the complete private bus sidecars. Unknown fields,
wrong namespaces, stale metadata and incomplete captures do not become positive
facts. The original load-only receipt remains strict about its original recipe.

The [fresh verification receipt](foft-bank5-voice-verification.json) records normal
Restore regeneration of boot/main/music-5 source packages exactly,
with native and vasm identity for all independent members and shared music-9 from
main. Four direct plus one embedded placement independently re-decode, with 287
sectors and a byte-identical rebuilt IPF. All 37 INCBINs and the targets repository's
normal three-target builds remain exact. No generated output change needs export,
and no rebuilt-media execution is claimed.

The affected suite passes 1,618 cases, with two optional skips and the separately
recorded historical missing-plan test excluded. The original scalar-footprint and
alias/ORG baseline issues are not claimed fixed. Failed observer results now
survive a later terminal-mapping rejection; retired main mappings remain refused.

## Next exact source/runtime step

The next distinct producer gap is `Bank5StartVoice` `$58298`: follow its actual
A0 header/A1 40-byte voice input into the sample LC/LEN programming at
`$582BC/$582BE`, the saved instrument pointer at `$582C8`, and the normal 68000
return. Insert those stops during the first normal tick, before its existing
`$10920` return. Reuse the member/type projector. LONG LC publication may involve
two MMIO bus words; check the actual event widths and successor before claiming
a complete pointer write. Do not infer it from the already verified later DMA
reads or force a new note. Wider callback closure and audible-output evidence
remain independent work.

That next note-setup step is now covered by the
[normal first-note observation](foft-bank5-note-start.md), including the actual
LC high-WORD/LEN writers, complete pointer readbacks, typed stores and exact
68000 SR/SP return. Its low-WORD bus event remains explicitly outside the
single-access capture. The next producer question is the mutable map/track
header and note parameters, rather than repeating this receiver sample.
