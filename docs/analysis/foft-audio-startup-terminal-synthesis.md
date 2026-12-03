# Initial-player startup through terminal DMA

The [same-run receipt](foft-natural-startup-terminal.json) extends the established
normal original-media route before the earlier instrument-index investigation.
All **248 canonical phases** match their current source windows. It captures
one ordinary channel-three note, its source-qualified DMA and interrupt controls,
a sample-head read, early PCM reads and the known terminal window in one cold
run. No note, phase, flag, callback, PC or register was assigned.

## The actual control sequence

The unique track-three selector reaches its naturally due row at frame 10477
after four visits. `AudioStartVoice` receives voice `$5825E`, track `$58ABC`,
header `$590EC` and note 8. The sample is the existing instrument-1 asset at
`$59982`: LEN 9,500 WORDs, 19,000 bytes. The source-qualified programmer clears
DMA mask 8, programs the sample, reinstalls the existing callback `$58458`
and publishes phase 2. Reusing the same header value does not mean no new note
or store occurred.

| Original instruction | Actual CPU WORD write | Observed selected-channel effect |
| --- | --- | --- |
| `$58292` | 8 → DMACON | Old note's channel bit cleared; this is a note-programmer action |
| `$58488`, next tick | `$8008` → DMACON | Channel bit changes off → on, phase is 1 |
| `$58496`, following tick | `$0400` → INTREQ | Pending channel-three request changes set → clear |
| `$5849E` | `$8400` → INTENA | Channel-three IRQ becomes enabled while its request is clear |

Each CPU writer has current native source identity and backend-confirmed watch
filter readback. At the three one-shot control writes, A3 is the actual voice
`$5825E` and A1 is `$DFF0D0`. The preceding selector breakpoint is before its
LEA and still has the previous voice in A3; that earlier register value is not
mislabelled as the new receiver.

### The pending request predates fresh DMA enable

The selected request bit is clear at note publication, but is already set at
the pre-enable observation, where channel DMA is still off and its IRQ is
masked. It remains set at the sample-head read. Thus this run **does not isolate
a new startup request edge**: an already-set INTREQ hides another OR into that
bit. The event that set it between these two observations is not attributed.

What is verified is the cleanup: the original player explicitly clears this
pending bit before enabling its interrupt. Immediately after `$5849E`, and again
at the later hold-two qualification, bit `$0400` is clear. The later terminal
request therefore is not merely the unchanged pending flag carried through
setup. ADKCON's audio attachment bits are zero at all requested snapshots.

This distinguishes a pending request from an enabled CPU interrupt, and the
note-programmer DMA clear from the later audio-handler DMA clear. It does not
turn every audio request into proof of sample completion.

## Observed head read and clock provenance

The actual DMA-set write is recorded at CCK **744473489**. Its paused successor
and the next canonical `$5848C` anchor have identical CCK and retirement count.
The DMA watch is armed two CCK after the access, before any eligible channel-three
slot. It observes an `aud3` read at `$59982`, matching the existing first sample
WORD and the post-read DAT latch.

The legacy read-watch notice preserves the fetch beam at **v6/h19**. The paused
CPU is at v6/h28, nine CCK later. Within the captured armed-to-paused interval
there is exactly one clock position compatible with that beam: **744473759**.
The receipt preserves the pause clock, event beam and nine-CCK reporting delay;
it does not silently use the paused CPU clock as the memory-access time or
publish the raw PCM value. This is the recorded head read used as the timing
origin, not a complete log of discarded startup fetches. Cached pinned `src/bus.rs` lines 4602–4652 show the
DMA read site retaining its source and beam coordinates.

PER is still the old value 800 at the DMA-enable stop. By the first sample-head
read it is 713, agreeing with the newly prepared voice period. The measured
fetch interval starts at that head read, not at the earlier enable write.

## Bounded early and terminal reads

The two-file early bus interval begins after request-clear/interrupt-enable.
Its **99 channel-three WORD reads**, offsets **102..298**, all match the existing
asset. The four-file terminal interval has **81 contiguous tail WORD reads**,
offsets **18,838..18,998**, ending at `$5E3B8`. Four later head reads belong to
the rollover/next-note boundary already described by the terminal report.
No write to the selected head or tail windows is recorded; neither dropped
nor omitted matching records occur. The existing decoder independently re-reads
the retained sidecars and exactly reproduces the runner results.

The late hold-two stop event and all four complete terminal slot-file hashes
are identical to the earlier independent cold replay. Consequently the
[terminal vector/handler/next-note evidence](foft-natural-terminal-dma-window.md)
remains a separately recorded comparison, rather than being retroactively
inserted into that earlier run. The new run connects its own startup to the
same terminal sequence. This is repeatability of the observed interval, not
a universal preservation rule for unseen device state or other inputs.

## Measured transfer timing, not audible duration

The first head read and final asset read are separated by **13,544,182 CCK**,
or **3.8186024678 seconds** on the pinned PAL clock of 3,546,895 Hz. The current
PER is 713 at the head read and terminal qualification. This agrees exactly
with the source model for the normal, unattached DMA case.

The model includes the DMA prefetch and request-latch pipeline. The first head
WORD starts output; the next WORD is requested immediately. For source WORD
index `i >= 1`, the request follows `(i-1)*2*PER` after that first head read,
then crosses the line-end latch before the channel's fixed slot. With the
observed channel-three slot at hpos 19 and 227 CCK per line:

```text
read_cck(i) = first_head_cck
              + ceil((19 + (i-1)*2*PER) / 227) * 227
last index = LEN - 1
elapsed = ceil((19 + (9500-2)*2*713) / 227) * 227
        = 13,544,182 CCK
```

All **180 retained pre-end WORD timestamps** satisfy this integer formula,
not merely the endpoint. Their fetched values also agree with the approved
asset. As a host-only negative control, omitting the observed slot phase makes
13 timestamps disagree. The initial calculation omitted that term; it was
corrected from the pinned line-end request-transfer code, not by relaxing the
comparison. No altered game case was run for this negative control.

This is strong agreement with one length-consistent sample transfer under the
pinned model. The middle waveform was not dumped or value-checked WORD by WORD;
this is not an all-writer proof that every possible intermediate state is
unchanged. The internal length counter was not read directly. The request that
was already set before fresh enable also remains unattributed.

Most importantly, this is a **DMA-fetch span**, not the time at which the final
sound becomes inaudible. Pinned Paula source separates startup's discarded
fetch, rollover, final-word output, held DAC level and later mixing/filtering.
No DAC/mixer/filter output was captured or compared. Last fetch, IRQ, DMA clear,
voice-phase change and audible drain remain distinct events.

Source bases remain the pinned v1.0.0 files already recorded in the earlier
reports: `src/chipset/paula.rs` blob
`0c66bfac5d9d6f613c2a1e64f5c675c8349ebeb7` and
`src/bus/dma_slots.rs` blob `656e347bcea09b454cf4f446761e43b203b8c888`.
The latter flushes audio before transferring requests at line end (lines
382–391), and services the retained request at the fixed audio slot. These
implementation contracts were read, not rebuilt or substituted for the pinned
executable. They are not a claim of real-hardware timing parity.

## Reproduction and verification

```sh
python -m amiga_reversing.tools.foft_count_ownership_scenario \
  --stage music-startup --output <fresh-private-scenario.json>
```

Recipe SHA-256:
`71e89f686f971441a34393d1f039c68c72d3d48c401b41a4d9a1c89b18fb9d88`.
The committed author reproduces the actually executed recipe exactly. Use the
canonical original-media CLI, unchanged pinned inputs and fresh private state.
The DMA watch is a single-address `aud3` read with a ten-second bound; CPU
watches use two-byte ranges. Profiles remain separate from watch phases and
are bounded to two/four native files. Qualification has explicit visit/frame
budgets. No return-PC override, arbitrary command surface or guard change is
introduced. Raw memory, PCM values, original media, ROM and sidecars stay private.

The normal Restore `verify` entry point freshly compares all three independently
analysed source packages with their owned bundle, then builds native and vasm
members and independently re-decodes all required placements. Source packages
are exact, as are all members, four direct plus one embedded placement and the
287-sector original-identical IPF rebuild. All 37 INCBIN assets are unchanged.
The target repository's `build.py` also verifies its three independent outputs.
There is no changed target export to publish, and no reconstructed-image runtime
execution is inferred from byte identity.

The focused aggregate suite reports **721 passed, 2 optional skips**; author
contract regressions, Ruff and diff checks pass. Recorded unrelated
scalar-footprint `[partial]`, alias/ORG and missing inert-plan baselines were
not rerun. Build, regeneration and observation receipts remain distinct.

## Audio synthesis and next project-level gap

| Chain | Current evidence | Boundary |
| --- | --- | --- |
| Instrument selection to note start | Real map indices, header publication and same-track consumer | Current sampled paths, not every index/input |
| Note preemption and replacement | Actual programmer clear, old retained read and new sample prefix | A clear does not immediately release all old-buffer use |
| Representative initial-bank note | Actual enable, pending-request cleanup, IRQ enable, first head read, early/tail timing and later handler/next-note order | Pre-existing request origin and middle waveform values are not fully observed |
| Foreground/IRQ return | Source-qualified callback and 68000 frame/return observations | Other banks, writable target sets and all-input lifetimes remain open |
| Audible output | No output capture in this pass | No audible drain or audio-fidelity claim |

The representative initial-player ordering question is now sufficiently covered
to stop repeating the same startup/tail replay. The next project-level gap is
**loaded replacement-bank identity and lifetime at the shared `$58000` region**.
The static disk-set already owns distinct resources and the verified music-5
source, but current runtime admission explicitly requires
`analysis_member_id == main` (`copperline_session.py` and
`foft_original_media_prefix.py`). It must not keep treating overwritten main
bytes as the original source context after a load.

The next concrete unit is a reviewed, member-aware overlay identity contract:
use the normal HELP/Space/select/Return load path, recheck the actual menu-to-
resource mapping, authenticate installed bytes before initialization against
one bound member and its exact transfer span, and invalidate overlapping old
main views. Then follow that member's start/tick/stop and voice/DMA controls.
Do not assume music-5 is the fifth menu choice, that a resource proves a song
count/title, or that a shorter member owns the full 50,000-byte storage region.
This is a framework/source-identity dependency, not missing ROM or disk media;
this pass does not loosen the existing main-only admission rule. A later
original/source-built runtime comparison also needs distinct mount provenance,
even when both disk hashes are equal.

The broader rendering map still retains the four model-derived `$E80E`
callback/count/record-transport obligations and unproved other-mode/COP2 and
alias lifetimes. The audio case does not silently close those independent
project obligations.
