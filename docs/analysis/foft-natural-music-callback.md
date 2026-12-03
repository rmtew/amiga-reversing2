# Natural music callback after the scenery return

The [filtered observation](foft-natural-music-callback.json) extends the linked
Variant3/scanner/outer-copy route into the next enabled VBlank music tick.
All 233 canonical phases pass on the pinned original disk, ROM and Copperline
1.0.0. The preceding 228 captures match the earlier successful scanner run.
There are no guest register or memory assignments, extra music selections or
forced active voices.

## Actual call chain and receiver

At frame 10473 the original IRQ reaches `$1091A` with suppression WORD zero.
The next accepted body is `AudioUpdateSong` at `$58C96`; SP moves from `$B32C`
to `$B328`, and the captured stack records the original call return. The
actual indirect call at `$583D0` then has:

| Role | Observed value |
| --- | --- |
| Target A0 | `$58458`, existing `AudioUpdateOneShotVoice` |
| Voice receiver A3 | `$581F8`, the 34-byte voice 0 record |
| Custom base A6 | `$DFF000` |
| Channel receiver A1 | `$DFF0A0` |
| Instrument A2 | `$590D0` |
| Voice callback LONG at +26 | `$58458`, equal to A0 |
| Voice custom offset WORD at +4 | `$A0`, consistent with A1 |
| Voice phase / hold WORDs | -1 / 2 |
| Call-site SP | `$B320` |

The 64 current bytes read through A0 match the complete hash-verified main
member at source offset `$57C58`. The instruction windows at the IRQ call,
song entry, indirect call, return and IRQ continuation independently match
their pinned source offsets. This establishes this observed current target;
it neither discovers new code nor closes the writable target set. No separate
callee-entry breakpoint was included.

The next stop is `$583D2` with SP still `$B320`, the same A0/A1/A2/A3/A6,
and D0=1. All 34 voice 0 bytes equal their call-site capture. The source's
negative-phase, hold-not-one path reads DMACONR and can return via `AudioReturn`
when the masked DMA bit is set; these values agree with that path. This is not
a direct bus observation of that read or of audio playback.

## Tick boundary and limits

The tick returns to `$10920` with its original call-site SP `$B32C`. At all
five new stops, the global draw-count WORD is 2, the 64-byte live-view prefix
and 64-byte small-backup prefix agree, and the six captured Hartley pose bytes
agree. D7 also agrees. These are sampled preservation results; D0 and other
working registers do change. The endpoint is before the subsequent input,
orientation work and hardware RTE, not the end of the entire interrupt.

The four voice records are active at these stops. Their tick-entry hold values
are 3/29/173/5, becoming 2/28/172/4 by the IRQ continuation. Callback LONGs are
`$58458/$58458/$58406/$58458`; only voice 0's call/return is bracketed. The
other three stored pointers are not three additional observed indirect edges.
Current code windows and the verified initial full boot/main load do not
constitute a full hash of the mutable live bank. Pattern cursor/index writes,
complete bank identity after later loads, continuous backup/count exclusion,
the complete IRQ frame and audio DMA/sample lifetime remain separate.

## Reproduction and next measurement

```sh
python -m amiga_reversing.tools.foft_count_ownership_scenario \
  --stage music-callback --output <fresh-private-scenario.json>
```

Recipe SHA-256:
`c2aba5e0d15bfef86de857dc789bbdea0dda6ae5f4c3bc9390f6a88da928a8af`.
Run through the existing `copperline_session --original-media-prefix foft`
with pinned inputs and fresh private state. Each new anchor is bounded to
30 seconds. A normal tick return before a requested inner anchor terminates
the attempt instead of waiting across unrelated ticks or assigning a voice.

The next useful extension is to qualify `$58458` entry explicitly and carry
the same tick through its remaining pattern-track updates and the VBlank
restore/RTE boundary, capturing the actual saved frame and return continuation.
Any audio DMA observation must be bounded independently and tied to current
channel/sample receivers; code identity and a returned D0 alone do not prove
those transfers. No media or emulator prerequisite is missing for this route.
The [source/build checks](foft-return-scanner-verification.json) remain exact;
no generated source, member revision, target export or INCBIN changed.
