# Enabled music and the VBlank return frame

The [first complete-frame observation](foft-natural-music-irq.json) extends the
natural scenery/music route through the current callback entry, VBlank register
restore, RTE and subsequent ordinary frame iteration. All 238 canonical phases
pass with the pinned original disk and Copperline 1.0.0. No register, return PC,
voice state or guest memory is assigned.

## What the frame actually preserves

The source's `$108A6` MOVEM saves fifteen LONGs, after popping the entry's
temporary D0.W. At `$1091A`, the stack at `$B32C` therefore contains 60 saved
register bytes followed by the six-byte **68000** hardware SR/PC frame. Two
reads, 64+2 bytes, capture that extent without changing capture limits.

The same 66 bytes agree at `$10920` after the enabled music tick and at `$10A90`
before MOVEM. Their SHA-256 is
`1d9fda80a0fc4e4a455dfce9f0cbf6cc0fd0edf14792f1dd832bc685882b2464`.
After MOVEM, `$10A94` has SP=`$B368`, exactly +60. Every restored D0–D7/A0–A6
equals its saved LONG. In particular the player can use D0/A0/A3/A6 as working
registers without losing the interrupted values: D0 restores to 9, A0 to
`$4AC04`, A3 to `$4DD6C`, and A6 to `$4A9C4`. D7 restores to `$FFFF0004`.

The remaining frame at `$10A94` and `$10A9A` is SR=`$2004`, PC=`$15E60`.
The intervening wait-WORD clear leaves current SR=`$2304`; the saved frame is
unchanged. The saved PC names the already recognized `RasterizeProjectedPolygon`
entry, whose input is D7.W. Thus a four-point raster submission is the concrete
rendering continuation recorded in this exception frame. The first run observes
the following ordinary iteration at `$4744C`, frame 10478, but does not itself
break at the immediate RTE successor or before the MOVEM save.

The separately captured callback entry is `$58458` with SP=`$B31C` and return
LONG `$583D2`; it lies four bytes below the observed indirect call's SP.
This confirms actual entry, beyond the earlier call-target/return bracket.

## Register restoration is not memory restoration

The IRQ needs the correct 60 register bytes when MOVEM consumes them and the
correct SR/PC at RTE, plus mapped stack storage and balanced nested returns.
The captured supervisor SR makes a six-byte supervisor-stack pop the relevant
68000 case. This is not a 68010-format-frame result or a global stack bound.
The 66 bytes exclude nested calls and exceptions. Equal snapshots do not rule
out intervening writes that restore the same values.

The global count remains 2, the checked 64-byte view and backup prefixes agree,
and six Hartley pose bytes agree through the sampled RTE boundary. Those values
are outside the register frame and are not restored by MOVEM. By the later
ordinary iteration the global count is 1: normal reuse must not be called a
frame-preservation defect. Other buffers, patterns, writable callbacks and
interrupt/device lifetimes are not universally closed by this case.

## Concrete audio receiver for a following measurement

At the callback, the current 28-byte instrument-zero header at `$590D0` matches
the pinned source. Its sample offset is `$102` relative to table `$590B0`,
giving `$591B2`; its length is 1,000 WORDs, or 2,000 bytes. That span exactly
matches the existing `audioInstrument0Sample.bin` asset, SHA-256
`a826371a9c0fdb1fef42afc557e54708b384065abe6dca7988706151ce640b1f`.
Debugger audio-register latches also report LC=`$591B2`, LEN=1,000, PER=474,
VOL=49 through the checked IRQ return. These latches are programmed values,
not the current DMA cursor. DMACONR=`$07EF` alone does not prove sample reads.
At the later frame PER is 423 and VOL is 64, so their initial values are not
assumed invariant across subsequent ticks.

## Reproduction and remaining direct check

```sh
python -m amiga_reversing.tools.foft_count_ownership_scenario \
  --stage music-irq --output <fresh-private-scenario.json>
```

Recipe SHA-256:
`5074f18b7e0ebc83ff0550dad7217c66fa0dee5871821ba5dc10e682895cb9ad`.
Use the existing `copperline_session --original-media-prefix foft` and pinned
inputs in fresh private state. The original natural controls are unchanged.
The existing frame and voice-effect source audits were rerun against all
30,616 byte-matching accepted rows; their conditional exclusions remain
conditional. No native target set or static code admission is changed.

The next recipe, `--stage music-dma --return-pc 0x15e60`, adds a pre-save
register capture and an observation breakpoint at the saved PC, then a bounded
four-frame bus interval over the proved instrument-zero sample, voice record,
draw-count WORD and custom block. A final plain frame anchor follows the bus
profile. The canonical compiler must still accept every instruction anchor.
This option sets a breakpoint; it never executes RTE or assigns PC. The result
must independently check that the new exception frame still contains that PC
and that the successor is exactly one retired instruction after RTE before
calling the immediate return proved.

The [verification receipt](foft-music-irq-verification.json) records 682 passing
focused tests and two optional skips, both exact assemblers, all five
independently re-decoded placements and the deterministic original-identical
IPF rebuild. All 37 existing INCBINs and target exports are unchanged. Known
unrelated baseline failures are listed separately; rebuilt-media gameplay was
not run. The audio-DMA recipe is bounded and tested as an authoring contract;
this first observation does not claim its bus result.

The [subsequent cold replay](foft-natural-audio-dma.md) now verifies the
immediate successor and bounded sample-fetch result. Its separate receipt
adds the pre-save/return and bus observations; the first receipt above remains
an accurate record of its narrower captures.
