# Bank 5: instrument map, complete track prefix and note producer

This extends the [normal note setup](foft-bank5-note-start.md) into its immediate
producer. The original disk/ROM, Copperline 1.0.0, canonical member bytes and
load-epoch mapping are unchanged. Record interpretation uses the current owner's
accepted schemas, not a new track type or per-field address overrides. Raw
captures and original asset bytes remain private.

## Existing source contract

`Bank5StartSong` initializes the instrument map at `$59015` using the recognized
loop `$5916C..$59184`: four outer iterations, each writing eight bytes in steps
of four. That establishes a 32-byte initialized view; the adjacent extra byte
is not added to its bound. The offset table at `$595E0` already has a declared
eight-LONG, stride-four layout and base-relative references. These facts are
separate from closure of the mutable map's later writers.

The ordinary instrument command path is:

| Source boundary | Contract checked |
| --- | --- |
| `$593D4` | read selected BYTE at map root + signed D0.W |
| `$593DC` | use resulting byte as aligned LONG-table byte offset |
| `$593E0/$593E4` | resolved header then stored track LONG +14 |
| `$59394/$59398` | later reload from track +14 into A0 |
| `$59398..$593B4` | snapshot header at track +26 and prepare note parameters |
| `$593B4 → $58298` | tail branch into the already verified voice setup |

The source's existing `Bank5PatternTrackPrefix` is **71 bytes**, including its
encoded command at +70. Its own binding describes one prefix; it does not prove
ownership of the adjacent byte or a global allocation/lifetime. The reusable
[split-read projector](../runtime-record-observations.md) composes reads of 64
and seven bytes at the same paused A4 root, preserving every declared field and
unknown gap hash. No capture limit, permission or runtime guard changes.

## Sampled producer relationship

The [checked 42-anchor receipt](foft-bank5-map-track-note.json) observes index 5
at `$593D4`, then byte 20 at `$593DC`. That selects logical offset entry 5,
whose actual LONG is 200: `$595E0 + 200 = $596A8`, physical header row 6.
The complete live 32-byte offset table matches the pinned member bytes. Logical
entry order is not physical-header order; no identity is inferred from a row
number or neighboring label.

A4 remains `$58EF6`, the existing first track-prefix binding, through all eight
producer/entry record captures. The header store, subsequent reload and note
snapshot agree. Full 71-byte prefix and 28-byte header samples agree across the
final tail branch. All captured argument registers also agree at `$593B4` and
`$58298`, including the normal pattern return stack pointer. These are retained
sample comparisons, not proof that no intervening writer exists.

The current note is 6 with nonzero duration 144. Its header base volume is 64
and track volume scale is `$FFFF`. The actual source arithmetic is unsigned
WORD multiply (`64 × 65535 = $003FFFC0`), SWAP (`$FFC0003F`) then LONG rotate
left by two (`$FF0000FF`). The captured full D2 matches that result; the voice
stores its low WORD, 255. D3/D4 and the corresponding interval/delta fields are
zero. This establishes the original arithmetic and producer contract without
changing it or calling it a gameplay defect.

The extended run then passes the complete LC/LEN, saved fields and synthetic
68000 return checks of the earlier note receipt. All **35 common anchors**
match the earlier independent cold boot in PC, frame, CCK, beam position and
retired-instruction count. Every earlier register, custom-register and memory
capture also matches; the new A4 fragments add evidence without replacing old
reads. This is retained-prefix repeatability, not continuous or audible parity.

## Reproduction and independent gates

```sh
python -m amiga_reversing.tools.foft_music_load_scenario \
  --stage note-producer --output <private-scenario.json>
```

Run through the existing canonical original-media CLI, then reduce against the
actual current member bytes and metadata:

```sh
python -m amiga_reversing.tools.foft_music_producer_receipt \
  --result <private-result.json> --scenario <private-scenario.json> \
  --note-baseline-result <private-note-result.json> \
  --note-baseline-scenario <private-note-scenario.json> \
  --output <safe-receipt.json>
```

The baseline pair is optional but must be supplied together. Both runs are
qualified by their own exact supported recipes before comparison. The earlier
public note-only reducer still rejects the producer extension. Missing/altered
samples, wrong member/PC/epoch, incompatible table extent/stride, out-of-range
or unaligned indices, changed table bytes, mismatched stores/reloads and wrong
arithmetic are rejected.

The [verification summary](foft-bank5-producer-verification.json) links the fresh
native/vasm, deterministic source-package and all-five-placement receipt from
this run to the unchanged owner revision. All 37 assets and all three public
builds remain exact. These postprocessing-only changes affect no source/package
bytes and need no target export. The runtime replays execute original media;
no rebuilt-image execution or audible output is claimed.

The affected suite passes 1,668 cases, with two optional skips and the same
pre-existing missing-plan case excluded. The historical scalar-footprint and
alias/ORG issues remain separate and are not claimed fixed.

## Next material branch

The next distinct bank-5 path is `Bank5UpdateLoopedVoice` `$5841E`. Existing
physical headers at `$59654` and `$59670` have nonzero WORD `volume_delta` and
3,065-WORD repeats; this is a source-backed reason to look for that callback,
not proof that a given natural replay selects either one. Extend the same normal
load replay to an actual `$5841E` entry, identify its A3 voice/A2 instrument/A1
channel through the existing types, then follow its ordinary phase progression
to repeat LC/LEN at `$58456/$58458` and return `$583EC`. Keep first-enable and
repeat-pointer installation on separate callback invocations. Do not force a
voice, phase, instrument or index if a bounded natural run misses the path.

Mutable-map writes at `$59282`, wider pattern-index ranges, other banks/subsongs,
all-callback closure, continuous alias/IRQ preservation and audible drain remain
independent obligations. The first note's LC low-WORD bus event also remains
explicitly unretained; the complete pointer readback is not relabeled as it.

The [subsequent natural repeat observation](foft-bank5-loop-repeat.md) now
checks that callback on channel 2, including its own phase-one LC/LEN installation
and return. The corrected entry is `$5841E`, not the operand WORD `$58420`
previously cited as a next-step coordinate. See the linked synthesis for the
distinct subsong route and the remaining hardware/audible limits.
