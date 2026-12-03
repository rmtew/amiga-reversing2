# Bank 5: repeat preparation and the reconstructed voice contract

The [32-anchor natural observation](foft-bank5-loop-repeat.json) follows a
phase-one `Bank5UpdateLoopedVoice` through its own DMA set, repeat LC/LEN writes
and normal return. It uses the pinned original SPS 0613 disk, supplied ROM,
Copperline 1.0.0 and unchanged canonical member revision. No guest state is
written. Raw captures and all original assets remain private.

The true entry is **`$5841E`**. Earlier next-step notes incorrectly said `$58420`,
which is the extension WORD inside its first TST instruction. The recipe uses
only the accepted `$5841E` instruction key; no new code boundary was forced.

## Natural selection and bounded negative control

Both menu routes are already represented by the original typed `MusicLoadChoice`
table: index 9 selects resource 5/subsong 1, and index 17 selects resource
5/subsong 0. They use the same descriptor at `$403F0` and exact 29,578-byte
member identity, not a manually selected runtime address or injected subsong.
The original HELP/Space/down/Return controls perform selection.

The first index-9 attempt observed **no looped-entry visit in 128 frames** after
its tick anchor (2742 through 2870). It ended with `frame_budget_exhausted`,
not a repeat proof or evidence that the subsong never uses this callback. Its
negative status and input/result hashes are retained in the verification receipt.
The control recipe remains reproducible with `build_loop_repeat_scenario(choice=9)`.

The index-17 attempt uses an authored bound of 1,800 frames, 32 callback visits
and 90 wall seconds, all within the existing runner limits. It reaches the goal
on visit 2, frame 4056, 1,301 frames after the tick anchor. The checked goal reads
WORD +6 from the **current A3** on each qualified entry; it does not freeze a
voice address or set a phase. The reusable register-relative predicate uses the
same capture validator and runtime 24-bit read checks as ordinary captures.

## Typed receiver, shared assets and actual publications

| Observed role | Existing binding / value |
| --- | --- |
| A3 voice | `$58248`, row 2 of four `Bank5Voice` records, stride 40 |
| A2 instrument | `$59654`, physical row 3 of seven `AudioInstrument` records, stride 28 |
| A1 channel block | `$DFF0C0`, channel 2; DMA mask 4, IRQ mask `$200` |
| Initial head | `$596C6`, LEN 996 WORDs, existing `bank5Sample2_7`, 1,992 bytes |
| Prepared repeat | `$59E8E`, LEN 3,065 WORDs, existing `bank5Repeat2_7`, 6,130 bytes |

The declared base is `$595E0`. Header offsets 230/2,222 produce the head/repeat
addresses, whose extents and hashes match the two existing PCM INCBINs. The
complete live 28-byte header agrees with the pinned source record. Both this
header and the distinct header at `$59670` share the spans; shared data does not
merge their physical records or volume settings.

The goal entry has phase 1, hold 58, volume 31, base period 378 and callback
`$5841E`. The observed sequence is phase **1 → 0 → `$FFFF`**. Every other declared
field in the complete 40-byte voice agrees across the retained invocation, and
the same header and channel remain selected. This is sampled preservation, not
continuous alias or IRQ exclusion.

| Source writer | Actual retained CPU write | Emulated CCK |
| --- | --- | --- |
| `$5843E` | DMACON `$DFF096` = `$8004`, WORD | 288,183,815 |
| `$58456` | AUD2LCH `$DFF0C0` = 5, WORD | 288,183,854 |
| `$58458` | AUD2LEN `$DFF0C4` = 3,065, WORD | 288,183,866 |

All three writers have fresh bank-5 code identity. Before the LONG instruction,
LC/LEN retain the selected head. At `$58458`, complete LC reads `$59E8E` while
LEN still reads 996. After the WORD store, LEN reads 3,065; these readbacks
survive through return. Only the high-WORD event of the LONG LC write is retained;
the low-WORD bus event is not independently claimed.

The callback returns at `$583EC`: SP changes `$B378` to `$B37C`, and the next
stack LONG is `$583BC`, the normal channel-2 updater caller. This is an ordinary
RTS return, distinct from the synthetic 68000 SR/PC return used by note setup.
DMA is already set at entry and remains set at return: the observed `$8004`
publication is not labeled a new enable edge. Neither an internal working-pointer
reload nor a repeat-sample DMA fetch is proved by these register observations.

## Joined source semantics, with observation separated from static branches

The accepted source already has the necessary record types, sample references
and descriptive routines. The new proof reuses them rather than adding redundant
manual references or changing generated source.

| Stage | Original source contract | Evidence scope |
| --- | --- | --- |
| Instrument selection | Mutable map BYTE → base-relative LONG → track header, reload and note snapshot | Earlier [map/track/note witness](foft-bank5-map-track-note.md), one natural first note |
| Note setup `$58298` | Program head LC/LEN, store instrument/hold/callback and phase 2, restore saved SR/PC | Earlier [note witness](foft-bank5-note-start.md), pinned 68000 |
| Callback selection | Zero header `volume_delta` selects one-shot; nonzero selects looped | Static original branch; the two natural cases supply their actual selected headers/targets |
| Phase 2 | Both callbacks set the channel DMA bit and decrement phase to 1 | Accepted source; prior one-shot enable observed directly, not a continuous trace between these separate runs |
| Looped phase 1 | Set DMA bit, decrement to zero, NOT to `$FFFF`, program repeat LC/LEN | This natural callback, including actual writer order and own return |
| One-shot phase 1 | NOT zero to `$FFFF`, clear channel request and enable its interrupt at `$584AE/$584B6` | Accepted bank-5 source; not newly observed in this looped invocation |
| Looped negative phase | While signed hold >1, return; otherwise store `$58460` callback | Static original branch, not a new release-time witness |
| Volume-delta callback `$58460` | Set phase `$8000`, add header WORD delta to stored volume | Static original branch; hardware drain and complete release timing remain separate |

Thus repeat preparation differs from the one-shot interrupt policy. Updating
LC/LEN does not mean the old head has stopped being fetched, that the repeat is
already audible, or that all callbacks preserve every buffer. No gameplay
behavior, PCM byte or original instruction is changed.

## Reproduction and gates

```sh
python -m amiga_reversing.tools.foft_music_load_scenario \
  --stage loop-repeat --output <private-scenario.json>
```

Use the canonical original-media CLI with the pinned inputs and a fresh private
state directory, then:

```sh
python -m amiga_reversing.tools.foft_music_loop_receipt \
  --result <private-result.json> --scenario <private-scenario.json> \
  --output <safe-receipt.json>
```

The reducer checks the exact supported index-17 recipe, whole loaded member,
actual subsong argument, current schema/binding, both asset spans, goal receiver,
phase sequence, all voice fields, stack, writer identity/width/value/order and
complete register readbacks. The old load-only receipt remains strict about its
original index-9 recipe.

[Fresh independent reconstruction](foft-bank5-loop-verification.json) passes
deterministic boot/main/music-5 package regeneration, native and vasm identity,
shared music-9 from main and all four direct plus one embedded disk placements.
The rebuilt IPF is original-identical, with 287 regenerated sectors; all 37
INCBINs and the normal public three-target builds remain exact. Exports have no
material change. Rebuilt-media execution and audible output are not claimed.

The affected suite passes 1,700 cases, with two optional skips and the previously
recorded missing-plan exclusion. Historical scalar-footprint and alias/ORG issues
are not fixed or reclassified by this pass.

The representative replacement-bank producer/repeat question is now coherent.
The next materially unresolved project unit is the
[object-state/model-header/packed callback boundary](foft-next-rendering-boundary.md),
not more equivalent audio samples. Broader callback sets, patterns, banks,
continuous lifetimes and audible drain remain explicit independent obligations.
