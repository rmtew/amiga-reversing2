# Bank 5: ordinary note setup through its 68000 return

The [35-anchor cold-boot receipt](foft-bank5-note-start.json) closes the distinct
note producer identified by the [voice-to-Paula pass](foft-bank5-voice-paula.md).
It uses the same pinned original SPS 0613 media, supplied ROM, Copperline 1.0.0,
canonical member revision and verified load epoch. Every stop has fresh bank-5
code identity. No guest memory/register writes or new assets are involved.
The existing source names, record bindings and sample references already fit;
no redundant annotation or generated assembly change is needed.

## Producer, receiver and publications

The first ordinary `Bank5UpdateSong` tick calls `Bank5UpdatePatternTrack` at
`$591DE`, placing `$591E2` on the stack. Its normal note tail branches from
`$593B4` to `Bank5StartVoice` `$58298`; it does not add another return address.
The observed A0 is the declared `AudioInstrument` at `$596A8` (physical row 6
of seven), and A1 is the first of four 40-byte `Bank5Voice` records at `$581F8`.
The entry parameters are note D0.W=6, hold D1.W=144, volume D2.W=255 and
D3.W/D4.W=0. Physical header row 6 is not asserted to be logical instrument 6.

The existing base-relative LONG sample interpretation gives
`$595E0 + $4CC0 = $5E2A0`. Its 2,164-WORD/4,328-byte span matches the existing
`bank5Sample5` INCBIN and hash. The fresh stop at `$582BC` has A2 `$DFF0A0`
and A3 `$5E2A0`, directly connecting the typed header to the programmer.

| Source instruction | Actual access retained | Emulated CCK |
| --- | --- | --- |
| `$582BC`, LONG A3 to (A2) | WORD 5 to AUD0LCH `$DFF0A0` | 194,751,823 |
| `$582BE`, header WORD +8 to 4(A2) | WORD 2,164 to AUD0LEN `$DFF0A4` | 194,751,835 |

Both events have the exact source-qualified writer. The first access stops with
PC `$582BE`, after the LONG instruction. The next canonical capture reads full
LC `$5E2A0`; captures after LEN and at normal return retain LC and LEN. The
runner's single-access watch returns the first matching WORD, not both WORDs of
this LONG. **The low-WORD bus event is not independently retained.** Complete
register readback and an identified LONG instruction are kept distinct from a
claim that both ordered bus writes were observed.

Later stops observe the instrument-pointer store, hold store, callback store and
phase store at their actual successors. The returned voice contains header
`$596A8`, callback `Bank5UpdateOneShotVoice` `$58470`, phase 2, hold 144,
base period 530 and volume 255. This joins the already observed subsequent tick:
hold becomes 143, the actual callback changes phase 2 to 1, DMA is enabled,
and the updater publishes VOL/PER. These are distinct natural runs of the same
recipe prefix, not one continuously retained trace between the receipts.

## Saved frame and normal return

On the pinned **68000**, entry SP is `$B380`, SR `$2314`, and the ordinary return
LONG is `$591E2`. `$5829E` pushes SR. The captured six-byte frame at `$B37E`
then contains saved SR `$2314` above that return PC. `$582A0` raises IPL to 7;
all retained masked stages agree. The frame is unchanged at every retained
setup stop through RTE `$58358`. Actual return reaches `$591E2` with SP `$B384`
and SR restored exactly to `$2314`; the next stack LONG is the enclosing
`$10920` return. This is a synthetic SR/PC frame used for an ordinary call,
not an observed hardware exception at `Bank5StartVoice`. It returns inside the
tracker's IRQ3 path, separately from the outer foreground interrupt return.

The receipt does not assert continuous preservation between samples, other
callers/callback values, or the different 68010+ exception-frame format. This
setup capture proves neither DMA fetch nor audible output; those remain
separate from the earlier bounded bus observations.

## Reproduce and remaining work

```sh
python -m amiga_reversing.tools.foft_music_load_scenario \
  --stage note-start --output <private-scenario.json>
```

Run the canonical `copperline_session --original-media-prefix foft` command with
the pinned inputs and a fresh private state directory. Then:

```sh
python -m amiga_reversing.tools.foft_music_note_receipt \
  --result <private-result.json> --scenario <private-scenario.json> \
  --output <safe-receipt.json>
```

The continuation inserts before the first tick return. It retains all original
load phases and input events unchanged and in order; the public load-only
reducer still rejects extension recipes. The reducer uses the current owner's
actual hashed member bytes, declared types/bindings and exact PCM asset, and
rejects incorrect PC/member/epoch, frame, writer, width, value or readback.

The next substantive producer gap is the mutable instrument map at
`$593CA..$593E4`, the stored track header at +14 and its reload at `$59394`,
followed by the note-tail parameters. The accepted `Bank5PatternTrackPrefix`
is 71 bytes; at that checkpoint the record projector supported one read of at most 64.
The normal CLI already supports sixteen bounded reads, so a checked complete
multi-read projection can address this representation gap without changing
runtime permissions or guessing a shorter type. Unknown map writes and broader
pattern-index bounds must remain separate from an observed selected index.

## Independent reconstruction gates

[The fresh verification receipt](foft-bank5-note-verification.json) records exact
regeneration of boot/main/music-5 packages, independent native and vasm byte
identity, shared music-9 from main, all four direct plus one embedded media
placements, 287 regenerated sectors and an original-identical rebuilt IPF.
All 37 INCBINs and all three normal public target builds remain exact. No target
exports changed, and no execution of rebuilt media is claimed.

The affected suite passes 1,640 cases, with two optional skips and the previously
recorded absent-plan test excluded:
`tests/test_foft_resource5.py::test_review_plan_is_inert_and_qualified_prefix_remains_owner_scoped`.
The older scalar-footprint and alias/ORG baseline issues are not claimed fixed.

The [subsequent producer observation](foft-bank5-map-track-note.md) now closes
that immediate map/header/note-tail chain for one natural first note, using the
checked split-read projector. Broader mutable-map and pattern bounds remain open.
