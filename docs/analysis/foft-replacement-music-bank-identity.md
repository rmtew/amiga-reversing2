# Replacement music-bank identity

## Source contract

The already reconstructed music menu is a normal main-loop HELP-key path.
`ShowMusicLoadMenu` at `$46DDC` suppresses music, calls the old stop entry,
shows the disc prompt and accepts Space. The original menu has nineteen
choices, not nineteen independent banks. Choice 9 selects resource 5 and
subsong 1; choice 17 selects the same resource and subsong 0. This receipt
uses choice 9. The original translation tables map Amiga HELP raw 95 to
logical index 98, Space 64 to 57, Down 77 to 80 and Return 68 to 28. Raw 98
would instead map to logical 58. These are distinct from internal state indices.
It does not adopt either menu string as an externally verified
recording identity.

`$46F7A` calls `LoadDiskResourceByIndex` with the resource index. The selected
16-byte descriptor is copied at `$46D58..$46D5E` into `diskReadWork` at `$46DCA`.
For canonical `music-5`, the descriptor is main source offset `$3FBF0`, runtime
`$403F0`. The existing disk-set load relation pins that source extent and a
29,578-byte transfer to `$58000` (exclusive end `$5F38A`).

The reader takes `min(6000 - track_offset, remaining_bytes)` per track and copies
that many bytes, then advances the destination and subtracts the fragment
length. This is not a 30,000-byte transfer or an ownership claim over the full
50,000-byte initial bank. The independently decoded resource uses five track
fragments; the last contains only 5,578 replacement bytes. Unknown neighboring
bytes retain their own ownership.

`$46F80` is the reader's return. `$46F8C` is immediately before the fixed
`MusicEntryStart` call, after loading the selected subsong. The original code
does not test `diskReadFailedFlag` before that call. A normal return alone is
therefore insufficient to authenticate the replacement. The checked runtime
observation compares all 29,578 installed bytes before initialization mutates
bank state.

## Mapping boundary

The bootstrap still authenticates main in full at `$800`. Its embedded
`music-9` occupies the same runtime base as replacement `music-5`; a matching
address, fixed entry stub or old main hash is insufficient to identify it after
loading. See [the generic loaded-member contract](../runtime-loaded-members.md)
for load epochs, descriptor selection, full owner authentication and stale
mapping rejection.

The new operation produces a sampled runtime-member mapping. It does not certify a disk rebuild, establish all future callback values or
prove audible playback. Explicit replacement phases instead borrow the
canonical `music-5` owner and freshly check its accepted initializer/tick code;
they never treat main’s original rows at the same address as replacement code.

The two four-byte entry branches at `$58000/$58004` have only eight contiguous
accepted bytes before mutable header data. They cannot meet the unchanged
sixteen-byte code identity rule. The natural source-qualified targets are
`Bank5StartSong` at member offset `$1036` (runtime `$59036`) and
`Bank5UpdateSong` at offset `$11AE` (runtime `$591AE`). Their callers and original
branches remain intact; no PC or memory write is used to enter them.

## Qualified natural result

The [byte-free receipt](foft-natural-replacement-bank.json) is produced by
`foft_music_load_receipt` from the exact supported scenario and private runner
result. The recipe SHA-256 is
`593c139eefb8385e650eabf600196444e3bc645ba71ea4344eb9976c1038b33a`.
All 24 source-qualified anchors pass on pinned Copperline 1.0.0, A500 OCS PAL,
68000, 512 KiB chip plus 512 KiB slow RAM, using the pinned original SPS 0613
IPF read-only and the supplied Kickstart 34.5 ROM. There are no debugger guest
memory/register writes or injected entries.

The selected descriptor is actually `$403F0`, copied to `$46DCA`, with fields
`destination=$58000, start_track=132, track_offset=0, remaining_bytes=29578`.
The return and pre-initialization snapshots both hold
`destination=$5F38A, start_track=137, track_offset=0, remaining_bytes=0`.
The destination's pre-load digest is
`d85a6e3adb9f749b11e5a0500bb9ffdf0a452efd09f423e6d88d1bdeaa65d106`;
the complete post-load comparison matches canonical `music-5` SHA-256
`3fa229a343d5fa6e050abc696911c36e55d5ee96cc7b2d852dbdd4404b299190`.
This is an actual replacement observation, not an address-only assumption or
unchanged template checksum.

The initializer body is reached with low-byte argument 1 and return `$46F92`.
Two consecutive tick bodies have return `$10920`; the intervening normal return
is itself source-qualified. The first run's initializer/tick/tick frames are
2740/2741/2742. Every overlay stop uses bank 5's own accepted native code and a
fresh code-byte check. Final PC resolution maps source offset `$11AE` to that
observed member and epoch while retaining main as the original boot subject.
No old main-member code identity is reused in the overwritten range.

## Reproduction and independent build gates

Generate the private scenario using `python -m
amiga_reversing.tools.foft_music_load_scenario --output <private.json>`, then use
the normal `copperline_session --original-media-prefix foft` command and fresh
private state directory documented in `../copperline-runtime.md`. Reduce the
result without exporting memory dumps:

```sh
python -m amiga_reversing.tools.foft_music_load_receipt \
  --result <private-result.json> --scenario <private.json> \
  --output <byte-free-receipt.json>
```

The [independent build receipt](foft-replacement-bank-verification.json) records
normal Restore verification at unchanged revision
`20621bfa1a7e5b83a8a09975d30a88171e0496ba43d87edccc533267fa478a35`:
whole source-package regeneration is identical for boot/main/music-5, each
independent member is native- and vasm-exact, and shared music-9 derives from its
main owner. Four direct placements plus the embedded placement are independently
re-decoded; 287 sectors are regenerated and the full IPF remains byte-identical.
All 37 INCBIN assets match both the canonical package and published exports.
The targets repository's normal three-target build also matches every pinned
hash; generated source and assets do not change, so no output export is needed.
The rebuilt IPF was not executed in this observation.

The affected test selection passes 1,584 cases, with two optional skips. The
separate pre-existing test
`test_foft_resource5.py::test_review_plan_is_inert_and_qualified_prefix_remains_owner_scoped`
still requires the absent historical inert plan
`docs/validation/plans/foft-natural-music-resource5.json` and is deselected rather
than silently repaired here. Other recorded scalar-footprint/alias-ORG baseline
issues are not claimed resolved. The two large runner modules retain exactly
their four pre-existing Ruff style findings; new files and remaining changed
modules pass Ruff.

## Remaining boundary

This establishes one replacement bank, choice 9/subsong 1, its initialized code
path and sampled normal ticks. It does not establish other banks/subsongs,
a replacement-bank sample/voice-to-Paula lifetime, audible output, continuous
IRQ preservation, all writable callback targets or rebuilt-media runtime parity.
The next executable step is to extend this normal load recipe into bank 5's own
recognized pattern/voice consumers, using its existing layouts and member mapping;
initial-bank-9 offsets and voice layouts cannot be carried over by address alone.

## Cold-boot repetition

A second separately launched canonical CLI invocation uses the identical recipe,
a different fresh private state root, and the same read-only original inputs.
It again passes all 24 anchors. The **complete private runner results are
byte-for-byte identical**, including the destination's before/after identities,
reader fields, source-qualified code matches, stack returns and initializer/tick
frames 2740/2741/2742. The regenerated safe receipts are identical as well.
[The compact repeatability record](foft-natural-replacement-bank-repeat.json)
retains their hashes and provenance limits. Equal hashes alone do not establish
that launches were separate; the two recorded CLI invocations and fresh-state
checks supply that provenance. This is repeatability of this finalized normal
route, not all loads, gameplay states, banks, interrupt lifetimes or audible output.

Concretely, the finalized replay ends before the BSR in bank-5 source `$11AE`.
A subsequent natural replay can continue to accepted `Bank5UpdateVoices`
(source `$39E`, runtime `$5839E`) and `Bank5UpdateVoice` (`$3C0`, `$583C0`) under
`runtime_member_id: music-5`. Record its actual A3 receiver and bounded 40-byte
`Bank5Voice` view, whose existing callback/instrument LONGs are +32/+36, then
qualify the ordinary playback-phase branch before following any callback.
`Bank5StartVoice` (`$298`, `$58298`) has its separately proved A0 instrument/A1
voice contract. These are starting points for the next observation, not
currently captured receiver values or inherited bank-9 layouts.
