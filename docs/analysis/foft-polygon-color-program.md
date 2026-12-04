# Face style to polygon color program

This source pass follows the existing face/style producer into the four-plane
mask consumer. It reuses the bounded 32-WORD lookup and sixteen eight-byte
`PolygonPlaneControls` records; it does not rediscover their extents, replace
existing owners or add runtime targets. The source lookup symbol becomes
`polygonFaceStyleColorIndices`; its existing owner and packed-array witness are
unchanged. The record's four WORD fields are now
presented individually through the ordinary scoped declaration. Prior binding
ID, primitive-array evidence and journals remain intact. The current declaration
links to the new authored action; the prior action remains in its journal prefix.

## Producer, state and destination

All offsets in this table are main-member source offsets; the static runtime
mapping adds `$800`.

| Stage | Source contract |
| --- | --- |
| Face reader `$19024..$190C0` | `DrawProjectedPolygonFaces` reads the face's style-index WORD, doubles it as WORD and reads the existing lookup. The lookup is not protected by an AND at this point. Pinned model/face audits prove particular initial indices, not every mutable caller. |
| Lookup `$190C0..$19100` | Thirty-two initial UWORD values map face styles to color indices 0..15. This is the already-owned lookup; its original array and owner evidence are reused. |
| Raster state `$17D8A..$17D8C` | The result is stored in the existing final WORD at raster state +12. Other ordinary writers supply colors 8 or 14 directly. The preceding pointer/scanline fields retain their distinct primitive contracts. |
| Blit continuation `$17BA0` | `BlitPolygonMaskToBitplanes` masks that WORD with 15 and multiplies by eight. This bounds the selected control-row offset to 0..120, independently of the earlier face-style lookup. |
| Controls `$17CFE..$17D7E` | Sixteen rows, stride eight, with `plane0Control` through `plane3Control` at +0/+2/+4/+6. Four postincrement WORD reads program BLTCON0 in plane order. No pointer reinterpretation is used. |
| Stores and cleanup | A is the temporary polygon mask, B is the selected destination also used as D. Plane destinations advance by `$2000`; the existing wait/cleanup sequence remains original. This does not prove quiescence before first setup or current DMA ownership. |

The two initial control words select A/B/D channels. Their minterms apply
`(B AND NOT A) OR (A AND selected_color_plane_bit)`: background outside the
mask survives, and all four color bits inside it are replaced. C does not affect
the result. The audit checks all eight A/B/C combinations for all 64 fields,
using the repository's parsed NDK minterm and channel constants rather than
introducing new instruction or hardware definitions.

The companion mutable effect face is an immediate source link to the previous
Fusion/effect data work. Its ordinary action path chooses style indices 6, 16,
27 or 30. Through the initial map these yield color indices 3, 8, 14 or 13,
respectively. This distinguishes a face style from the raster color index; it
does not identify an RGB color, promise constant table contents or establish
visible output. The existing effect face and projection views are not retyped.

Recheck the initial bounded data with `tools/foft_polygon_color_audit.py`, supplying
the authenticated full member, effective metadata and `--listing` generated
source for the reader check. The output contains
identities, spans and Boolean-check counts, not a module dump or trace. The
[receipt](../validation/foft-polygon-color-program.json) records the canonical
scoped actions, generated-source checks, focused regressions and the independent
final native/vasm and five-placement verification.

## Bounded Fusion/type-4 result

The successful launcher bodies capture `gObjectStateCount.W` into D0/D1 only
after the sound call. Their address rules are:

- State: `$4E818 + sign16(low16(unsigned(N) * 20))`.
- Orientation: `$2B994 + sign16(low16(unsigned(N) * 10))`.

For the conditional physical slots N=0..63, these select one complete twenty-byte
state row and ten-byte orientation row. That arithmetic does not establish that
an actual launch has such an N, or that the initializer remains invariant.
Type 4 stores model `$29DF8` at state +16; Fusion stores `$29D3C`. The source
headers and tracker records are already restored and are not another new result.

The first missing live value is N at a successful producer. Type-4's useful
stops are `$2DD0C` (load), `$2DD1A` (computed A6/tracker store), `$2DD4A` (model
store) and `$2DD50` (completed row before count increment). Fusion's corresponding
stops are `$2DDC2`, `$2DDD0`, `$2DE00` and `$2DE06`. The value must
be sampled after the sound call, not inferred from a checkpoint sampled earlier.

The receiving chain also has separate obligations: state +16 is copied at
`$2A71A`, independently reloaded at `$2A720`, then used minus six for three
shared header WORD writes; only the later packed-view near arm loads the callback
LONG and calls it at `$E80E`. A launch store alone cannot qualify that actual
call or its first instruction. Compaction, intervening writes and frustum/far
branches must remain accounted for.

The retained qualified scenarios cover the Drone and ordinary-object cases,
not a successful Fusion/type-4 launcher. The earlier startup trial disproved
its hypothesized slot/charge prerequisites before firing. No new emulator run,
edited prerequisite, entity injection, raw-code admission or callback witness is
claimed here. A future narrowly qualified activation needs the actual installed
system, units/charge and tracker state before the producer stops above; the
existing Drone witness cannot substitute. This precise transport boundary is
left open while the independently supported color consumer is reconstructed.
