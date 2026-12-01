# HUD indicator and eight-glyph display chain

This pass continues `737fb436` on the existing canonical disk-set owner. It
connects original source producers/consumers; it does not run the game, change
its bytes, or establish frame/IRQ/DMA timing. Main's expected SHA-256 remains
`85e2684b03badc7308e7eaa059b7c717441808798f55b4642e1d8b1895914c9b`.
Runtime addresses below use the main member's `$800` source base.

## Indicator selection and comparison state

The 93 accepted instructions at `$C652..$C8AE` select mode, escape and encounter
indicator glyphs. Eighteen calls to the masked renderer form nine draw/toggle
pairs. A local pair restores an incoming canonical bank only while intervening
code and asynchronous writes preserve its state; this is not a global bank
invariant or a universal frame order.

The full mode WORD is compared with `$C220`, but BTST.B at `$C66E`, `$C67A` and
`$C684` reads its high BYTE: the corresponding WORD masks are `$0800`, `$1000`
and `$0400`. The branch priority is high-byte bit 3 clear → glyph `$9B`, bit 4
set → `$97`, bit 2 set → `$95`, otherwise advance the shared glyph pair.

At `$C744` the mode WORD is stored back. The escape state is instead compared
with `$C224`, with no direct snapshot store to that WORD in this routine.
Consequently `escapeComparisonWord` is a comparison cell, not a claimed
last-escape-state cache. Its initial `$FFFF` and the absence of an exact-address
direct store do not close wider/indirect aliases or prove visible behavior.

The WORD at `$D2DA` summarizes encounter categories. Ten recognized direct WORD
setters use 0, 1, 2 or 3. The four initial glyph entries at `$C8AE..$C8B6` are
source-bounded data, not a proof that every live indexed read is in range. The
adjacent `$D2DC` WORD is shared by mode and escape glyph selection. Both use
XOR 2; both may advance it in one stable-input pass. This does not establish a
frame-rate blink or exclusive encounter ownership.

Three physically adjacent comparison WORDs are represented as
`HudIndicatorComparisonRecord`. The encounter summary and shared phase form a
separate two-WORD view. The already-owned masked-glyph parameter array is reused
rather than replaced; `GlyphPositionRecord` preserves its existing index/X/Y
symbols and the original primitive grid.

## Masked renderer

`DrawMaskedGlyph16x16` at `$1B2EA..$1B3CA` has 77 accepted instructions. It reads
bank, Y, index and X separately; the parameter record is not an atomic snapshot.
The index displacement is `sign16(low16(index << 7))`, and the preceding
128-byte source slot supplies the AND mask. The existing 30,720-byte INCBIN
contains 240 physical slots. The shown initial HUD indices and preceding masks
fit; mutable index/writer closure is not inferred.

The aligned path writes one WORD per plane/row. The shifted path writes two,
using X's low four bits and mask shifts filled with ones versus pixel shifts
filled with zeroes. Both cover sixteen rows, four planes at 8,192-byte spacing
and forty-byte row stride. Y*40 and the initial X-word displacement wrap as
WORDs and are sign-extended for address addition. No clipping is performed.
The ordinary encounter caller actually supplies Y=-3; no allocation or viewport
membership claim is substituted for this source fact.

## Numeric labels and four-phase OR renderer

`FormatThreeDigitsAndOrEightGlyphs` (`$1AA0E`) uses four divisors (10000, 1000,
100, 10), writes five retained decimal WORDs, then maps only the last three
through the existing five-times lookup into label bytes +10/+12/+14. The first
8 bytes of the divisor table and first 10 bytes of the work buffer are the
proved used spans; the following 4 and 10 bytes remain separate. The lookup's
15 physical WORDs end at the work-buffer label. Normal nonnegative signed-WORD
inputs produce decimal digits; arbitrary bit patterns receive no digit/index
bound. Leading zeroes are retained.

`OrEightFiveRowGlyphs` (`$1AA66`) is also directly called. Two outer groups of
four phases consume eight glyph WORDs. Each glyph has five rows and is ORed into
all four destination planes. The font base resets for each group; successive
phases subtract 380 bytes. The source uses four phases, resolving the imported
comment questioning the count. Two destination WORD columns cover the eight
glyphs. The function does not clear the destination. A0 advances four bytes and
A6 sixteen; this is distinct from the masked renderer's saved-register contract.

The three formatter call sites are `$1A68`, `$CC66` and `$2D62E`; direct blitter
calls are `$2E0EC` and `$2E1BE`. The source roles are:

| Runtime span | Source role |
| --- | --- |
| `$1BB8..$1BC8` | `SPD  000`, nonnegative speed prefix plus mutable digits |
| `$1BC8..$1BD8` | `SPD- 000`, negative speed prefix plus mutable digits |
| `$CE56..$CE66` | Existing `ZOOM 000` owner, refined on the same WORD grid |
| `$2D672..$2D6F2` | Eight initial selected-system label records, stride sixteen |
| `$2E2AE..$2E2BE` | Fixed `LOCK  ON` caption |
| `$2E2BE..$2E2CE` | Fixed ` SHOOT  ` caption |

`NumericGlyphLabel8` gives the five prefix offsets and three numeric offsets
separate fields. It does not apply numeric roles to the fixed missile captions.
The eight status rows are physical source coverage, not a global type-index
bound. The six bytes after the negative-speed label remain outside its view.
The original glyph offsets and all four separately pinned font phases agree
with the pre-existing font audit; no new font or graphics asset is exported.

## Bounded software effects and limits

The audit checks the complete explicit writer sets for both primitives. Masked
glyph drawing additionally saves twelve LONG registers (48 bytes) on the stack;
those writes are not hidden inside a pixel-only certificate. Conditional
non-stack store envelopes for the shown coordinates, bank 0/$8000 and status
rows 0..7 exclude the known count WORD, saved-offset WORD, 768-byte view source
prefix and 256-byte backup source prefix. They do not establish wider backing,
stack disjointness, current receiver validity or asynchronous preservation.
No native effect/receiver/code-admission facts are emitted from this algebra.

The selector model assumes stable source words apart from its specified shared
phase updates. Actual instructions reread mutable globals, and no atomic
snapshot or same-frame visibility theorem is claimed. The original 12-byte
producer/10-byte scanner boundary and active music/IRQ effects remain open.

The next connected source work is the four-point laser/Plasma quad submission
family, then the uncompleted ordinary scenery-window and frame/status primitive
families identified from the accepted native graph. Publication is a checkpoint,
not a reason to pause these remaining units.

## Checkpoint verification

Normal scoped Restore appended 51 authored actions, retaining the exact journal
prefix and all 128 prior type shapes. Eleven new owners cover 258 bytes; the
two existing owners are refined without changing their primitive grids. Fourteen
record instances and six packed arrays cover 280 typed/refined bytes. Three new
record types preserve all earlier symbols and code admission facts.

Deterministic regeneration and independent native/vasm assembly passed for main,
boot and music-5; the shared music-9 view remains the assembled main-owner slice.
All 37 INCBIN bytes, extents and ownership are unchanged. The focused HUD,
primitive-grid, record, address, typed-name and member-input suite passed 91
tests. Fresh portable fact materialization and derived effective checkpoints
match the local authored state. These are member-scoped proofs: original media,
physical placements and runtime behavior were not checked.
