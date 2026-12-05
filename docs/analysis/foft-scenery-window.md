# Scenery-kind window to four-plane glyph display

Runtime addresses use the main member's `$800` base. This source-only pass joins
426 accepted instructions in the window/page shifts and glyph renderer to the
already restored selector, source-page, point/style and marker paths. The
existing `UpdateSceneryWindowOffsets` wrap caller is checked separately. No game
or emulator is executed.

## Physical window, active pages and displayed cells

`sceneryKindWindowWords` at `$476AA..$476CA` is four physical rows of four WORDs.
A row record names four selectors; it does not transfer ownership from the
existing source pages or `sceneryWindowSelectors`. Direct source readers of
individual kind cells use indices 1, 2, 5 and 6 for the active 2x2 pages. The
read-only audit records every recognized direct WORD read of these addresses.

`DrawSceneryKindWindowGlyphs` at `$4A120..$4A3A8` reads twelve consecutive WORDs,
covering only the first three physical rows. It does not display the fourth
retained row. For each cell, a WORD shift by five selects a 32-byte source glyph,
then eight LONG reads supply eight scanlines. Low-to-high stores at plane
+$6000/+$4000/+$2000/+0 put the source LONG's high byte in plane zero and low byte
in plane three. There are no mask or transparency operations here.

The twelve cells form four byte columns and three eight-line rows. The initial
destination is selected bank +$19DA; subsequent source rows move upward eight
scanlines. Under the canonical bank/mapping premise the rectangle is X=144..175,
Y=149..172. Plane spacing is 8192 and row stride forty. Neither a current bank
invariant nor a player-facing minimap/radar identity is inferred.

The source glyph region `$4A3A8..$4A7A8` has 32 physical glyphs, eight LONG rows
each. It reuses `InterleavedPlaneByteRecord` for 256 four-byte row views, retaining
the existing plane0/1/2/3 fields. No new per-glyph type, opaque file or INCBIN is
needed. The glyph span ends at the existing recognized scenery-row draw entry.
Its physical extent does not make every mutable live selector in-range.

## Shifts and page lifecycle

`AdvanceSceneryWindowRow` (`$4CCF4`) copies six LONGs from window +8 to +0: rows
1/2/3 become rows 0/1/2. Four adjacency calls then populate the exposed fourth
row. The row coordinate increments once. Height/style pages 2/3 are copied to
0/1 (512 bytes each), and marker and selector pages follow with 256-byte copies.
Pages 2/3 are then generated through the existing page builders.

`ShiftSceneryWindowToPreviousColumn` (`$4CE00`) decrements the page column,
copies three selectors left in each of all four rows using LONG and WORD
operations, and generates the exposed final column. It copies pages 1/3 into 0/2, then regenerates pages 1/3.

`ShiftSceneryWindowToNextColumn` (`$4CF26`) increments the page column. LONG then
WORD copies move three selectors right in each row without destroying their
source. It generates the exposed first column, copies pages 0/2 into 1/3, then
regenerates pages 0/2. These are numerical column
directions, not inferred camera/world axes. The RNG summary checks D0/D1 writes
and absence of implicit address-register updates; stack, IRQ and alias lifetimes
remain separate premises.

The existing `$4C442..$4C4F4` caller advances the row when its row selector becomes
negative, restores seven, and chooses the appropriate column helper on the
negative or >=16 branches before restoring fifteen or zero. It feeds the already
restored point/style and marker consumers. The neighboring marker WORD at
`$4E2B0` is cleared as a WORD on row/init paths but set only in its high BYTE on
column paths. No recognized direct reader is invented for it.

This resolves the retained-row versus displayed-row distinction. It does not
reinterpret the unrelated 12-byte packed-row producer/ten-byte scanner or close
writable callbacks and asynchronous preservation.


## Source-page fill contract follow-up

The [source-page reconstruction](foft-scenery-source-pages.md) now binds the
previously raw height/style samples and kind parameters. Calling the generator
is not a guarantee of filling every height/style page: original kinds 30/31
select unmatched -7/-8 modes, clear the marker page and retain height/style
contents. The shift copies above precede those calls and do not blank the
exposed page stores. These are direct source contracts, not a played visible
result or a change to the original comparisons.
