# GalNet inventory tables, shared text headers and rank producer

This pass joins the existing GalNet inventory handler to its installed-system,
drive, rank, standard-cargo and special-goods readers. It replaces raw pointer
bytes with bounded data relationships and gives the mutable text headers their
actual four-byte view. It adds **no code root or callback admission**, and changes
no original instructions, gameplay or protection behavior. The
[filtered receipt](../validation/foft-inventory-display-ownership.json) binds
source reconstruction separately from exact member/disk proof. No new emulator
observation was needed.

All offsets here are **Main source offsets** unless explicitly marked Boot.
Main runtime adds `$800`; Boot runtime adds `$78000`. Different assembly owners
and distinct physical addresses are not collapsed.

## Ordinary caller and return boundary

The existing seven-row `tableNetCommands` supplies a key-state WORD offset and
handler LONG. Its Inventory row uses keyboard offset `$2E` and points to
`netCmdShowInventory` at source `$30062`. `GalNetScanCommandBindings` selects an
active-low key; `GalNetInvokeSelectedCommand` performs the actual `JSR (A0)` and
returns to polling afterwards. This is an existing, accepted dispatch path; this
pass does not create a new code-dispatch declaration or infer another target.

The inventory body clears the display, clears the auto-newline WORD and sets the
scroll-suppression BYTE. It presents the summary, three ordinary cargo pages and
then the counted special-goods rows. The first three page waits test the existing
SPACE key level while calling the existing display helper. They do not prove a
fresh press, delay, or particular visible frame.

The exit clears the event and scroll WORDs, sets the auto-newline BYTE and
**tail-branches to `MoveCursor`** with the current XY. The original JSR return
remains available to the cursor helper's RTS. There is no saved incoming UI-flag
snapshot: exit writes fixed flag values. This differs from the Stores dispatcher
that explicitly discards its BSR return, and is not described as that protocol.

## Summary: widths, paired pointers and shared headers

The first summary list, `tableInventoryLines`, already rendered ten named text
pointers plus a null and is retained without redoing its declaration. Existing
reads supply fuel, tankage, shield/laser classes and the account LONG. WORD loads
feed `DrawBase10Number`; the account LONG feeds `Draw10DigitNumber`. No new numeric
range, signed formatting result or runtime display claim is inferred.

`inventorySystemSummaries`, source `[$308F4,$30934)`, contains eight eight-byte
`InventorySystemSummaryRecord` rows:

| Field | Width | Actual use |
|---|---:|---|
| `textAddress` at +0 | APTR/LONG | Read the selected positioned-text header |
| `valueWordAddress` at +4 | APTR/LONG | Read one WORD for the summary value |

Each value address equals the corresponding entry of the already-established
eight-entry `installedSystemStatePointers` table **plus two**. It therefore
links to the installation/class/refill WORD, not the preceding expendable-units
WORD or following damage WORD. The labels themselves say Missile Type, Lasers
Class, Plasma Class, Gauss Class, Sand Class, Fusion Class, Drone Class and Bomb
Class. Those labels are not a proof that every system is normally installable in
every slot. The separate [Sand purchase/installation contract](foft-sand-purchase-display.md)
is retained.

For a nonnegative secondary or tertiary type, the handler forms its signed WORD
byte index by three doublings and reads both fields. It writes X=`$10`, and Y=`$48`
or `$51`, into the selected header before calling `DisplayText1`. The same header
can be reused sequentially by both slots; these are not two private copies of
each label. The code has **only a negative type test**, not a 0..7 upper guard.
Physical eight-row ownership does not validate arbitrary mutable indices.

All address-bearing fields use the existing mapped-source data-pointer contract.
Native rendering resolves exact supported targets; null/unmapped/ambiguous values
remain literal. No pointee type, code target, dereference closure or constness is
added to these fields.

## Drives and rank are different selectors

`inventoryDriveTextPointers`, `[$304C0,$304D8)`, pairs six pointer cells with the
already-bounded six four-byte `InstalledDriveRecord` slots. The reader advances
both cursors by four until an installation WORD is **nonzero**. It then draws that
row's text and the WORD value. There is no end-of-six guard in this scan, and a
nonzero value is not implicitly required to be positive. The six independent
text-header views retain their original coordinates and strings.

`tableRankStrings`, `[$30874,$30894)`, keeps its existing source name and becomes
a bounded eight-cell pointer table to the eight existing named rank texts.
The inventory writes the selected header's XY before display. The other already
recognized rank readers remain; the pointer declaration does not impose a global
validity bound on stored `gRank`.

### The rank producer reads past its physical threshold list

`UpdatePlayerRank` at `$2AB9E` starts at `rankPointThresholds`, source
`[$2AE28,$2AE44)`. The seven physical LONG values are **100, 300, 600, 1000, 1500,
2000 and 3000**. The next source bytes belong to the independently typed
`encounterModelIndexOrder` WORD permutation. They are not an eighth authored
threshold or an INT_MAX sentinel, and no part of that owner is reinterpreted.

The original loop reads a LONG, uses signed `BLT` to stop, and otherwise increments
the rank counter and repeats, with no end check. For points at least 3000 it
therefore reads the first two model-index WORDs as the next comparison LONG. In
the initial member image that pair is `$00050001` = 327,681. If the seven
thresholds and that adjacent pair retain their initial values, points in
`[3000,327681)` produce rank 7; equality does not stop that comparison. This is
a conditional source-arithmetic result, not a runtime invariant or a played
route, a universal bound or a claim about a player-visible bug. No source branch
or threshold is patched. The nominal seven-threshold/eight-title relationship
is kept separate from the unbounded scanner and loaded/aliased rank values.

## Three standard pages versus sixteen special rows

| Pointer-list source span | Reader contract | Quantity cells |
|---|---|---|
| `[$306E0,$30704)` | Eight text pointers, then null | cargo indices 0..7 |
| `[$30704,$30728)` | Eight text pointers, then null | cargo indices 8..15 |
| `[$30728,$3074C)` | Eight text pointers, then null | cargo indices 16..23 |
| `[$3074C,$3078C)` | Exactly sixteen pointers; no list sentinel | cargo indices 25..40 |

The three standard loops use DBF initialized to seven, with quantity roots at
cargo +0, +`$10` and +`$20`. They position numeric values at X=`$18`, Y=`$1B`, then
advance Y by nine scanlines per value. Their text lists use the ordinary
`DrawTextLines` null reader; the three null LONGs stay literal.

The distinct WORD at cargo +`$30` is **not** a 25th displayed standard commodity.
It remains the already-named conditional service-scan tail from the
[generated-state lifecycle](foft-generated-state-lifecycle.md). Special inventory
starts at +`$32` and uses DBF initialized to fifteen. The original independent
cargo/state owners and scalar grids are retained, without a replacement array.

The special loop skips zero quantities. Each nonzero row copies the current
X/Y LONG into its own text header, draws the text, then calls the WORD-number
formatter. It advances both pointer and quantity cursors even for a skipped row.
The two zero coordinate WORDs immediately after the sixteen-pointer list belong
to the first text header; they are **not a seventeenth null pointer**.

`gInventorySpecialRowsDrawnWord` is cleared as WORD, set with `ST.B` after a row,
and tested as WORD to choose whether to wait for a key. The BYTE write sets its
high byte; it is neither a 0/1 BYTE nor a count. The common text helpers' wrapping,
scroll gates and cursor updates remain in effect. Sixteen possible rows do not
by themselves prove sixteen simultaneously visible lines.

## Prefix ownership and readable text

Thirty separate `PositionedTextCoordinates` views cover the two WORDs consumed
by `DisplayText1`: sixteen special labels, eight system labels and six drive
labels. Their following text lengths and alignment pads differ. They are not
packed into a uniform whole-text record or assigned a common stride.

Seven previously byte-formatted bodies receive separate byte/NUL string anchors:
Towels, Blasters, Robots and the Lasers, Gauss, Fusion and Bomb class labels. The
first original NUL supplies each bound; the 75 text bytes do not include padding.
The inherited `opaque_data` tag on the now-readable LONG thresholds is retained
as import provenance, not a new intentional-media classification. Other
already-readable strings, the eight named rank texts and the original
summary list are not reclassified just to add actions.

The final collection comprises **38 storage bindings / 440 bytes**, 102 records
and 140 field instances, using one new type and three existing types. There are
seven separate ASCII spans / 75 bytes. The physical pointer/list counts,
structured header fields, primitive LONG thresholds and string evidence remain
distinct from runtime index validity or complete semantic understanding.

## Why the raw Boot and Music5 leads remain bounded

Boot's `[$31E,$4E2)` and `[$6B8,$7E8)` have no supported ordinary entry in the
retained Main, Boot or Music5 control/reference evidence. Read-only native linear
decoding yields internally connected code-shaped fragments: alternative sync
capture, sector copying/preparation, write-protect-gated DMA writes, and MFM
encoding/frame initialization. Internal candidate calls to known helpers are not
an external caller or authority to add roots.

In particular, the candidate initializer at Boot `$774` writes from runtime
`$7893C`; the candidate encoder at `$7A8` reads from there. That range includes six
of the seven stray bytes before the admitted decoded base `$78942`. **Neither
reader nor writer is admitted by an ordinary entry**, so `[$93B,$942)` remains
unclassified. An actual call/installed pointer, or a proved copy and entry into that copy,
is the missing edge for these candidate families. The fragments are not declared dead or intentional
opaque media.

A word-aligned literal search found one Main LONG in the candidate-address range,
at source `$776C2`, value `$78400`. It lies inside the existing opaque
`BasePlaneBuffer`, with no proved code/pointer consumer. A matching literal in
bitmap storage is not a Boot call. No label or code admission is added for it.

Music5's 378-byte `[$3680,$37FA)` tail begins after the instrument's programmed
repeat length: sample 2/7 is 1,992 bytes at `$16C6`, its repeat is 6,130 bytes at
`$1E8E`, ending at `$3680`. The next sample starts at `$37FA`. The known instrument
reader does not justify extending that repeat asset into the tail. The other
raw Music5 bodies likewise need an actual entry before reconstruction. No assets
are expanded or replaced.

Boot remains at **763 unclassified bytes** and Music5 at **623**. Their source and
all 37 existing INCBINs are unchanged. The Main pass follows actual table readers
rather than manufacturing a use for those tails or forcing a callback/alias claim.

## Validation boundary

Cheap catalog, exact-locator, metadata-codec, name/constant-collision and
address-versus-literal checks precede the one compatible transaction. The
preflight checks only accepted native instruction runs and detects the existing
packed `$40028` scalar as a positive control; it is not a new analyzer or pointer
proof. No intermediate apply or native benchmark is used for collection.

The source review preserves prior code intervals, old types/layouts, imported
facts, numeric overrides, journal prefixes and every asset. The required final
independent gate must bind deterministic source, both assemblers, all physical
placements and original-image equality. Runtime behavior, arithmetic predicates
and reconstruction proof remain separate. The receipt records actual stage
times, paired metric identities, test results and the two unrelated baseline
failures that are not rerun against unchanged implementations.

## Publication counts

| Main native measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 212 | 205 | -7 |
| Unclassified bytes | 4,549 | 4,273 | -276 |
| Supported record-layout bytes | 52,080 | 52,520 | +440 |
| Blocks with no recorded inbound | 16 | 16 | +0 |
| Generic labels | 1,384 | 1,400 | +16 |
| Resolved typed operands | 7,285 | 7,285 | +0 |
| Unresolved typed operands | 249 | 256 | +7 |

The accepted native code map is unchanged, not merely its instruction count.
All 73 pointer fields render correctly: 70 symbolic data addresses and three
literal nulls. Seven ASCII anchors render as strings. The independent final
media gate passes deterministic regeneration, native/vasm identity, four direct
and one embedded placement, independent re-decode and original-identical IPF
reconstruction. All 37 assets, Boot/music sources, prior types/layouts and journal
prefixes are unchanged. Fifty focused cases pass; the two recorded baseline
failures are not rerun.

Comparison identity: comparable. New typing is not an index/alias proof, and generic
labels or unresolved field obligations are not silently treated as understood.
The 440 layout bytes include simple pointer and LONG cells as well as paired
records/header fields; they are not newly decoded code or a completion score.

The generic-label increase is accounted for: typed cargo lists now require 24
standard-cargo text roots with existing generated names, while eight former
generic table/threshold/flag roots receive evidenced names (net +16). This is
new reference visibility, not a claim that those labels are semantically named.
The seven new indexed-access obligations are the three rank-table readers and
the two fields at each of the secondary/tertiary system reads. Static data-pointer
rendering improves without asserting those code indices are bounded.
