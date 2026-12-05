# Sand Dispenser purchase through shared slot display

This pass connects the last raw Weaponry purchase handler to its accepted menu,
slot replacement, price/state tables, type-4 activation state and live glyph
readers. It adds one reviewed entry point, not an executable range inferred
from pointer-looking bytes. The [receipt](../validation/foft-sand-purchase-display.json)
binds the facts, resulting source and independent original-image reconstruction.
No purchase or emulator run was performed in this pass.

All offsets below are Main **source offsets**; runtime addresses add `$800`.

## Entry and control ownership

The accepted Weaponry menu tests keyboard WORD `+14` for key 6 and branches to
source `$32526`, now `ShowSandDispenserPurchaseMenu`. Its polling boundary at
`$32536` loads D7=1, loads A6 from the exact PC-relative entry at `$32548`, and
calls `DispatchStoreSystemChoice` at `$3406E`.

The dispatcher tests **D7+1** active-low WORDs from keyboard `+4`. D7=1 therefore
polls two key WORDs, despite the Sand menu printing one priced item. On selection,
it pops the BSR return into D1 and jumps through A6. Q also drops that return and
branches to Weaponry; the unselected path returns to polling. The handler is a
non-returning menu continuation, not an ordinary subroutine with a final RTS.

The source-global identity and point code classification are composed from the
two ordinary journal operations in one checked transaction. Existing ownership,
classification, alignment, source/member/revision and assembly checks remain in
force. Native discovery determines reached instruction boundaries; the linear
native decode used during collection is only a cross-check, not admission of
adjacent bytes or a forced extent. This purchase callback is distinct from the
[Sand point-cloud model receiver](foft-sand-dispenser-point-cloud.md).

The largest remaining spans were checked against retained native operand xrefs.
Two 580-byte spans and a 462-byte span have no recorded direct symbolic operand
reference in that inventory; this is neither deadness nor an alias exclusion.
The 320-byte SCP string workspace has an accepted reader but remains outside
this subsystem. The purchase entry has the concrete A6 producer/dispatcher
chain above. The neighbouring `[$333A6,$333CA)` pointer-looking list has no proved
ordinary reader here and is deliberately left unchanged.

## Debit, replacement and state effects

`HandleSandDispenserPurchase` begins with the fixed LONG debit **202**, saved in
`gSystemPurchaseDebit`. It subtracts from account `+$34`, accepts a nonnegative
result, and restores the debit before the insufficient-funds message otherwise.
The printed base price and the separate physical refund-table cell are **200**;
the handler does not read that cell to calculate its fixed debit. No tax name,
pricing defect or player-visible outcome is inferred from this distinction.

The slot loop tests keyboard WORDs `+$3E` and `+$28`, selecting the secondary or
tertiary type WORD and its matching display template. If the *other* slot is
already type 4, the accepted shared refusal helper waits for acknowledgement,
refunds the saved debit and returns to Weaponry. A negative selected-slot WORD
takes the empty-slot path and increments the separate WORD at runtime `$4E334`.
That store is not equated with account `+$38`, which the summary displays beside
“Free Hardpoints.”

Otherwise the old type indexes `installedSystemStatePointers` and
`installedSystemPricePointers`. The handler reads the old state's installation
WORD at `+2`, clears it, then uses `(old_installation-1)*4` to load a LONG base
price and credit half of it. These two indexing stages have no newly proved
mutable-domain bound. Physical price-table extents do not validate their inputs.

Successful installation writes:

| Storage | Original write / consumer |
|---|---|
| Selected system type WORD | 4 |
| `gSystemType4RemainingUnits` | 100; the accepted type-4 launcher tests/debits this WORD |
| `gSandRefillGateWord` (installation/refill WORD) | 1; General Stores tests this separate WORD and refill writes 100 |
| `installedSystemRecords_damageWord_4` | 0 |
| Selected live display root | Seven LONG copies, exactly 28 bytes |

The existing General Stores comment is corrected to include the now-reconstructed
installation writer. Installation/refill, expendable units and damage remain
separate. The prior type-4 launch/model observations are historical evidence;
this source pass does not turn them into a natural purchase or a global bound.

## Template and reader layout

| Source span | Proven view |
|---|---|
| `[$326A0,$326BC)` | Secondary Sand display template: two physical 14-byte stream slots |
| `[$326BC,$326D8)` | Tertiary counterpart: the same independent-stream contract |
| `[$33392,$333A6)` | Five address cells including null: Sand purchase text list |
| `[$333CA,$333E6)` | Seven address cells including null: existing Drone menu, now bound |
| `[$333E6,$333F6)` | Four address cells including null: shared account-summary text list |
| `[$333F6,$333FA)` | One LONG Sand base-price cell |
| `[$33A6C,$33A78)` | Three physical LONG Drone base-price cells |

`SingleGlyphStreamSlot` has a glyph-index/x/y WORD triple, a zero WORD at `+6`,
and an **unassigned six-byte tail** at `+8..+14`. Four slots cover 56 physical
bytes but only 32 declared field bytes. These are not the two-glyph streams used
by Gauss/Fusion; their termination point differs. The live display readers test
the first glyph, consume triples until zero, then independently select the next
stream at `+14`. They do not consume coordinates after the zero glyph. Runtime
writers can suppress a stream by clearing its first glyph; broader alias and
frame-lifetime preservation remains separate.

`TextLineAddressCell` uses the existing mapped-source address-bearing record
contract. `DrawTextLines` supplies the null-terminated list reader; the proved
null supplies each extent. Nulls stay literal, shared text stays shared, and the
records neither admit code targets nor infer a pointee type or constness. The
existing runtime `dronePurchaseMenu` identity remains intact beside the distinct
source owner `dronePurchaseTextPointers`.

The ordinary Drone dispatcher starts D7=3 and can poll four WORDs; its purchase
code computes `3-D7` while only three physical prices are established. This pass
records the physical three-cell table and does not manufacture a fourth price,
prove the mutable selection valid or claim a played failure.

Ten positioned-text headers reuse `PositionedTextCoordinates`; the price cells
reuse `LongValueCell`. Two text anchors after the purchase messages' coordinate
WORDs are confirmed by `DisplayText1`'s two-WORD then byte/NUL reader. The old
inferred string/opaque annotations overlap the low Y byte; their provenance is
preserved while the existing checked prefix precedence renders the WORDs and
actual character spans. No blanket string removal is used.

## Verification and residual boundaries

There are 17 storage bindings: 176 physical bytes, 152 declared field bytes and
24 explicitly unassigned stream-tail bytes. They contain 34 records and 56
field instances, using five new and three reused field definitions. Names and
layouts describe the actual readers, not a completion score. Existing types,
other owners, aliases, journal prefixes, all other members and the 37 INCBINs
are preserved. No gameplay patch, original-byte change or viewer change is made.

The cheap preflight decodes only accepted native instruction runs and the proved
new entry's bounded candidate instructions. It compares immediate values with
proposed named field addresses, flags matches for review, and detects the prior
packed `$40028` scalar as a positive control. It found no prospective collision
for this batch. This is a presentation-risk filter, not pointer or code proof,
and performs no additional native analysis or projection.

Loaded type/grade bounds, asynchronous writers, real slot capacity and visible
frame output remain unproved. No live EDI save/reopen test was needed. A future
such test needs a validated writable raw-track fixture: Copperline 1.3.0's default
blank extended ADF is sector-backed and is not a validated fixture for the game's
6,000-byte tracks. A failure with that default must not be treated as a game bug.

The optional static history update reads existing export Git objects only.
Exact revision and Main identity joins retain eight previous export commits,
UTC timestamps and package hashes. The new export's own timestamp remains
pending until the following ordinary publication; identity breaks remain gaps.
No native render, emulator or media test is run just to produce the chart.

## Publication counts

| Main measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 214 | 212 | -2 |
| Unclassified bytes | 4,891 | 4,549 | -342 |
| Supported record-layout bytes | 51,904 | 52,080 | +176 |
| Blocks with no recorded synchronous inbound | 15 | 16 | +1 |
| Generic labels | 1,385 | 1,384 | -1 |
| Resolved typed operands | 7,282 | 7,285 | +3 |
| Unresolved typed operands | 245 | 249 | +4 |

Comparison status and input/analyzer/metric identities are retained in the receipt
and summary. Unknown, structural understanding, byte equality and runtime evidence
are separate; names, unassigned tails and no-inbound counts do not imply deadness
or a reviewed-byte completion measure. All counts use existing artifacts.

The native record-layout metric counts all 176 bytes of the bounded containers,
including the 24 unassigned gap bytes; it is not the 152-byte declared-field
measure. Those gaps have not acquired a semantic purpose. The additional
no-recorded-inbound block is the new entry at source `$32548`: the A6 producer
and dispatcher prove its intended role, but native indirect-edge closure is
still unresolved. It is not dead or unreferenced code.
