# Drive purchase, repair selection and service ownership

This subsystem pass connects the drive/shield store's actual input loops and
price records to installation, performance refresh, damage, repair selection,
service and display. It extends the existing
[installed-system records](foft-installed-system-records.md),
[inventory](foft-inventory-display-ownership.md) and
[installed-slot display](foft-installed-slot-display.md) without redeclaring
those views. All offsets below are half-open Main source offsets; add `$800` for
runtime addresses. No game or emulator run, gameplay patch or callback admission
is part of this pass.

The preimage is analysis `e70183812a6c39cfc0e067973c73749f14a65b67`, export
`cf342078e8dfe8bd323ef6a395a2cd36aecba788`, facts
`da6cd768e267fafbfcdcd598c33663baa51ac2f13e631978995e8c9a9380701c`.
Main is the original 489,472-byte payload SHA-256
`85e2684b03badc7308e7eaa059b7c717441808798f55b4642e1d8b1895914c9b`.

## Seven store choices, six drive records and a separate shield receiver

`ShowDriveAndShieldStore` starts at source `$32E7A`. Seven ordinary key tests
advance A1 by eight bytes and A5 by four. The selected eight-byte
`DrivePurchaseOptionRecord` has a heading data address at +0 and a class-price
data address at +4. The seven physical rows occupy `$3303E..$33076`.
`ShowDriveClassPrices` consumes five LONG prices. Its separate five-key loop
constructs the new class index 0..4 on that path; this does not bound the old
mutable grade read by trade-in or any independent entry.

The parallel prices occupy `$3311C..$331A8`: seven contiguous twenty-byte
`DriveClassPriceRow` records, each with five LONG credit amounts. Headings and
price rows remain distinct data targets, without inferred constness, pointee
closure or code references. The store's ten-cell null-terminated menu and the
seven-cell class-choice menu keep their literal nulls. Numeric XY prefixes are
bound separately from byte/NUL strings and alignment padding; existing shared
prompt ownership is preserved.

| Purchase row | Heading | Price-row source | Normal destination |
|---|---|---|---|
| 0 | Ion | `$3311C` | drive slot 0 |
| 1 | Plasma | `$33130` | drive slot 1 |
| 2 | Fusion | `$33144` | drive slot 2 |
| 3 | Photon | `$33158` | drive slot 3 |
| 4 | Matter/Antimatter | `$3316C` | drive slot 4 |
| 5 | Star | `$33180` | drive slot 5 |
| 6 | Shields | `$33194` | separate shield-class WORD `$4DB7A` |

The seventh key leaves A5 at runtime `$4E314`, after the six already typed drive
records. The comparison with the last grade address routes it to the shield
branch; that branch writes `playerVarShieldsClass` at runtime `$4E37A`, not `(A5)`.
The intervening WORD at `$4DB14` is **not** declared a seventh drive or shield
record merely because the menu cursor reaches its address.

## Replacement and derived performance

`TryPurchaseDriveOrShieldClass` first subtracts the selected full price from a
local balance and rejects a negative result. For a drive, the subsequent
`DrivePurchaseFindTradeInSlot` scans four-byte records until it sees a nonzero
grade. It has no end-of-six-slots test. The matching old option provides the
price row; old grade minus one selects the trade-in amount, shifted right once.
No global old-grade bound or guaranteed installed receiver is added.

`ApplyPurchasedDriveClass` clears the **old slot's full LONG**, grade and damage,
adds half its base price to the already reduced balance, stores the balance and
writes only the new grade WORD through A5. If A2 and A5 differ, that WORD store
does not itself clear the new destination's adjacent damage WORD. The same-slot
case was already cleared by the old LONG store. This is an exact write/alias
contract, not evidence of a naturally stale-damage failure.

The purchase BYTE-sets `gDriveRefreshOnlyWord`, preserves its registers around
`RefreshDriveStateAndOptionalFlightView`, then returns to the store. The helper
selects the first nonzero of the first five grades, otherwise reads the sixth,
even if it is zero. It derives translation limit, turn step and course range
without damage scaling. A nonzero refresh-only WORD is cleared and returns
before the flight-view rebuild tail; it is outside the direct state-copy ranges.

`UpdateDrivePerformanceAndServiceState` selects the same six physical records
and separately reads damage. It applies the original WORD `(100-damage)` and
unsigned multiply/divide scaling to the translation limit, leaves turn based on
grade plus slot number, and derives course range from the resulting limit.
The unscaled low-WORD base is `2*(64 + 4*slotNumber*grade)`, with one-based slot
number. WORD wrapping, unsigned arithmetic and DIVU overflow remain original;
this is not a universal mathematical formula for arbitrary loaded values or a
measured speed/timing claim. Inventory and trade-in use an unbounded first-nonzero
scan; the two performance producers instead explicitly fall back to slot 5.

`ApplyPurchasedShieldClass` uses the separate current shield class to read the
old shield-price row, adds half to the already reduced balance and writes the
new class. It neither traverses nor clears the drive records and does not call
the drive refresh helper. Existing `UpdateSpritesForShieldClass` consumes this
class for its refill countdown and offsets; the class-to-sprite source link is
not a new visible-frame or DMA observation.

## Repair captions do not use purchase order everywhere

Nineteen accepted calls to `DrawAndEditSystemRepairRow` provide independent A5
caption roots, D6 glyph counts, A6 condition WORDs and D7 byte offsets. A small
read-only audit rechecks those original accepted instructions and native xrefs;
it neither runs a second analyzer nor admits code. The caption values are WORD
offsets into the five-row phase atlas: the draw helper doubles them for byte
addressing. Five big-endian WORD rows form one glyph. Phase 0 at source `$B32E`
and the existing numeric helper/known headings corroborate digits, letters and
the blank at glyph 36; the font remains an unchanged opaque asset.

| Repair slot / D7 byte offset | Caption | Physical receiver |
|---|---|---|
| 0..7 / 0..14 | Missiles, Lasers, Plasma Gun, Gauss Gun, Sand, Fusion Gun, Drone, Bombs | existing installed-system damage WORDs 0..7 |
| 8 / 16 | Ion Drive | drive slot 0 damage |
| 9 / 18 | Plasma Drive | drive slot 1 damage |
| 10 / 20 | Fusion Drive | drive slot 2 damage |
| 11 / 22 | Photon Drive | **drive slot 5** damage |
| 12 / 24 | Antimat Drive | **drive slot 3** damage |
| 13 / 26 | Star Drive | **drive slot 4** damage |
| 14 / 28 | Hull | `gHullDamageWord` |
| 15 / 30 | Hard Points | `gHardpointDamageWord` |
| 16 / 32 | Life Support | `gLifeSupportDamageWord` |
| 17 / 34 | Fuel Tanks | `gFuelTankDamageWord` |
| 19 / 38 | Cargo Hold | `gCargoHoldDamageWord` |

Purchase and inventory labels agree with their own slot order. The repair
captions for the last three drive kinds follow the distinct 5/3/4 permutation.
The six `InstalledDriveRecord` fields retain neutral slot numbers; no global
rename pretends these UI associations agree, and no runtime symptom is claimed.
The shared service/status target tables already use the repair permutation.
Twenty physical service targets exist, but no matching row-helper call for
repair slot 18 appears in this panel chain.

`FiveRowGlyphWordOffset` supplies packed WORD views only for the actually read
caption spans. The variable caption boundaries are semantic entry labels within
those views, not equal-size records or NUL strings. The independent four-entry
escape-state and encounter-state pointer tables lead to counted ten- and six-glyph
streams. Physical count four does not supply a universal bound for their mutable
selectors; those addresses are data pointers, never callback targets.

## Selection, allocation, countdown and completion are distinct state

`RepairPanelSelectionRecord` binds the seven existing WORDs at `$1CFCA..$1CFD8`:
displayed row count, active flag, selected index, selection-change flag, recall
ordinal, recall-request flag and assignment ordinal. BYTE-set/WORD-test fields
remain WORDs. Entry clears active and request fields, while the displayed count
is cleared and rebuilt during each redraw; the selected index is not described
as freshly initialized by every panel entry.

`gRepairPanelRowCountBaseline` at source `$4DB34` is the separate loaded/reset
baseline, incremented by the six ordinary empty-slot system-install branches.
The panel computes `selectedIndex - baseline + displayedCount`, adding one for
assignment/recall requests. This is not direct indexing into physical repair
storage. `DrawAndEditSystemRepairRow` compares the one-based displayed ordinal
with those requests, while D7 independently selects a fixed even offset in the
allocation/countdown arrays. The normal Y guard can omit later rows; no equality
between baseline, visible count and twenty physical targets is imposed.

The original ordering is intentionally explicit:

1. Assignment requires nonzero available droids, stores an ordinal, debits one
   available droid and calls `BuildSystemRepairCountdowns` **before** redraw.
2. On the matching displayed row, the row helper increments the allocation. That
   increment does not itself rebuild countdowns.
3. Recall marks a request only after its original signed check. On a matching
   row with a nonzero allocation, it decrements allocation, refunds availability
   and then calls `BuildSystemRepairCountdowns`.
4. Countdown construction dereferences the third address of each of the twenty
   status-binding records. Nonzero condition and allocation cause the original
   register-counted WORD right shift; otherwise condition is copied unchanged.
5. On a changed `counterIrq1000s` WORD, `SystemRepairServiceTail` visits twenty
   separate target/allocation/countdown slots. Both allocation and countdown
   must be nonzero. It applies its original signed comparisons and unsigned
   division, subtracts the computed condition decrement and decrements countdown.
6. Only countdown expiry clears the target, refunds the entire allocation and
   clears that allocation. `gRepairPanelRedrawRequestedWord` connects service or
   pending damage to the panel redraw; `gRepairServiceLastTickWord` records the
   shared tick comparison. No real-time unit or universal IRQ/alias preservation
   is inferred.

The status-binding addresses and service-target addresses initially agree but
remain different physical tables. Existing twenty-entry allocations/countdowns
and their adjacent zero-filled gaps are not enlarged. No assignment-order patch,
zero-divisor experiment, inferred complete repair guarantee or gameplay change
is made.

## Reset, save and load membership

The original reset loop copies 4,178 bytes to runtime `$4E2C6..$4F318`. Resource 1
loads 5,120 bytes at `$4E2C4..$4F6C4`; normal save writes 6,000 bytes at
`$4E2C4..$4FA34`. Membership follows exact ranges, not presumed persistence.

| Storage | Original member image | Reset template | Direct copies |
|---|---|---|---|
| Six drive grade/damage records | first grade 5; other grades/damage 0 | first grade 3; other grades/damage 0 | reset/load/save |
| Shield class | 5 | 1 | reset/load/save |
| Repair row baseline | 9 | 8 | reset/load/save |
| Twenty allocations / countdowns | several nonzero initial cells | all zero | reset/load/save |
| Repair selection WORDs | zero | outside template | outside all three |
| Refresh-only WORD | zero | outside template | outside all three |

The original-member cells are not substituted for reset defaults. Outside a direct
copy does not mean a persistence bug: panel entry, local flags and derived-state
writers have their own lifetimes. Save/load runtime behavior was not exercised.

## Explicit exclusions and remaining evidence

- The Drone caption caller consumes five of six stored glyph WORDs. Source
  `$1CC14..$1CC16` (the plural S) remains outside the new glyph binding.
- The fuel-tank caller consumes the first ten of twenty stored WORDs. The
  duplicate phrase at `$1CCF2..$1CD06` has no separately proved reader.
- The blank numeric-caption reader consumes five of six WORDs; `$1CBAA..$1CBAC`
  is left separate. These defined WORD tails are not called padding, reserved or
  newly understood merely because their values look familiar.
- `$1CD6C..$1CDB8` contains nineteen address-looking LONG cells after an initial
  WORD read. Retained native references reach that initial WORD, not the cells;
  no indexed-address expression proves their use. The following accepted clear
  routine begins at `$1CDB8`. No pointer/table/code closure is invented.
- The menu's cursor address after six drive rows, omitted UI row 18, neighboring
  raw service fields, existing repair-array tails and prior unreferenced
  `$32E42..$32E7A` display-like span remain distinct.
- Global old-grade/type bounds, all-zero-drive scan safety, runtime field/IRQ
  lifetimes, observed draw-bank/DMA order and player-visible consequences remain
  unproved. Boot/Music5 gaps, rank behavior and original assets are untouched.

This pass records coupled source contracts for maintenance and later focused
patch decisions, not byte coverage as reconstruction completion. All proposed
facts are collected on one resident revision before one compatible final apply.

The pinned preimage already calls the three caption tails (24 bytes total) and
the 76 address-looking cells recognized primitive data. Their reader/semantic
gaps are not falsely counted as newly unclassified code. Among the explicit
byte exclusions above, the post-drive WORD is two unclassified bytes and the
prior display-like span is 56 unclassified bytes. The neighboring Hull WORD is
a distinct recognized receiver. Row 18 is a missing UI relationship, not a byte
range. These distinctions come from the retained native partition, not another
analysis run.

The retained audit also joins each accepted A6 address load to its native data
reference and verifies the matching service target and status-binding state
address for all nineteen rows. The fuel-tank and cargo-hold condition WORDs
also feed the original phase-equality service arms (fuel debit or a first-nonzero
cargo scan). Their previously recorded local phase-counter result and unknown
intervening writers remain explicit; naming condition does not establish a
naturally observed leak. No additional source action or native run is needed
for this receiver check.

## Final publication evidence

[Machine-readable receipt](../validation/foft-drive-install-service.json).

| Main native measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 202 | 196 | -6 |
| Unclassified bytes | 4,211 | 4,149 | -62 |
| Supported record-layout bytes | 52,616 | 53,492 | +876 |
| Blocks with no recorded inbound | 16 | 16 | +0 |
| Generic labels | 1,390 | 1,340 | -50 |
| Resolved typed operands | 7,288 | 7,288 | +0 |
| Unresolved typed operands | 257 | 260 | +3 |

Thirty-four bindings cover 876 bytes, 302 records and 364 fields; most records
are single glyph-WORD cells, not newly decoded executable bodies. One separate
ASCII/NUL anchor covers 19 bytes. All 32,077 instructions and the exact accepted
code map are unchanged. Prior types/layouts, scalar grids, meaningful drive
heading names, aliases, numeric overrides, imported facts and journal prefixes
remain. All 37 assets and Boot/music sources are unchanged. One compatible apply
and one independent final gate establish deterministic regeneration, native/vasm
identity, four direct and one embedded placement, independent re-decode and
original-identical IPF reconstruction. Current catalog/schema/codec, caption-count
and immediate-collision checks pass. The 50-case record/initial-owner/pointer
fixture result is reused from the prior receipt after exact backend identity and
unchanged covered source/test paths were checked; it was not rerun. The two known
baseline failures were not rerun. Reports consume retained artifacts without a
report-only native run.

Comparison identity: comparable. Classification, richer record structure, runtime
reachability and release proof remain separate. No completion percentage or
universal selector/alias bound follows from these counts.

Collection took 1389.2s; checked apply 678.4s, including changed projection 538.4s and assembly 1.5s; independent final gate 595.5s. The timing receipt distinguishes overlapping read-only setup work and nested native CPU counters from wall time.

Three additional typed-access obligations remain indexed-dynamic: the encounter
and escape status pointer reads (source `$1C59A`/`$1C5B6`) and the old shield-grade
price read (`$33024`). The physical tables are now framed, but their mutable
selectors are not promoted to global bounds. Resolved operands remain 7,288;
unresolved operands rise 257 to 260. The 876 record-layout bytes include data
previously recognized as primitives; they are not equated with the 62-byte
reduction in unclassified payload.
