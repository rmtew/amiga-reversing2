# Installed-system selection and display ownership

This pass follows the original Drone purchase through the live status-panel
streams, and connects the shared slot selector to the ordinary system update,
numeric status and icon receivers. It extends the
[inventory summary](foft-inventory-display-ownership.md) and
[Drone acquisition](foft-drone-acquisition.md); it does not repeat their runtime
observations or declare additional callback targets.

All offsets below are half-open Main source ranges; runtime addresses add `$800`.
The pinned input is the original 489,472-byte Main member, SHA-256
`85e2684b03badc7308e7eaa059b7c717441808798f55b4642e1d8b1895914c9b`.
The preimage facts revision is
`99406e14dee4133577dfdc7cebc7ce3532e0409964a7ed901ceef7c1d0b8a104`.

## Purchase, storage and panel consumers

`HandleDronePurchase` retains its selected choice in `gDronePurchaseIndex` before
quoting and debiting the account. The ordinary S/T branches select a secondary
or tertiary type WORD, display destination and static 28-byte template. An
opposite-slot type 6 is refused through the existing refund helper. The original
replacement path reads the previous state/price tables and credits half its
indexed base price; this pass does not invent bounds for those mutable indices.

Installation writes selected type 6, saved choice plus one to the installation
WORD, zero damage and two remaining units. Exactly seven LONG transfers copy the
selected template to its existing live destination. Stock, installation and
damage remain separate fields in the already accepted `InstalledSystemRecord`.
The existing dispatch polls four physical key WORDs against three physical Drone
prices; no valid-fourth-price or general choice-range claim is added.

| Source range | Role and evidence |
|---|---|
| `$32888..$328A4` | Secondary Drone display template; selected by the secondary installation branch and copied as seven LONGs. |
| `$328A4..$328C0` | Distinct tertiary template and destination. |
| `$4DB3A..$4DB56` | Existing secondary live owner, unchanged. Its second stream starts at `$4DB48`. |
| `$4DB56..$4DB72` | Existing tertiary live owner, unchanged. Its second stream starts at `$4DB64`. |
| `$3283A..$3283E`, `$32860..$32864` | Independent positioned-text XY prefixes used by the insufficient-funds and slot-choice calls. |
| `$3283E..$3285F`, `$32864..$32885` | Exact printable byte/NUL spans; following alignment bytes remain separate. |

Each Drone template contains two fourteen-byte streams. The new
`TwoGlyphTerminatedStream` has two glyph-index/X/Y WORD triples and a final zero
WORD. Four physical records cover the two templates. This is a bounded initial
layout, not a new allocation or lifetime assertion. `RunSystemStatusPanel` selects
the four live roots independently: secondary +0, secondary +14, tertiary +0 and
tertiary +14. Each loop tests a glyph WORD before reading its X/Y and terminates
at zero. A first-glyph clear therefore suppresses one stream without requiring
its remaining bytes to be cleared or changing the other stream.

Previously accepted heterogeneous live layouts and Gauss/Fusion/Missile/Sand
contracts are retained verbatim. In particular Sand's single-glyph stream uses
an earlier terminator and padding; it is not retyped as the new two-glyph shape.
The similar 56-byte tail at `$32E42..$32E7A` has no proved reader in this chain and
is not classified by resemblance. No copied payload is called immutable merely
because it starts in the original image.

## Shared selector and the distinct primary contracts

`gFlightModeFlagsWord` names the existing two-byte storage at source `$4DB7E`
(runtime `$4E37E`). On this big-endian target the BYTE accesses address its high
BYTE. Slot keys store 1, 2 or 4 in that BYTE; another input branch stores 8, leaving
none of the three low selection bits set. These stores replace other high-BYTE
flags, while BYTE bit operations preserve the low BYTE. Existing `CLR.W` reset
sites clear both bytes. The original initial WORD is `$0008`; this does not mean
that high-BYTE selection bit 3 is initially set.

The same BYTE also has flight-mode writers/readers: for example hyperspace sets
and clears bit 5, and movement tests bits 4/5 for its coarse-origin arm. Thus it
is not a dedicated weapon-selection BYTE, and its low BYTE is not renamed as
unused. No split or narrower ownership is introduced.

The consumers deliberately differ:

- `DispatchSelectedSystemActivation` tests bits 0/1/2 in priority order. The
  primary arm supplies fixed type 1, while secondary/tertiary load their stored
  type WORDs. Negative stored values return; there is no upper-bound check.
- `UpdateSystemStatusOrContactDisplay` uses the stored primary, secondary or
  tertiary type under the same selection priority; otherwise it follows its
  existing contact display path. `gPrimarySystemType` now identifies the first
  stored WORD explicitly.
- `UpdateInstalledShipSystems` calls every nonnegative stored type in primary,
  secondary, tertiary order, independent of selection. It neither suppresses
  duplicates nor checks an upper bound. Naming the already accepted type-1 body
  `UpdateLaserCharge` exposes its existing countdown reload `5-grade`, increment
  and cap at 100; it adds no callback admission or measured update frequency.

## Numeric status to icon output

`DrawSelectedSystemStatus` selects an existing state WORD at type*6 and an
existing eight-glyph numeric row at type*16. Its parallel output table uses
four-byte stride. Eight `SystemStatusOutputRecord` rows now frame the two
physical WORDs: `receiverAddressWord` at +0 and `iconSelector` at +2.

The receiver is loaded with **MOVEA.W**, which sign-extends its WORD into A0;
the prior `MOVEA.L #0,A0` does not change that rule. `DrawStatusIcon32x32` then adds
`$70000` and `gDrawBankByteOffset`, derives an asset cursor from the selector and
composites 32 rows across four planes. All eight initial receiver WORDs are
`$07E2`; selectors retain the exact sequence `2,1,7,6,$281,5,$282,8`. The field is
kept as a scalar WORD representation, not an ABS32 pointer or inferred target
closure. This physical table has eight rows, while the caller's mutable type
still has no proved global bound.

## Proof and remaining obligations

No instruction root, code extent, register premise or original game byte is
changed. The source records express observed widths, bounded initial extents,
independent stream roots and actual consumer arithmetic. Static source structure,
byte equivalence and historical runtime witnesses remain different evidence.
No new gameplay observation, update timing, visible result, universal valid type,
price index, writable alias lifetime or IRQ preservation is claimed.

Boot and Music5 candidates retain their prior missing-entry/reader boundaries.
The unreferenced similar template tail remains a specific Main data gap rather
than being called padding, reserved storage or executable code without evidence.
The rank scanner is untouched. No gameplay patch or viewer change is included.

## Final publication evidence

[Machine-readable receipt](../validation/foft-installed-slot-display.json).

| Main native measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 205 | 202 | -3 |
| Unclassified bytes | 4,273 | 4,211 | -62 |
| Supported record-layout bytes | 52,520 | 52,616 | +96 |
| Blocks with no recorded inbound | 16 | 16 | +0 |
| Generic labels | 1,400 | 1,390 | -10 |
| Resolved typed operands | 7,285 | 7,288 | +3 |
| Unresolved typed operands | 256 | 257 | +1 |

Five bindings cover 96 bytes, fourteen records and 48 fields; two byte/NUL
anchors cover 66 bytes. All 32,077 instructions and the exact accepted-code map
are unchanged. Prior types, layouts, scalar grids, aliases, numeric overrides,
imported facts and journal prefixes remain. All 37 assets and Boot/music sources
are unchanged. One compatible apply and one independent final gate establish
deterministic regeneration, native/vasm identity, four direct and one embedded
placement, independent re-decode and original-identical IPF reconstruction.
Twenty-six focused cases pass; the two unrelated baseline failures were not
rerun. The report consumes retained native artifacts, with no report-only build.

Comparison identity: comparable. Classification, richer record evidence,
runtime reachability and release proof remain separate. New layout bytes are
not a completion percentage or a universal selector/alias bound.

Collection took 312.7s; checked apply 581.1s, including changed projection 498.9s and assembly 1.7s; independent final gate 573.9s. The timing receipt distinguishes overlapping read-only setup work and nested native CPU counters from wall time.

The newly exposed unresolved typed operand is the fourth LONG read in the
installation copy (source `$32828`, cursor +12). It straddles the first stream
terminator and the next stream glyph WORD. The physical seven-LONG copy and
fourteen-byte stream contracts are both retained; no per-field interpretation
is forced across that boundary. Resolved operands rise by three, unresolved by
one. The 96 layout bytes include previously defined output WORDs, so they are
not equated with the 62-byte reduction in unclassified payload.
