# System attributes to standard-market generation and presentation

This connected pass follows the shared detail attributes into market reference
levels, stock, prices and the six ordinary commodity categories. The
[revision-bound receipt](../validation/foft-system-market-presentation.json)
records the final source and disk checks. It builds on the
[technology and panel-mask reconstruction](foft-system-detail-panel.md).
No gameplay change or new runtime observation is claimed.

The subsequent [state-lifecycle pass](foft-generated-state-lifecycle.md) closes
the category triple/sentinel binding deferred below and traces actual refresh,
view-return and copy boundaries. This document retains its checkpoint context.

## Attribute ownership and generation order

`GenerateStandardMarketState` starts at runtime `$2F99C` (Main source `$2F19C`).
It repeats the current-system index into both halves of D0, XORs the galaxy seed,
and calls `GenerateSystemDetailState`. A0 then points at the starport attribute
WORD, runtime `$1FD50`. Its consumers distinguish these exact offsets:

| A0 offset | Stored role | Market use |
|---|---|---|
| `$02` | diameter | first reference levels and food calculation |
| `$04` | atmosphere index | food deviation and tools exclusion |
| `$08` | population index | reference generation gates and factors |
| `$0C` | technology index | industrial/arms gates and factors |
| `$0E` | law level | wine factor and final lawless-arms adjustment |
| `$12` | panel-text mask | ordered reference modifications |

These are shared generated values. The selected-system detail screen can replace
them with a different system's attributes; the market reference vector is separate
storage. A stock/price refresh does not regenerate attributes or reference levels.
The preceding technology lookup consumes unscaled water, whereas the later panel
and scenery readers consume the scaled percentage. Selection zero can still
retain diameter; no new global freshness or range assertion is introduced.

Three market guards compare a WORD at **absolute address `$0000000E`**, with
immediates 5, 4 and 4. Their instruction source offsets are `$2F2A4`, `$2F2CE`
and `$2F2FE`. They are not the relative law field at A0+`$0E`. The new instruction
comment preserves this distinction; neither an invariant for low memory nor a
substitution of the relative field is justified.

## One commodity order, distinct stores

The ordinary category handlers and item text establish the following WORD order.
Their keyboard byte offset is `4 + 2*i`; selected storage offset is
`categoryBase + keyByteOffset - 4`. The category price-display lists independently
contain those same offsets, covering every slot exactly once.

| Category | Slots | Byte offsets | Exact item order |
|---|---:|---|---|
| Metals | 0–4 | `$00..$08` | Ferrous Metals, Alloys, Non Ferrous, Gold, Silver |
| Arms | 5–8 | `$0A..$10` | Small Arms, Heavy Weapons, Support Systems, Ammunition |
| Agricultural | 9–12 | `$12..$18` | Foodstuffs, Textiles, Grain, Tools |
| Manufactured | 13–16 | `$1A..$20` | Electrical Goods, Heavy Plant, Low Tech Goods, High Tech Goods |
| Luxury | 17–20 | `$22..$28` | Wines & Spirits, Gems, Jewelry, Furs |
| Drugs/Medicine | 21–23 | `$2A..$2E` | Drugs, Surgical Equipment, Transplant Organs |

This order is supported by the ordinary market's callers and record bytes, not
borrowed from the distinct GalNet conversation quantity suffix.

| Domain | Main source half-open range | Ownership |
|---|---|---|
| prices | `[$4DF28,$4DF58)` | existing 24 WORDs at `tradeAccountBase` |
| stock | `[$4DF62,$4DF92)` | 24 WORDs at `standardMarketStock` |
| reference levels | `[$4DF94,$4DFC4)` | 24 WORDs at `standardMarketReferenceLevels` |
| held quantities | `[$4DFC6,$4DFF6)` | existing 24 WORDs at `cargoQuantityStorage` |
| price parameters | `[$2F710,$2F770)` | existing 24 base-price/delta-scale WORD pairs |

The stock and reference owners now share `StandardCommodityWordVector`, a
48-byte record with 24 item-named WORD fields. The checked record-list declaration
preserves the entire prior scalar grid as provenance and emits each field at its
proved width. These are two new bindings and 96 supported record bytes.
The following WORDs remain outside the vectors; free cargo, credits, hardpoints
and the GalNet suffix keep their separate widths and ownership.

The price, held-quantity and parameter grids already contain independently named
scalars. The current fixed-record declaration rejects scalar-grid replacement;
the lossless record-list path accepts only unnamed, unbound uniform scalar grids.
Cheap catalog preflight caught this before a target transaction. Those named
grids remain intact. Their shared indexing is established here, but they are not
counted as newly bound records. No names or contracts were removed to fit a type.

## Reference generation, mask effects and price refresh

The generator writes all 24 reference WORDs before applying the mask. Names of
store continuations identify their actual commodity destinations. Word arithmetic
and random-call order are preserved, including the alloys factor's `ADDQ` before
`AND 7` (0..7), unlike its neighbours' `AND 7` before `ADDQ` (1..8).
Gems and jewelry receive the same initial result but retain distinct addresses;
the food-derived and electrical/heavy-plant calculations also retain distinct
storage and widths.

The stored mask is consumed in this order. The multipliers below abbreviate
repeated original **WORD** shifts, with wrapping; they are not unbounded integer
or economic guarantees.

| Bit / descriptor text | Reference effect |
|---|---|
| 0 civil war | arms 5–7 doubled; ammunition quadrupled |
| 1 interstellar war | arms 5–7 quadrupled; ammunition multiplied by eight |
| 2 economic crisis | add `RandomWordMaybe & 7` independently to all 24 WORDs |
| 3 military base | halve metals 0–4 and textiles; quarter tools; double wine and drugs/medicine |
| 4 pirate stronghold | double arms 5–7, wine, drugs and surgical equipment; quadruple ammunition; halve metals 0–2, tools and organs |
| 5 mining base | halve tools; quarter metals 0–4 |
| 6 restricted access | double all 24 |
| 7 water world | clear tools; double grain |
| 8 robot world | clear food, grain and wine; double metals 0–4 |
| 9 plagued | multiply drugs by eight, then double all 24 |
| 10 radioactive | multiply drugs by eight, then double all 24 |
| 15 prison planet | arithmetic-right-shift all 24 once |

There is no test of bits 11–14 in this consumer. That is not global unusedness.
The normal local detail producer leaves bit 15 clear, while this reader still
retains a bit-15 path for the shared mutable WORD. After the mask sequence, the
relative law-zero test quadruples the four arms reference WORDs.

Stock initialization writes `RandomWordMaybe & 63` to each of 24 WORDs.
`RecalculateStandardMarketPrices` consumes one reference WORD, one stock WORD
and two parameter WORDs per slot. It computes signed `WORD(ref-stock)` times
signed delta scale, uses SWAP/ROL to extract product bits 15..30, and adds the
base price with WORD wrapping. A signed nonpositive result becomes one.
`RefreshStandardMarketStock` changes eligible stock WORDs by -3..3 without a
clamp and tail-enters this price code using its existing saved-register frame.
The price tail restores that frame and waits for the IRQ-cleared flag; it is not
an independent JSR contract or a measured wall-clock period.

Reset order matters: market generation precedes the 4,178-byte template copy.
The direct copy includes **all four** 48-byte market/cargo vectors above and
replaces them with their zero-initialized template spans. Named default price and
stock anchors independently agree with the copy offsets. Later reset helpers are
separate effects; this does not assert the complete post-reset state.
`RunPanelInwardShift` is the other direct market-generation caller. Scenery setup
has its own current-system detail generation before kind-window selection.

## Bounded category display ownership

Six newly named bounded owners contain x/y/price-byte-offset WORD triples followed by a
zero-x WORD. `DrawMarketAccountValueRecords` consumes the first row, then tests
the next x. Each bounded initial list is nonempty, and every commodity offset is
below `$30`, so these rows use the WORD-price arm rather than the `$34` credit
LONG arm. The next text header is outside each owner.

| Main source range | Owner | Rows + sentinel |
|---|---|---:|
| `[$33D54,$33D74)` | `marketMetalsPriceDisplayRecords` | 5 + 1 WORD |
| `[$33DCC,$33DE6)` | `marketArmsPriceDisplayRecords` | 4 + 1 WORD |
| `[$33E38,$33E52)` | `marketAgriculturalPriceDisplayRecords` | 4 + 1 WORD |
| `[$33EC0,$33EDA)` | `marketManufacturedPriceDisplayRecords` | 4 + 1 WORD |
| `[$33F8E,$33FA8)` | `marketLuxuryPriceDisplayRecords` | 4 + 1 WORD |
| `[$33F2C,$33F40)` | `marketDrugsPriceDisplayRecords` | 3 + 1 WORD |

That is 24 six-byte rows plus six two-byte sentinels, 156 bytes total. The owners
supply exact source extents and purpose. Three lists retain their imported BYTE
packing, including a directive coalesced across the logical end into the next
header: a default WORD unit alone does not supersede those inherited facts. This
is not counted as a new explicit WORD or custom-record binding. A mixed
triple/sentinel binding needs newly accepted native context and is deferred,
not manufactured during the one compatible apply. Likewise the shared attribute
record needs a common owner before dependent record typing. Neither dependency
justified an intermediate projection in this pass.

This closes the static commodity identity and producer-to-price/UI relationship.
It does not prove arbitrary later selector bounds, exclusion of alias/IRQ writes,
visible display results, trade fairness or any proposed original-image patch.

## Paired native publication counts

| Main measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 218 | 218 | +0 |
| Unclassified bytes | 13,890 | 13,890 | +0 |
| Supported record-layout bytes | 44,054 | 44,150 | +96 |
| Blocks with no recorded synchronous inbound | 12 | 12 | +0 |
| Generic labels | 1,531 | 1,485 | -46 |

The same payload, native backend and metric definitions supply these counts.
All common framework source-manifest records are unchanged; four report/index
helpers were added since the preceding snapshot. The full-report history keeps
any resulting implementation-identity break instead of silently joining it.
Generic labels include ordinary generated branch/fallthrough labels, and
no-recorded-inbound does not mean dead. Names and owners do not create a
reviewed-source byte measure. Boot and Music5 deltas are reported separately
in the receipt. No extra analysis was run for this table.

The complete unclassified interval set is unchanged, not merely its byte total.
In particular, the 80 previously unclassified bytes inside the first three named
price-list owners remain native-unclassified. Bounded ownership and a proven
reader are recorded separately from explicit typed leaves; this publication
does not cash those names as classification progress. The shared stock/reference
record improves 96 already recognized bytes and adds 102 resolved native typed
operands, with the unresolved-operand count unchanged.
