# Shared system attributes and market-state lifecycle

This pass joins the detail generator, its map/encounter/scenery readers and the
ordinary market to their actual refresh, reset and save/load boundaries. The
[receipt](../validation/foft-generated-state-lifecycle.json) pins the final facts,
source, metrics and independent whole-media proof. It extends the
[commodity/presentation pass](foft-system-market-presentation.md); its earlier
layout deferrals are historical, not the current state below.

## Shared detail storage, caller-owned identity

`systemDetailAttributeWords` owns Main source `[$1F550,$1F564)`, runtime
`[$1FD50,$1FD64)`. Ten existing WORD names survive: starport, diameter,
atmosphere, water, population, government, technology, law, selected-body
countdown and panel mask. The two preceding flags, body count and seed rows
remain distinct stores. This is a common bounded WORD owner, not a newly bound
custom record. Record binding requires a fresh accepted owner context; the
single final transaction does not invent that dependent context.

Twenty-three generator continuations now identify the actual stores, clamps and
phase transitions from body seed generation through atmosphere, water,
population, government, law and technology preparation. They are existing code
continuations, not new routine roots. The current-system overview also has a
purpose name. Signed guards, random sequence and WORD arithmetic are unchanged.

The selector is now `gSystemDetailSelectedBodyCountdown`: the producer stores
0..bodyCount, while the reader subtracts one and compares against a descending
DBF counter. It is not an ascending row ordinal. Zero matches no body and skips
the diameter store. Accordingly, recomputing details is not by itself a proof
of fresh diameter for that caller. Technology consumes the intermediate water
index before the later percentage conversion; panel/scenery readers see that
later representation. No global bounds or immutable attributes are asserted.

The pinned native call inventory has eight direct detail-generator calls:
map preparation/selection, selected detail, current-system overview, encounter
setup, market generation and two Hartley control-view sites. Ordinary callers
construct the random seed from their selected or current index repeated in both
halves of D0, XORed with the galaxy seed. That common convention does not make
their system identities or selected-body values interchangeable.

## Transition order matters

| Entry/transition | Source-supported order and effect |
|---|---|
| Destination initialization | Unless mode byte bit 4 skips it, encounter/detail setup runs **before** destination is committed to current. It therefore uses the incoming current index. Destination/coordinates and body placement are then rebuilt separately. |
| Reset | Generate market first; copy 4,178 template bytes; rebuild catalogue and destination state; explicitly initialize encounter after destination commitment. The last call regenerates detail attributes for the new current index, not market vectors. |
| Successful load | Load the resource, rebuild catalogue, restore loaded current as destination, then initialize destination. Loaded mode bit 4 controls the conditional encounter/detail call. The failure path does not perform that success-only rebuild. |
| Map/detail close | Orientation restoration does not restore this shared attribute block. With mode bit 4 set, map close requests bit 5; the later ordinary inward-panel path calls market generation using current index/galaxy seed. |
| Save/load image return | With bit 4 set, call `CopyPanelImageToBothBanks` directly. That copier clears bit 5 and does **not** call market generation. This is distinct from the inward-panel transition. |
| Hartley/scenery entry | The non-landing-selected arm generates current details before kind-window initialization; that selector reads water, atmosphere, diameter and population. A later common detail generation is separate. No new scenery callback/stride ownership follows. |

Thus a map excursion can overwrite shared attributes and subsequently request a
market regeneration; an image restoration need not do the latter. Neither a
camera restore nor inclusion in a direct copy proves indefinite preservation
against all later helpers, aliases or IRQ writes. The reset copy stops before the next template LONG of `$FFFFFFFF`.
The pre-copy generator is not
classified as dead: its attribute writes lie outside the template copy, and
zero selection can retain prior diameter through later generation too.

## Exact direct-copy domains

All ranges below are half-open **Main source offsets**. Runtime addresses in this
static view add `$800`. Reset destination is `[$4DAC6,$4EB18)` (4,178 bytes);
save covers `[$4DAC4,$4F234)` (6,000); resource-1 load writes
`[$4DAC4,$4EEC4)` (5,120). Its descriptor independently specifies destination
runtime `$4E2C4`, track 1, offset 0, length 5,120.

| Store | Main source range | Reset/save/load direct inclusion |
|---|---|---|
| Shared detail WORDs | `[$1F550,$1F564)` | outside all three |
| Standard prices | `[$4DF28,$4DF58)` | inside all three; reset template zero |
| Standard stock | `[$4DF62,$4DF92)` | inside all three; reset template zero |
| Standard references | `[$4DF94,$4DFC4)` | inside all three; reset template zero |
| Standard held quantities | `[$4DFC6,$4DFF6)` | inside all three; reset template zero |
| Separate service-scan tail | `[$4DFF6,$4DFF8)` | inside all three; reset template zero |
| Market refresh countdown | `[$2F7BC,$2F7BE)` | outside all three |
| Drive-service phase | `[$2E892,$2E894)` | outside all three |

Current/destination indices, galaxy seed and mode byte are inside these copies.
Current coordinate BYTEs, current/detail body counts and the 15 six-byte body
seed capacity are outside. Destination setup rewrites an active body-placement
prefix with a 32-byte producer stride plus its final reference row; the normal
1..15 count gives a maximum 512-byte write envelope from source `$F01C`.
This is a store envelope, not an allocation/lifetime declaration or a claim that
the separate 36-byte reader is equivalent. Rebuilding a catalogue from loaded
seed is also distinct from merely retaining its copied bytes.

## Polling countdown and transaction boundary

The exact native inventory contains fourteen direct `TickStandardMarketStock`
sites in GalNet and market/category/item polling, none in the quantity editor or
transaction-pricing path. Refresh reloads the countdown to 40. With no competing
writes, the next refresh occurs on decrement 41, not after forty frames.
Generation leaves the countdown alone. It lies outside all three copy spans.

Periodic stock updates can produce negative WORDs. The display renders negative
stock as zero, whereas the initial buy prompt rejects exact zero. A negative
stored value can therefore reach the prompt. After input, the code re-reads stock;
the following signed comparison rejects an ordinary nonnegative requested
quantity when stock is negative, before pricing/debit. This is an exact control
flow distinction, not a demonstrated player-visible exploit, arbitrary-input
claim or patch proposal. No runtime run was needed to establish these predicates.

## Six category record prefixes, six separate terminators

The existing checked fixed-record declaration now binds all 24 six-byte rows to
`MarketValueDisplayRecord`: WORD `x` at +0, `y` at +2 and
`accountByteOffset` at +4. `DrawMarketAccountValueRecords` consumes those fields,
then tests the next x WORD before reading more. Independently identified item
selection agrees with every offset; all are below `$30`, selecting standard
price WORDs rather than the separate `$34` credit LONG arm.

| Category | Exact owner span | Records | Record prefix ends / zero-x begins |
|---|---|---:|---|
| Metals | `[$33D54,$33D74)` | 5 | `$33D72` |
| Arms | `[$33DCC,$33DE6)` | 4 | `$33DE4` |
| Agricultural | `[$33E38,$33E52)` | 4 | `$33E50` |
| Manufactured | `[$33EC0,$33EDA)` | 4 | `$33ED8` |
| Luxury | `[$33F8E,$33FA8)` | 4 | `$33FA6` |
| Drugs | `[$33F2C,$33F40)` | 3 | `$33F3E` |

The prefixes contribute 144 supported record-layout bytes and 72 WORD fields;
the six named zero-x suffixes are only two bytes each. They are not phantom
six-byte records or null pointers. Imported facts and the following text
prefixes remain present. Protected named price/cargo/parameter scalar grids are
retained; no per-cell workaround or duplicate reference list is added.

## Conditional service scan reaches a distinct tail

`DriveServiceScanCargoAndTailWord` begins with local D7=24, tests a WORD,
advances by two and uses DBF. At most 25 cells are probed. The first nonzero
cell goes to `DriveServiceDecrementSelectedScanWord`, a WORD decrement.
The 25th cell is `gCargoServiceScanTailWord`, cargo+$30; the separate 16-WORD
GalNet suffix starts at +$32. The normal inventory still has three pages of
eight standard slots: this does not establish a 25th commodity.

The original and reset-template tail are zero. The scan is conditional on an
earlier phase equality. The uninterrupted increment/AND-31/clear-positive prefix
leaves the phase WORD zero; the guard shifts the installed WORD right by three,
rejects zero, then compares to that phase. Those local values do not establish
a successful scan. Later aliases/IRQ writes remain a distinct proof boundary,
not grounds for declaring the code globally dead. No natural visit to the tail
or effect on a particular cargo item was observed.
Naming this existing WORD does not expand the cargo vector or prove reuse.

## Boundaries for future patch work

This closes the direct state/copy/order contracts and category layout requested
by the prior pass. The new common attribute owner enables a later checked record
binding if useful; it is not necessary to invent one to describe this lifecycle.
What remains is caller-specific diameter freshness for selector zero, actual
mode/transition reachability and later alias/IRQ preservation, not missing copy
arithmetic. A natural transition witness is warranted only if one of those
questions changes a concrete patch decision. The market debit-before-capacity
and GalNet strict-funds candidates remain separately unpatched and unverified as
gameplay fixes. Scenery callback, stride and live DMA questions remain in their
existing evidence records; this pass does not reopen them.

## Paired publication counts

| Main measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 218 | 218 | +0 |
| Unclassified bytes | 13,890 | 13,810 | -80 |
| Supported record-layout bytes | 44,150 | 44,294 | +144 |
| Blocks with no recorded synchronous inbound | 12 | 12 | +0 |
| Generic labels | 1,485 | 1,459 | -26 |
| Resolved typed operands | 6,974 | 6,974 | +0 |
| Unresolved typed operands | 212 | 212 | +0 |

These counts reuse exact preimage and final native artifacts from the required
source gate; no tally-only analysis was run. The report retains strict analyzer/
metric identity breaks instead of silently joining incompatible history. Generic
labels include ordinary generated branch/fallthrough labels. No-recorded-inbound
does not mean dead, and names do not create a reviewed-byte measure. Boot and
Music5 counts and identity comparisons are in the receipt.
