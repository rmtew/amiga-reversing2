# Scenery kinds to generated height/style pages

This pass closes the previously unclassified `[$4B7F4,$4BB74)` Main source
region by following its accepted reader, `GenerateScenerySourcePage`, and ten
actual callers into the established scenery consumers. All source offsets below
are half-open; runtime addresses in this Main view add `$800`. The
[receipt](../validation/foft-scenery-source-pages.json) binds the exact preimage,
final source, native counts and independent media proof. No gameplay patch or
emulator run is part of this pass.

## Why this region, and what was already known

The preimage has one 896-byte unclassified range, with twenty-five accepted
source-row references and one parameter-table reader. This is neither an orphan
code guess nor an intentional opaque media asset. The enclosing 934-byte
routine, source `[$4B44E,$4B7F4)` / runtime `[$4BC4E,$4BFF4)`, was already
accepted code, but its phase labels and interleaved input data did not explain
its output contracts. No new instruction or routine entry is admitted here.

The type bindings also propagate to the actual consumer: both post-increment
reads in each of the twenty-five copy loops now carry the native height/style
field annotation, fifty operand annotations in total. These come from the shared
type machinery rather than hand-entered instruction comments.

Two checked declarations now create bounded owners with their initial flat
records in the final transaction. This reuses the existing owner and record
validators, journal actions and renderer, rather than paying for an owner-only
projection or inventing dependent catalog contexts. The
[generic composition](scoped-initial-record-array.md) has separate synthetic
coverage; it does not change the original game, code admission or media gate.

| Main source span | New record view | Physical extent |
|---|---|---|
| `[$4B7F4,$4BAF4)` | `SceneryHeightStyleSample`: WORD height +0, WORD style +2 | 12 rows ×16 samples ×4 bytes =768 |
| `[$4BAF4,$4BB74)` | `ScenerySourceKindParameters`: WORD heightMaskOrPattern +0, WORD styleParameter +2 | 32 rows ×4 bytes =128 |

There are 224 records and 448 WORD fields, not a new binary asset. Each of the
twelve source-row anchors remains distinct. Copy readers restart A1 at an
anchor for each repetition, consume exactly sixteen pairs and split each pair
between the destination height and style planes. The parameter array ends at
the next already accepted point/style builder entry. These are source-proven
physical bounds, not inferred pointer-looking integers or a global live selector
invariant. Imported facts and prior journal prefixes remain intact.

## Inputs, writable outputs and selector contract

D0 is a kind WORD. The generator uses `ASL.W #2` followed by `ADDA.W`; original
kinds 0..31 therefore select byte offsets 0..124 of the parameter array. Other
mutable values can wrap or address elsewhere: the declaration does not clamp
or prove every live input. D5 receives the first parameter WORD. Its sign selects
random height, flat height or fixed-copy mode. Only the nonnegative arms read
the second parameter into D4; the negative arm does not consume it as a style.
In particular, the original -26 values beside negative modes are **not** a
constant-style instruction for those modes.

The ten direct callers all reload a specific `sceneryHeightStylePage0..3` into
A0 and the matching `sceneryMarkerFlagPage0..3` into A2. Four calls belong to
initialization, and two each to row advance and the two column shifts. Existing
page owners bound A0 to 512 bytes: 128 height WORDs at +0 and 128 styles at +256.
A2 supplies a separate 256-byte marker page. No allocation or ownership transfer
between these distinct stores follows from their use together.

A filled arm advances A0 by 256 while writing the separate style plane through
+256; it does not advance A0 by 512. Every arm clears or writes 128 marker WORDs,
advancing A2 by 256. An unsupported negative arm leaves A0's height/style
contents and cursor untouched. The helper is not a general register-preserving
ABI. The RNG's established native summary preserves A0/A1/A2 and D3..D7 while
clobbering D0/D1; that matters to the loop counters and accumulators. It does
not exclude unrelated alias, stack or IRQ interference.

## Random and flat generation

Random-height mode executes eight rows of sixteen samples. Each row clears its
height accumulator. The first seven columns subtract masked randomness; the
remaining nine add it and clear a positive accumulator to zero. Each height is
stored before deriving its style. Style derivation divides the masked magnitude
by eight, repeatedly subtracts three until below eight, then forms
`(7-magnitude+styleParameter) &31`. A negative style parameter instead selects
its WORD negation. Preserve the random-call order and WORD arithmetic.
With the pinned positive masks 15,31,63,127, the row accumulator stays between
-889 and zero; this is conditional on those parameters and the normal local
loop, not a bound on arbitrary stored page contents.

Flat mode writes 128 zero heights. It obtains `RandomWordMaybe &7` even when a
negative style parameter replaces that result with its negation. For the
original table this yields styles 17..24 or constant 12, depending on the kind.
Removing that seemingly unused random call would change later state.

The marker-mode WORD, now `gScenerySourceMarkersEnabled`, is cleared each call;
original kinds 16..19 set its high BYTE. Tests read the WORD. Those four original
parameter rows all choose flat height. Their marker decision uses a separate
random value masked 31 and accepts 0..3. The random-height arm retains the same
conditional marker logic, but no pinned original positive-mask row enables it.
No measured probability, timing or natural visibility claim is made.

## Fixed copies, repeated tests and untouched pages

All negative modes first clear 64 LONGs in the marker page (256 bytes), then
compare the unchanged local D5. The original tests are **-1,-2,-3,-4,-5,-5,-5,-6**.
The two repeated -5 tests are preserved and named as repeated tests, not relabeled
as fictitious -6/-7 modes. Under unchanged D5, the first -5 match returns before
the later two; a value that missed it also misses them. This is a local control
result, not a global deadness assertion under arbitrary code/register mutation.

Rows below use physical row numbers 0..11. The typed renderer prefers
`sceneryHeightStyleRowSamples` for row 0 and its canonical fields
`sceneryHeightStyleRowSamples_height_16`, `_height_32`, ... `_height_176`
for rows 1..11 (sample index =16×row). The authored runtime row names remain in
metadata but do not replace these generated field anchors in the listing.
All twelve coordinates and their twenty-five references remain distinct.
Each sequence below has eight rows, copied as sixteen height/style pairs.

| Fixed mode/check | Original row sequence | Local selection |
|---|---|---|
| -1 | 0×8 | first matching -1 |
| -2 | 2×2,1,0×5 | filled page; falls through later comparisons before return |
| -3 | 3×3,4×3,3×2 | first matching -3 |
| -4 | 6,5×7 | first matching -4 |
| first -5 | 7×8 | returns before either repeated check |
| repeated -5 A | 7,8,9×4,8,7 | excluded by unchanged D5 and earlier -5 return |
| repeated -5 B | 7,10,11×4,10,7 | excluded by the same local condition |
| -6 | 7,8,11×4,8,7 | first matching -6 |

The original kind table maps kinds 30/31 to -7/-8. Neither has a matching copy
arm, so after clearing markers the generator returns without height/style
stores. The existing variant row 28 explicitly contains choices 28,29,30,31;
that supplies a source-level selection path, not a played route or a claim of
visible corruption. The negative second parameter remains unread in this path.

The final dispatch return is also reached by the already-filled -2 arm after
it misses the later comparisons. A stop at that return alone therefore does not
prove that a call omitted page writes; retain the selected mode and copy history.

This distinction matters at the window boundary. Row/column shifts copy old
pages before asking the generator to refill the exposed pages; they do not
blank those destination height/style stores first. An unsupported fixed mode
therefore retains that page's preceding height/style data while its markers are
cleared. Initialization likewise provides no universal prior-content guarantee.
The exact prior contents and visible result require a concrete transition
witness if they become relevant to a future patch decision. No comparison,
parameter or original copy behavior was changed here.

## Rejoining the existing draw path

`BuildSceneryPointAndStyleRows` reads the generated heights and styles through
its four page roots and window selectors. It stores X separately, computes Y
as `verticalOffset-height` with WORD arithmetic, and copies style from source
+256 into `sceneryFaceStyleRows`. This sign convention does not justify naming
an unproved world axis or object identity.

`DrawSceneryRowsAndConnectionMarker` patches fifteen quad style headers per
row and skips the sixteenth style, then invokes the existing face renderer.
The marker flags feed `BuildSceneryMarkerOffsets`, whose enabled non-edge
columns supply the established offset-marker consumer. Separate selector pages
and their object/callback descriptors keep their own layouts; the height/style
parameter table is not a callback table. The old twelve-byte producer/ten-byte
scanner and its runtime receipts are not reinterpreted by this pass.

## Remaining boundaries

The previously raw 896-byte family is now represented by its actual fields and
readers, and the generator's conditional fill/return contract is explicit.
There is no new executable classification. Mutable selector/table provenance,
late IRQ/alias preservation and whether kinds 30/31 produce an undesirable
visible transition remain distinct questions. A useful future witness would
record a normal exposed-page regeneration with kind 30 or 31, its prior 512-byte
height/style page, the marker clear and subsequent page consumer. Repeating an
unrelated scenery callback or forcing an indirect call would not answer it.

## Publication counts and identity boundary

| Main measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 218 | 217 | -1 |
| Unclassified bytes | 13,810 | 12,914 | -896 |
| Supported record-layout bytes | 44,294 | 45,190 | +896 |
| Blocks with no recorded synchronous inbound | 12 | 12 | +0 |
| Generic labels | 1,459 | 1,418 | -41 |
| Resolved typed operands | 6,974 | 7,024 | +50 |
| Unresolved typed operands | 212 | 212 | +0 |

The exact preimage and final gate supply these values without another native
run for reporting. Payload, native backend and metric definition sources are
unchanged; two authoring modules changed for initial owner/record composition.
The broad analysis-implementation fingerprint therefore changes, and the
static history retains a comparison break instead of claiming a continuous
qualified trend. Boot and Music5 count deltas remain separately recorded.
No-recorded-inbound is not deadness; generic labels include ordinary generated
branch/fallthrough labels. Naming the generator does not earn reviewed-code
bytes: it remains recognized code in the metric, while record-layout bytes
measure the supported data declarations.
