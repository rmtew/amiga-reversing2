# Current-system body overview: copied rows through glyph presentation

This pass follows the ordinary map caller into `ShowCurrentSystemBodyOverview`,
Main source `[$1E8EE,$1ECEC)` (1,022 already accepted executable bytes; runtime
addresses add `$800`). It binds the previously unclassified temporary/data
prefixes used by that routine. No new entrypoint, executable instruction,
manual pointer reference or original-game behavior is introduced.

The [verification receipt](../validation/foft-body-overview-records.json) pins
facts, inputs and outputs. Source/rebuild proof is separate from a runtime
witness; this pass needed no game run.

## One iteration and its distinct owners

The routine waits/presents and clears the view, suppresses view-turn input,
loads `galaxyMapTransformWords` into the shared orientation, applies literal
pitch/roll increments of five and saves the updated orientation back to the
map transform. It constructs the signed scale table, copies the current system's
body rows plus its reference row, transforms and sorts the copies, then projects
and draws one glyph per admitted row. The source placement records remain
separate from these mutable temporary rows and the ten-byte projection receiver.

After drawing, it regenerates shared system details for the **current system**,
draws the system/name/designation fields, and restores the saved interactive-map
orientation into the shared view words. This does not roll back the updated map
transform. It clears the rotation increments, rebuilds the scale table and draws
the established overlays. A counter adds three modulo 512; its only proved
direct consumers are this read and write, so it is not named as a rotation input.
A nonzero keyboard-state WORD at offset `$72` repeats the overview; exit clears
the suppression flag and returns to the map continuation. No physical-key name
or universal frame order is inferred.

## Bounded partial row format

`InitializeDestinationSystemState` writes one to `gSystemBodyReferenceRowCount`.
The normal body generator chooses 1..15 bodies (zero masked result becomes
three), then appends a reference row with zero XYZ and all eight mask WORDs
`$FFFF`. Under that fresh normal state the overview copies **2..16 rows**.
This is not a bound on all later aliases or IRQ writes. The lower bound matters:
the body-first sort predecrements its scan offset and is not a generic one-row
sort.

`SystemBodyOverviewRecord` is a distinct 32-byte temporary format:

| Offset | Width | Proven role |
|---|---:|---|
| `$00,$02,$04` | Three WORDs | XYZ, copied then overwritten by transformed XYZ |
| `$06..$0B` | Six bytes | Uncopied/untransformed gap in this path |
| `$0C..$12` | Four UWORDs | `spanAPlane0..3`, matching `BodyPatternMasks` |
| `$14..$1A` | Four UWORDs | `spanBPlane0..3`, matching `BodyPatternMasks` |
| `$1C..$1F` | Four bytes | Uncopied gap; the placement producer's random LONG is not inherited |

Copy and sort move exactly 22 bytes per row, never the ten gap bytes. The
sixteen-row prefix `[$1ED44,$1EF44)` is declared, with 352 defined field bytes
and 160 explicit gap bytes. The remaining 192 reserved bytes before `$1F004`
are unassigned; divisibility by 32 alone does not establish six further rows.
This does not resolve the separate 32/36-byte placement/display-view issue.

The sort selects the minimum **signed** Z from the remaining prefix and swaps
its XYZ/masks into the high/end slot, yielding descending Z order. It does not
permute the gaps or establish stable tie ordering. D2 enters as the final
transformed X and retains an index-shaped conditional update; a selected-body
meaning is not established here.

## Scale-table and projection contract

The existing `SignedHalfScaleBlock` stores basis arithmetic shifts 14..8 and
their negations. The table's X coefficient lane is m00/m01/m02; the Y lane is
m10/m11/m12, 84 bytes later; the Z lane is m20/m21/m22, another 84 bytes later.
For each input WORD, the reader selects the sign half, logically shifts its
magnitude eight and tests bits **1..7**. Both signs consume one 28-byte block.

For any signed WORD basis coefficient, the seven absolute weight bounds are
`2,4,8,16,32,64,128`. Ordinary magnitudes select at most the first six weights
(sum 126); `$8000` selects only the last (128). Exhaustively checking all 65,536
basis WORDs and all 65,536 coordinate WORDs confirms the per-input bound of
128. Three input contributions therefore fit in ±384 without WORD overflow.
Adding 750 gives **Z 366..1134**. The largest projection numerator magnitude is
98,304 and quotient magnitude at most 268, fitting the signed WORD receiver.

The numeric control can be repeated without media or another native run:

```python
weights = [max(abs(v >> s) for v in range(-32768, 32768))
           for s in range(14, 7, -1)]
limit = max(sum(weights[b - 1] for b in range(1, 8)
                if (((abs(v) & 0xffff) >> 8) & (1 << b)))
            for v in range(-32768, 32768))
assert weights == [2, 4, 8, 16, 32, 64, 128] and limit == 128
assert (750 - 3 * limit, 750 + 3 * limit) == (366, 1134)
```

These are local conditional bounds: the scale table must be freshly built and
intact, and copy/transform memory must retain the stated ownership. They do not
prove global IRQ/alias preservation or change the general projector's unchecked
depth contract. D0=0 makes this caller project exactly one ten-byte
`ProjectedVertexRecord`. The strict draw gate is `26<X<290` and `10<Y<110`;
source admission is not a claim of observed visibility.

## Glyph width and storage boundaries

Nonzero span-A plane WORDs set nibble bits 0..3. Nibbles other than 15 shift
right one and index the first eight glyph WORDs:
`8B,8B,8D,8D,87,87,00,89`. These 16 bytes are declared at
`[$1ECEC,$1ECFC)` using `WordValueCell`. The next two zero WORDs remain outside
that declaration; zero is a numeric glyph value, not a null pointer sentinel.

Nibble 15 selects `$8F`, except that a **WORD** comparison can select `$91`.
The preceding LONG load at row+`$14` contains span-B planes 0/1, but `CMP.W`
examines **plane 1 only** against `$FFFF`. It does not compare the whole LONG
to `$0000FFFF`. The original mask-15 template has low WORD zero and selects
`$8F`; the all-FFFF reference row selects `$91`. This source result is not an
assertion that every mutable row retains original template masks.

The counter is the single WORD `[$1ED00,$1ED02)`, also `WordValueCell`.
The next 66 bytes stay unassigned. Across the three bindings there are 25 records,
530 bytes of declared storage, 370 defined field bytes and 160 explicit gaps;
a further 262 trailing bytes remain unassigned. Storage extent, supported
fields and full semantic understanding are deliberately different quantities.

## Residuals and next source boundary

The ordinary producer/copy/transform/sort/project/glyph chain is now readable
through durable records, symbols and purpose comments. Global mutable counts,
late alias/IRQ writes, exact input timing and observed visibility are not proved.
No arbitrary zero-count probe or gameplay correction was made. The neighboring
system-detail and market lifecycles are already reconstructed; the remaining
placement/display stride discrepancy requires its own actual reader/owner
relationship, not reuse of this temporary row type. Unassigned tails remain
explicit candidates only when a new concrete reader supplies evidence.

## Publication counts

| Main measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 217 | 219 | +2 |
| Unclassified bytes | 12,914 | 12,384 | -530 |
| Supported record-layout bytes | 45,190 | 45,720 | +530 |
| Blocks with no recorded synchronous inbound | 12 | 12 | +0 |
| Generic labels | 1,418 | 1,395 | -23 |
| Resolved typed operands | 7,024 | 7,024 | +0 |
| Unresolved typed operands | 212 | 239 | +27 |

Exact preimage/final-gate artifacts supply the paired counts without a reporting-only
analysis. The retained report records comparability rather than assuming it.
Generic labels include ordinary generated branch/fallthrough labels; no-inbound
is not deadness. Record extent includes explicit gaps, not reviewed-code bytes.

The new row declaration exposes 27 additional unresolved typed-access obligations
(27 `indexed_dynamic`). Resolved operand count is unchanged.
These are explicit dynamic-index reader boundaries, not automatically
resolved field propagation or new executable failures. They remain in the native
report; no per-access override was used to hide them. The two extra unknown
intervals reflect the three isolated unassigned tails after splitting one span.
