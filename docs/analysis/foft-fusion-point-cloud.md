# Fusion point-cloud receiver

Fusion and Sand Dispenser have separate activation and rendering identities:

| Contract | Fusion | Sand Dispenser |
| --- | --- | --- |
| Activation slot | 5 → `$2DD8A`, `TryLaunchFusionProjectile` | 4 → `$2DCD8` |
| Successful-launch guard | Inactive tracker; charge exactly 100 | Inactive tracker; nonzero stock |
| Launch debit | Clear charge | Decrement stock |
| Model stored in state +16 | `$29D3C` | `$29DF8` |
| Current evidence | Own source-backed entry and funding-only launch/call/return witness | Separate sampled call/read/return after normal pitch in the funding-only fork |

The [Sand Dispenser observation](../runtime/foft-type4-pitch-call-return.md)
does not prove a Fusion launch, row count, selected callback or execution.
No emulator run or old test replay was required for this static reconstruction.

## Fusion's own source provenance

The pinned member's eight-LONG `systemActivationEntries` table at source
`$2CF52` contains `$2DD8A` at slot 5. That is the already-recognized Fusion
handler. Its successful path arms lifetime 200, sets the tracker's active high
BYTE, clears charge and requests sound 14. It then captures the mutable count,
constructs the twenty-byte state row and stores `$29D3C` at runtime `$2DE00`
(source `$2D600`).

The known model-field consumer copies state +16 to packed view +6. The near draw
arm loads that field and uses `JSR (A1)`. For valid row routing, this establishes
the intended control role of the literal model address. It does not prove the
actual count, an in-range row on every launch, live reachability or the complete
indirect-target set.

Normal scoped Restore first named the existing anonymous data-row boundary,
then separately inspected its source label and classified the reviewed entry
with unknown incoming registers. No register value, forced range or authored
indirect edge was supplied. Native analysis discovered
`DrawFusionPointCloud`: **45 instructions / 176 bytes**, source
`$2953C..$295EC` (runtime `$29D3C..$29DEC`), ending at its own RTS.

## Recovered rendering contract

The receiver copies shared XYZ WORDs into the existing projection row zero and
passes D0=0 to `ProjectViewCoordinateRecords`. Existing x/y/z and screenX/screenY
fields render automatically through `ProjectedVertexRecord`; no operand
references, data type or allocation are added.

The depth/spread calculation preserves the original unsigned division of LONG
`$8000`, signed low-WORD compare against 5, substitution and logical halving.
The receiver supplies no independent zero-depth or competing-writer guarantee.

The DBF loop starts at 50, giving 51 point attempts on ordinary completion.
**Inside each visit**, it calls the existing random helper, masks the result
with 15 and writes its BYTE to `gClippedPointColorWord`. Another random call
supplies the masked/reduced radius term, and a third selects one of 512 angular
WORD entries from the existing sine/cosine tables. Signed high-WORD products
are added to the projected center before calling the clipped colored-point
helper. Source review checks the color sequence lies inside the DBF back edge.

That per-point color selection is a real source difference from Sand Dispenser's
fixed pending color BYTE 15. It establishes no uniform color distribution or
RGB value. Color zero is still passed to the point helper; it is not a loop
terminator or a transparency declaration.

The existing clip wrapper accepts X=27..294 and Y=16..127, then copies the pending
first/high BYTE to the active color and reaches the four-plane clear/set kernel.
The retained WORD's low BYTE is untouched. Fifty-one attempts do not imply
fifty-one accepted stores or visible output. The direct random and point paths
preserve D5–D7; ordinary return and interrupt/stack integrity remain premises.

Fusion's launch header at `$29D30..$29D36` and generic entry-minus-six header at
`$29D36..$29D3C` remain distinct. This body reads shared XYZ rather than either
header. The six bytes following its RTS, before the Sand Dispenser header, remain
uninterpreted data. No neighboring ownership or lifetime is inferred.

## Verification and remaining evidence

The [receipt](../validation/foft-fusion-receiver-restoration.json) records four
normal scoped actions, the independent source/data provenance and exact gates.
All 31,334 previous instruction texts outside this body agree after entry-name
normalization. Prior journals, imported facts, types, layouts, register seeds,
other members and all 37 INCBINs are preserved.

The changed artifact passes independent deterministic regeneration, native and
vasm identity, all five placements, independent re-decode and an original-identical
template-backed IPF rebuild. Music-9 stays a shared main-owner slice. Only changed
source is exported; original media, traces and states remain private.

The remaining live Fusion question is precise: observe a successful charged
launch's actual count and row, then carry its model through view copy/reload to
the actual call and return. The source entry classification does not discharge
that question, broader writable-target/IRQ alias bounds or visible rendering.

## Subsequent live qualification

The [Fusion-specific experiment](../runtime/foft-fusion-launch-call-return.md)
now observes its own price/fee, type-5 installation, charged launch, count-five
row, `$29D3C` view copy/reload, actual 128-byte-qualified receiver entry and
ordinary return. Funding alone is staged 150→4,040; no object or callback is
injected. This supersedes the historical unobserved status above only for the
sampled chain. It does not change source bytes, establish natural funding,
visible output or general callback/IRQ lifetime bounds.

The [subsequent tracker pass](../runtime/foft-fusion-tracker-lifecycle.md) now
links this launch to the first ordinary update and bounds the two removal paths.
It observes no active-word CPU write in 600 frames and leaves the actual removal
transition explicitly open; source-only lifetime 200 is not 200 frames.

The [later normal expiry replay](../runtime/foft-fusion-natural-expiry.md) now
observes the 201st qualifying decrement and the saved-row marker write, followed
by the inactive ordinary return. It adds no timer staging and does not qualify
the separate proximity path or later physical row reuse.

The [marked-row storage pass](foft-fusion-storage-ownership.md) now distinguishes
view rejection and motion suppression from state compaction or free-list reuse.
The next append is count-indexed; actual post-expiry overwrite remains outside
the retained runtime evidence. Only three existing source comments change.

The [separate proximity control pass](foft-fusion-proximity-source.md) restores
the branch/receiver chain without treating expiry as a hit witness. Its fixed
first-state and indexed action/bookkeeping effects remain source-conditional.
