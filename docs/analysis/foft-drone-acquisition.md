# Drone acquisition and deployment prerequisites

This is an offline source reconstruction of the ordinary type-6 shop route.
It does not claim that a purchase, installation or deployment has run. The
preceding original-media trial stopped at failed prerequisites before any new
selection or fire input; its receipt and revision remain unchanged.

## Ordinary menu and selected-key handoff

The recognized GalNet trading entry tests docking mode bit 4 of the BYTE at
`$4E37C`. Its clear-bit path displays “Only available when docked”. The ordinary
market key-seven branch reaches Central Stores; its Weaponry Stores branch
reaches the recognized Drone screen at `$32ED8` through the key-seven branch
at `$323A6`. These are source branches, not an observed navigation transcript.

`ShowDronePurchaseMenu` displays `dronePurchaseMenu` through `DrawTextLines`.
The reader's exact list is six nonzero LONG targets and a terminating zero in
`$33BCA..$33BE6`: the common heading, Drone heading, three visible choices and
common return prompt. The zero is tested but not consumed. Existing display
prefixes, distinct target addresses and adjacent data are preserved.

The selected-key caller at `$32EEE..$32EF8` starts D7 at 3, puts `$32EFA` in
A6 and BSRs to the existing store-choice dispatcher. The complete recognized
dispatcher at `$3486E..$348AA` neither writes A6 nor calls another routine. Its
selected-key path clears the fixed key-event WORD, pops the four-byte BSR
return and JMPs through A6 at `$3489C`. This proves the ordinary source entry
at `$32EFA`; it does not seed D7, close the entire keyboard domain, prove IRQ
preservation or establish a live selection. Three displayed choices alone do
not prove a global index range, particularly with the original D7/DBF scan.

The read-only `foft_drone_acquisition_audit.py` checks these accepted native
operands and graph edges against the freshly hashed main member. It introduces
no decoder or execution path. Its retained native snapshot predates this edit;
every instruction is byte-checked against the pinned main member, while actual
classification uses fresh scoped inspection after the source-name edit. These
are separate evidence revisions, not a new runtime capture. Synthetic negative
cases cover changed counter,
load width/target/register, call, A6 clobber/update, ambiguous bulk transfer,
competing memory writer, stack-pop width/register, indirect register and edge.

## Checked source identity and classification

The old generated label had no source-global owner. The new reusable
`label.declare_source_global` action records `HandleDronePurchase` at the exact
inspected source point `$326FA`, separately from runtime aliases and code
classification. It accepts no range or register state. A fresh inspection then
offers the existing `row.seed.code` action with its instruction/data ownership,
revision, native decode and candidate-build checks unchanged. No raw rendering
callback is admitted by naming or classifying this ordinary shop entry.

## Recovered purchase, replacement and stock contract

The separate checked classification admits **82 instructions / 320 bytes** at
`$32EFA..$3303A` (source `$326FA..$3283A`). Native analysis starts with unknown
incoming registers; the source handoff establishes the entry, not a seeded
choice range. The original code and all branch ordering are preserved.

| Original operation | Proven contract and retained limit |
| --- | --- |
| Choice and price | D6 = 3 − D7; save that WORD at `$33086`, scale it by four and read a LONG from the price base `$3426C`. No global index domain is inferred. |
| Fee and debit | For the three displayed positive prices, add floor(price / 100), giving 2,020 / 5,050 / 15,150. The code uses a one-credit branch for values <= 100, saves the full debit and subtracts it from account +$34 before S/T selection. |
| Funds branch | BPL after subtraction proceeds; otherwise add the debit back, display the insufficient-funds message, wait and return to Weaponry. This records the original signed branch, not an extra affordability invariant. |
| Slot selection | S chooses the secondary WORD and its display destination; T chooses tertiary. If the opposite slot already equals 6, the shared allocation-error helper restores the saved debit and returns to Weaponry. |
| Existing selected slot | Negative means empty and increments the separate WORD `$4E334`. Otherwise follow the existing state and price pointer tables, read/clear state +2, subtract one for the price index and add the old base price shifted right once to credits. Neither the mutable old type nor that grade index is globally bounded by this body. |
| Installation | Write type 6 to the selected slot; write saved choice +1 to `$4E2EC`, clear `$4E2EE` and write **2** to `gSystemType6RemainingUnits` at `$4E2EA`. Keep the wider semantics of `$4E2EC` and `$4E2EE` open. |
| Display and return | Copy seven LONGs / 28 bytes from the selected static template `$33088` or `$330A4` to the separate secondary/tertiary display store; clear the key event and return to Weaponry. Copy width alone does not establish a new record shape or allocation owner. |

The opposite-slot check does not reject a selected slot that already contains
6. Thus the ordinary same-slot purchase/replacement path can reset stock to
two, conditional on its existing state/price-index premises. This is a
source-supported repurchase route, not an observed refill or a claim that any
particular live balance, grade or stock satisfies it. The separate active-state
guard at `$2DE5E` is not cleared by this initializer. Its charge/stock premise
is the WORD `$4E2EA`; it does not consult the separate Fusion charge. `$4E334` remains neutral;
it is not equated with the displayed free-hardpoint account field.

## Boundaries and next executable step

General Stores order kind 6 is the escape-pod order. It is a different selector
domain from equipment/system type 6 and does not establish a Drone refill.
Likewise Fusion charge is not a guard of the recognized type-6 deployment
initializer. The source reset template's 150-credit account is not evidence of
the current live balance or a funded and docked purchase state.

Before another natural deployment replay, reach the ordinary purchase path
with sufficient observed credits and docking state, then inspect the actual
installed system slot and nonzero type-6 stock after return. Only that state
can qualify normal selection/fire and the subsequent `$2DE5E` object +16 →
shared header → packed selection → `$E80E` call chain. The raw `$29B16` model
receiver, general mutable selector bounds and broader callback/IRQ lifetimes
remain separate obligations. No guest state is injected and the unchanged
empty-start trial is not repeated.

## Verification

At annotation revision `7647ec33a47186ad7eff1f4ab6267e824fd452a28f4ddadb1f2e7dc984f487ab`, the single final gate regenerates all
three independent members deterministically and reproduces main (489,472 bytes),
boot (4,000), Bank 5 (29,578) and main's shared Bank 9 slice (50,000) exactly.
Native and vasm are checked independently. All four direct and one embedded
placements are covered by actual assembled writes; 287 regenerated sectors
independently re-decode and the rebuilt template IPF is byte-identical to the
authenticated original. All 37 INCBINs, prior journal prefixes, shapes, layouts,
manual references, register seeds and other members remain unchanged. Fact
refresh separately materializes and derives the same checkpoint. No new runtime
proof is claimed from these source and media checks.

The broader interface/scoped suite passes 654 cases, the target handoff audit
passes 14 and publication/fact replay passes 34. The 21 new source-identity cases
are included in the broader count. The known
`test_native_array_keeps_independent_or_incompatible_scalar_footprints[partial]`
case is explicitly deselected, not reported as fixed. Historical alias/ORG and
missing-review-document baselines are not reclassified by this pass. New audit
and test files pass Ruff; the unrelated existing catalog C408 lint baseline is
unchanged. The actual edit uses the normal Restore entry point and exact
inspected contexts; comments pass the native metadata codec's 191-byte limit.

Measured native work is 9.4 + 7.2 minutes of inspection, 17.4 + 17.4 minutes of
accepted guarded edits and 7.6 minutes for the one final full-media gate.
There are no failed/resubmitted target edits. The broader tests take 3.1 minutes
and overlap development/validation; source analysis and framework development
were not separately timed. These are stage measurements, not exclusive totals.
