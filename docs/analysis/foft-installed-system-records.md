# Installed-system state to damage, repair and status display

This source slice joins the effect/contact damage producers to the common
condition update, the installed-system records and the ordinary repair/HUD
consumers. It uses the canonical `main` member and the existing scoped Restore
record and ABS32 data-table operations. It does not admit the still-raw Fusion
or type-4 model receivers.

## Physical record view

The eight entries in the already typed `installedSystemStatePointers` address
six-byte rows at runtime `$4E2C6 + 6*n`, `n=0..7`. Independently, eight repair
branches test the WORD at row+2 and pass row+4 to
`DrawAndEditSystemRepairRow`; the first eight `systemStatusBindings` and
`systemRepairTargets` address those same +4 WORDs. These separate readers
establish the shared record framing and its 48-byte physical extent, source
`$4DAC6..$4DAF6` (end exclusive).

| Field | Offset/width | Source contract |
| --- | --- | --- |
| `valueWord` | +0 / WORD | Known rows use counters or charge; retain differing units and leave other values uninterpreted |
| `installationWord` | +2 / WORD | Repair-row eligibility; named systems retain model/grade/refill meanings |
| `damageWord` | +4 / WORD | Known purchase/damage paths; all eight rows have repair/status targets |

The record view is `InstalledSystemRecord[8]`, not a new allocation or exclusive
storage owner. `liveGameState` remains the reset-copy base and the first row's
existing value label. Missile, laser, Plasma, Gauss, type-4, Fusion and Drone
names retain their evidence and distinct addresses. The eighth row remains
system 7; no gameplay identity is guessed. Selected-slot WORDs begin at runtime
`$4E2F6`, outside these records; the six four-byte drive records start at
`$4E2FC` and retain their separate type and owner.

## Damage and display chain

`UpdateViewStateAndDrawOverlays` (unless orientation mode skips its state
section) and the ordinary Hartley draw iteration call
`UpdateShipConditionAndPendingDamage`. That helper updates drive/service state,
doubles a nonzero pending damage WORD, calls `ApplyRandomSystemDamage`, then
clears the pending WORD. Existing object/scenery/collision producers remain
unchanged.

The random damage helper has three distinct target paths: direct damage WORD,
first installed drive (separate marker), and the selected-system lookup. The
latter reads one of four selected-slot pointers, rejects a negative WORD, doubles
it twice with WORD arithmetic, reads a LONG from `installedDamageRecordPointers`,
then adds four to address the damage WORD. Its initial seven physical LONGs,
source `$2E752..$2E76E`, target the first seven records. They are declared as one
ABS32 data-pointer table, so native mapping supplies symbolic target names.
The independently referenced LONG marker at `$2E76E` stays separate and numeric.
This is a bounded physical prefix, **not** proof that the mutable index is 0..6,
that the table is constant RAM, or that every possible target is closed.

The repair panel consumes each installed row's +4 WORD through the existing
five-row numeric glyph helper. The separate service table/countdowns update
those words; status bindings route them through `DrawSystemStatusDescriptor`
into the already restored glyph/panel drawing. Physical tables remain distinct
even where their initial addresses agree. This establishes static field links,
not live draw-bank identity, interrupt preservation, visible output or timing.

## Presentation continuity and verification

The first record declaration passed byte checks but replaced thirteen useful
runtime globals with generic record names in the listing. Review caught that
regression before publication or a disk gate. The reusable, versioned scalar-name
contract now preserves a name only through an independently sized original
scalar and a unique complete static mapping in both directions. A normal
same-shape declaration upgraded this view; original binding identity, provenance,
labels and historical projections remain. No per-field address override or
hand-edited listing was used. The eighth identity and missing selector bound stay
explicit.

Seven scoped actions produced revision
`95752bc29a1354d99c025aafde7d2237ade6f43c8851aa27dfe1ff319ccb761e`:
two bounded owners, the record and pointer declarations, two existing-comment
corrections and the presentation upgrade. They add one shared type, 24 field
instances and seven automatically symbolic pointers while preserving all
thirteen established value/installation names, prior types/layouts, import,
journal prefixes, other members and 37 INCBINs.

The final independent gate regenerates deterministically, checks native and vasm
member bytes, rebuilds all four direct plus one embedded placement, and
independently re-decodes 287 regenerated sectors. The rebuilt IPF equals the
authenticated original. It ran once, after source review; earlier member-only
receipts made no disk claim. The final framework suite passes 254 tests and the
unchanged native backend passes 854 unit cases. Historical scalar-footprint
`[partial]` and alias/ORG baselines are separate, unchanged and not rerun.
No game/emulator execution, original behavior change, media publication or new
binary asset occurred.

The [filtered receipt](../validation/foft-installed-system-records.json) records
exact spans, hashes, scope and command timings. Native operation walls total
3,410 seconds, including the observed 533-second repeated published-owner
inspection. The final independent gate took 558 seconds. The source/name
regression investigation and normal declaration upgrade are retained explicitly;
no failed target mutation or repeated full-media gate is hidden in those timings.
The [profiling follow-up](native-analysis-stage-profile.md) separates measured
work from an unimplemented reuse design. The already verified ordinary comment
fast path remains in the Copperline skill; these type actions correctly used the
full path.

The raw Fusion `$29D3C` and type-4 `$29DF8` receivers still require supported entry
evidence. This state/display record view supplies neither callback admission nor
a current-value, selector-domain or IRQ lifetime proof.
