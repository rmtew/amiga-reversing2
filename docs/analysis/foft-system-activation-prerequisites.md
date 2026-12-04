# Selected-system activation and the next auxiliary model

Follow-up, 2026-12-04: this is the earlier prerequisite audit. The
[normal-stick comparison](../runtime/foft-drone-pitch-call-return.md) now records
an actual `$29B16` data read and return after the balance-staged purchase, and
checked Restore reconstructs that receiver as `DrawDroneModel`. The empty-start
negative result below remains valid for its original state; natural funding,
all callback bounds and hardware visibility remain separate questions.

This is a source-to-trigger check for `TryDeploySystemType6` (`$2DE5E`) and
its stored model address `$29B16`. The raw model remains unadmitted. The
previous ordinary object's face/edge reconstruction is complete and is not
repeated here.

## Ordinary request and registration chain

The input path at `$1588` skips the translation/fire subsection when mode bit 2
at `$4E37C` is set. Otherwise `$15AA/$15B0` reads `gJoy1InputBits` and tests bit
7: `$15B6` writes `$FFFF` to the activation request WORD at `$1BDE`, and `$15C0`
clears that WORD when the bit is zero. This is the cached normalized main-fire
input, not a proof about the current physical button or interrupt timing.
The ordinary flight loop tests the request at `$F6C`; a nonzero value calls
`DispatchSelectedSystemActivation` at `$F76`. Seven recognized activation
handler tails clear it. The accepted native operand inventory has **ten direct
WORD references: one read, two polling writes and seven handler clears**. It
excludes unrelated label substrings and does not close indirect, copy or
asynchronous writers.

The dispatcher tests bits 0, 1 and 2 of `$4E37E` in that priority order. Bit 0
uses fixed type 1, bit 1 uses `gSecondarySystemType`, and bit 2 uses
`gTertiarySystemType`. No selected bit or a negative stored WORD returns.
`ADD.W` twice, a PC-indexed LONG load and `JSR (A0)` at `$2D74E` perform the
original dispatch. There is **no explicit type <= 7 check**. The independently
bounded table at `$2D752..$2D772` contains eight entries, with type 6 at `$2DE5E`;
its physical extent does not prove the mutable selector domain or target closure.
Other bits of the shared selection byte keep their existing identities.

Type 6 requires zero active state at `$4E6A0` and nonzero remaining stock at
`$4E2EA`. Its successful initializer writes category 8 and LONG `$29B16` to
physical object-state +16; the separate recognized recreation writer at
`$2A0D4` is conditional on active state and the held-key path. An ordinary
approach alone is not evidence of deployment. State +16 is separately copied
into packed view +6 and reloaded for model-minus-six orientation writes; those
roles remain distinct.

## One bounded original-media trial: failed prerequisites

The retained recipe reproduces the established English/Space/Backspace prefix,
then samples the main-frame entry at `$AA0`. Three source-handoff values were
explicit **hypotheses**, guarded before any new selection/fire input: stock 0,
secondary/tertiary 0/5, and Fusion charge 100. These are not asserted new-game
defaults. At frame 2493 / CCK 177187225 / 49.9555879 emulated seconds the actual
capture has stock 0, inactive type-6 state, secondary 0, tertiary -1, Fusion
charge 0, zero selection flags, zero request and zero Fusion tracker.
The last two hypothesis guards fail. The phase remains `not_hit` with
`capture_expectation_mismatch`, even though the canonical `$AA0` breakpoint
and its fresh 16-byte payload match were reached. The runner is `incomplete`.

Only the three ordinary key press/release pairs were applied. **No F4 selection
or fire input ran**, and no deployment, Fusion launch, callback entry, return,
or raw-code admission is claimed. The full pinned boot/main handoffs and
unchanged original ROM/media/runtime identities qualify the normal prefix.
The target-specific negative receipt recomputes every failed byte guard and
rejects a forged success, changed mapping, wrong widths or later fire input.
It does not weaken the shared successful-record qualifier or convert this
failed phase into an accepted record sample. Raw captures and inputs remain
private; the checked-in receipt contains scalar observations and identities.

The guarded Fusion branch was only a possible nearby fallback, not an executed
shot. Its source-hand-off charge/slot assumptions were disproved before input.
Do not rerun that branch as if a matching installation were established.

## Source reconstruction and retained boundary

Normal scoped Restore names the shared WORD `gSelectedSystemActivationRequest`
and annotates its polling gate, flight-loop test, prioritized dispatch and
bounded registration. Existing WORD bytes and all previous journals are
retained; the name propagates to all ten references. No code seed, new target,
stock/state injection, per-cell pointer override or new asset is introduced.

The table already has eight LONG scalar cells and a verified Plasma reference
at +8. The existing pointer-table declaration is expressly for data targets;
using it for a code dispatch table would misstate that contract. The checked
record-list path rejects annotated scalar cells rather than discarding their
reference/provenance. This pass preserves that reference and the table's
existing layout. A future neutral address-bearing table refinement must retain
per-cell overrides and separately distinguish symbolic rendering from code
admission and selector closure. No speculative eight-slot manual workaround is
added.

## Next executable step

The [Drone acquisition reconstruction](foft-drone-acquisition.md) now closes
the ordinary Stores menu → selected-key dispatcher → `$32EFA` purchase route.
It recovers the fee/debit/refund and S/T replacement logic and the stock-two
initializer without a live purchase. The next runtime prerequisite is an
actually funded, docked ordinary purchase followed by observed type-6
installation, nonzero stock and inactive state. Only then should normal
activation follow `$2DE5E` → state +16 → header writes → packed selection →
the original `$E80E` JSR. `$29B16` remains raw; no deployment is inferred from
reconstructing the shop, and the unchanged empty-start trial is not repeated.

## Verification

At source revision `3408a2998508e20b706d9656831e900788d8289a3aba5342b1991b7732acf30c`, the single final gate
reproduces the main (489,472-byte), boot (4,000-byte), Bank 5 (29,578-byte) and
shared Bank 9 (50,000-byte) outputs exactly. All three independent owners
regenerate deterministically and pass native/vasm assembly. All four direct and
one embedded placements are covered by assembled writes; 287 regenerated
sectors independently re-decode and the rebuilt template IPF is byte-identical
to the authenticated original. All 37 assets, earlier journal prefixes, existing
record layouts, manual references, boot and Bank 5 journals remain unchanged.
The fact refresh independently materializes and derives this checkpoint.

The focused runtime/record tests pass 112 cases; publication/fact replay tests
pass 34 (146 total). Ruff checks pass. This target-only pass does not rerun the
broader suite or the known scalar-footprint `[partial]`, historical alias/ORG,
or missing-review-document baselines. No shared analysis or admission rule was
changed. The normal export `build.py` entry also reproduces all three FoFT outputs using
the established minimal include normalization. No raw capture or media is a
tracked artifact.

The runtime observation is pinned to
member revision `cac7966e8ee8a8a8ceec4d15278798828c017838c7789da5c7485b60a97ff822`;
source annotations made afterward do not rewrite its revision or turn the
original-input replay into source-built-media runtime evidence.
