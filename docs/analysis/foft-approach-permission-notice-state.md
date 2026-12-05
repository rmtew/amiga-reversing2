# Docking-computer permission, flight notices and panel gates

This pass connects recognized object/view producers, input and weapon state,
notification records and ordinary frame/menu consumers. It uses Main source offsets; add
`$800` for runtime addresses. The result is static source reconstruction, not an
emulator observation or a gameplay patch.

## Request eligibility and refusal are separate

`BuildPackedObjectViewRecords` clears scene-control high-BYTE bit 3 before its scan. Its
accepted-row path sets bit 3 when state model+16 equals runtime `$26D7C`, before the
later transform/cull pass. The normal request branch tests that stored bit, not a newly
computed depth/distance or current-frame visible object. Source-level order does not
establish freshness across other callers, interrupts or aliased writes. The model
retains its established identity/name; this does not classify every object carrying that
value.

With orientation input inactive and the keyboard-state WORD at +$40 zero, an already-set
high-BYTE bit 2 is cleared before checking permission. Otherwise bit 3 must be set; a
nonzero refusal WORD displays `Permission Refused` and restarts the frame. Zero sets bit
2. The existing nineteen-WORD glyph stream for bit 2 maps to `DOCKING COMPUTER ON` using
the established letter offsets. Its owner is renamed without changing its
extent/contents. New request and continuation names use that actual source text, not a
guessed touchdown rule.

Six recognized weapon paths BYTE-set the refusal WORD when their original category
comparison reaches 12. They do so before their later damage/removal logic. Their
original receiver setups, including previously recorded indexed-action ambiguities,
remain; this census does not validate every target row. The field is not named a
destruction, hit-success, crime or mission completion result. This request refusal does
not prove all manual docking or landing is blocked. Explicit hyperspace setup
WORD-clears it separately from its template/save/load membership.

## Reference trigger, paired construction and the notice latch

The body/reference path sets high-BYTE bit 7 of the separate flight flags after its
original signed WORD component tests against 200. Preserve conditional WORD negation,
including its minimum-WORD behavior; do not turn these comparisons into an unconditional
geometric radius bound. `RunPanelOutwardShift` is another producer of bit 7.

After body drawing, the ordinary frame branch needs flight bit 7 set, bit 5 clear,
planetfall-notice count zero and immigration latch zero. It arms the immigration count
to 30 and BYTE-sets its latch. It schedules text; it neither performs a station
transition nor proves actual notice visibility.

Later `AppendTriggeredObjectPair` consumes bit 7 before testing the separate
encounter-control bit 0 guard. The already reconstructed append writes a first category
12 state with model `$26D7C` and a second category 10 satellite state. It runs after the
packed-view scan and adds no packed rows there, so the new state does not itself update
this invocation's bit 3 presence cache. Count, slot validity and allocation/alias
lifetimes retain their existing conditional contracts. No callback is newly admitted by
this pass.

The outward-shift tail instead arms planetfall notice 30, clears immigration notice and
BYTE-sets the same latch before drive refresh. Therefore a nonzero latch does not mean
an immigration notice is pending. Hyperspace setup clears both countdowns and the latch
along with request refusal.

## Message ticks and panel phase

The two notice WORDs decrement once per `CheckInSpaceNotifications` call and draw their
two coordinate-prefixed NUL text records even on the call reaching zero. Five existing
headers, including Permission Refused, reuse `PositionedTextCoordinates`; text/alignment
bytes remain outside those headers. The WORDs are message counters, not proof of docking
permission or elapsed seconds/frames. Their descriptive names now replace the misleading
flag names.

The independent flight-notice gate starts at 1. Its keyboard path XORs WORD bit 0. The
main loop tests the whole WORD: zero skips notifications/distress handling and clears
missile selection. The separate escape-state notice is armed to 90 by the outward return
and decremented by the notice helper. Neither cell is inside the audited game
reset/save/load copy ranges. The escape-state selector still has its existing
five-pointer table and no new global range bound.

Scene-control and flight flags are distinct adjacent WORDs, not one enum or one byte
flag bank. BYTE bit operations address their high BYTE. The flight flags start/template
at `$0008`; reset explicitly clears the WORD after copying the template. No invariant
for their low BYTE or complete mode domain is added.

Status/map/EDI paths BYTE-set the panel-overlay view WORD. The ordinary scene branch
clears it only after basis/scale preparation; scene-control bit 4 and the
hyperspace-fill path can bypass that clear. Other readers suppress three approach
banners and the object-effect triangle, while `MaybeRebuildObjectsForOverlay` rebuilds
basis, actions and packed/cull views before HUD work. It is not merely a
text-suppression or pixel-only flag. Only its first WORD is bound; the following two
bytes remain without an assigned role. The status-panel request has its own keyboard
BYTE setter, WORD test and explicit reset/status-exit clears. The two existing
hyperspace owners are bound in place, not merged or replaced.

## Copy membership and proof limits

The unchanged original copy ranges are reset `$4DAC6..$4EB18`, save `$4DAC4..$4F234`,
and resource1 load `$4DAC4..$4EEC4`. They include the new permission/notice group and
the scene/flight/panel/hyperspace words. The gate and escape-notice cells are outside
all three. Initial/template values and post-copy explicit writes are retained separately
in the receipt; inclusion alone does not prove persistence or initialization at every
entry. Shared callees, indexed stores and IRQ/DMA aliases are not closed by the direct
reference inventory. There is no new live state, rate or global count bound.

## Ranked residual leads from the retained preimage

The join covers 196 Main unknown ranges/3,600 bytes: 52 ranges (398 bytes) have a
recorded reference landing inside them. Boot has 763 bytes/3 ranges and no such
reference; Music5 has 623 bytes/12 ranges, with one 6-byte interval referenced. This is
not a complete indirect/base-relative reader inventory and is distinct from
accepted-code no-inbound counts. Embedded Music9 is not counted again.

1. **This pass: docking request and notice/control words.** Ordinary producer,
   request and display paths support the bounded source changes above.
2. **GalNet stored identity and greeting name:** source `$4DEA6..$4DEBE` and
   `$4DEC8..$4DEE0`. New-user setup copies 24 identity bytes; logon reads 4.
   A separate name copy has its own input-dependent terminator. Next action:
   frame the stored identity prefix/tail against the already typed hex work
   record, and prove the greeting writer extent separately. Do not assume a
   complete greeting-capacity or loaded-state contract.
3. **Pending damage and ship-condition service state:** `$4DE9C..$4DEA0`,
   `$4DB18..$4DB22`, `$4DB26..$4DB32`, `$4DB34..$4DB3A`. Renderer/action writers
   connect to service/repair readers. Next action: resolve the actual access
   widths, unit and first update/clear consumer; preserve existing repair
   owners and untouched scalar tails.
4. **Shared generated-name workspace / arrival snapshot:**
   `$1AEFE..$1AF3C`, `$4DEE0..$4DEF4`. Five generation sites and display/ASCII
   readers exist, but the two choice tables and HQ twelve-glyph bound are
   already restored. Reuse that proof rather than repeat it. Next action:
   bind only the produced prefix/count; the fixed arrival copy takes eight
   glyph slots plus two counts, has no established snapshot reader, and must
   not absorb its following fourteen bytes or claim stale tail freshness.

The larger panel, orientation and overview tails, two Boot bodies and the unreferenced
Music5 intervals stay parked. No reference landing inside an interval is not deadness or
proof of padding/reservation; a real access extent or admitted entry is needed. The
receipt retains exact intervals and reference sources so the next pass need not repeat
this triage.

## Final source and verification evidence

[Machine-readable receipt](../validation/foft-approach-permission-notice-state.json).

| Main native measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 196 | 195 | -1 |
| Unclassified bytes | 3,600 | 3,582 | -18 |
| Supported record-layout bytes | 54,446 | 54,492 | +46 |
| Blocks with no recorded inbound | 16 | 16 | +0 |
| Generic labels | 1,318 | 1,299 | -19 |
| Resolved typed operands | 7,303 | 7,303 | +0 |
| Unresolved typed operands | 260 | 260 | +0 |

Fifteen records cover 46 bytes: one four-WORD notice group, nine independent WORD cells
and five coordinate headers. Two existing hyperspace owners are bound in place; thirteen
new owners are created. One new type and two existing shared types supply 23 fields.
Sixteen explicit names and nine contracts connect accepted code; no code root is added.
The preimage accepted instruction map and all 32,077 opcodes, previous
types/layouts/scalar grids, imported facts, journal prefixes, Boot/music and all 37
assets remain exact. The docking caption owner changes name only; aliases/provenance
retain their original addresses, though normal record rendering may choose new canonical
field names.

The core transaction applied 53 actions once. Source review found one wording error
(contact input instead of flight input) and corrected that authored comment through the
normal checked path before the single independent final gate. Both revisions/receipts
remain private and diagnosable; no discovered fact or byte was bypassed. The final
subject, not the intermediate revision, passed deterministic regeneration, native/vasm
identity, all five placements, independent re-decode and byte-identical IPF
reconstruction. Normal export entry/file checks also pass. No new runtime observation is
claimed.

Current catalog/shape/codec, direct access/copy-domain/glyph checks and
literal-collision preflight pass. Prior 50-case fixture evidence is reused after exact
covered source/test/backend checks; the two recorded baseline failures were not rerun.
Reports reuse retained snapshots and the exact prior committed report, with no
reporting-only analysis or benchmark.

Read-only collection took 1893.9s, including 544.8s in 40 warm catalog reads. Core apply
took 653.6s (preflight 26.2s; changed projection 536.1s; assembly 1.9s). The separate
wording correction took 77.7s after 13.3s inspection; its fast-path result is recorded
explicitly. One independent final gate took 666.4s. Nested CPU counters are not
wall-time partitions; no tooling optimization is claimed.
