# SCP storage and editor/file lifecycle

The current Main unknown-range report was joined to existing native references
before selecting this pass. The two 580-byte panel tails, 462-byte orientation
backing tail and 192-byte overview tail have no recorded direct reader establishing
their wider layout. They remain unknown, rather than being called reserved or
unused. The SCP string workspace has a real parser address producer and several
accepted consumers; a literal-based variable producer also reaches part of the
old `hexChars` span, which a symbol-only reference count misses. This pass joins
those storage views to parsing, editor mutation, execution, screen/printer
consumption and the original NEW/SAVE/LOAD boundaries. It admits no executable
root and does not repeat the already reconstructed 31 instruction handlers.

Offsets below are Main source offsets; runtime addresses add `$800`.

## Distinct physical views

| Source half-open span | View | Evidence and boundary |
|---|---|---|
| `$376D2..$376EA` | 24-byte GalNet identity hex workspace | `GalNetReadNewUserName` clears six LONGs and `GalNetStoreNewUserIdentity` copies the same six LONGs. The encoder writes only twelve low-nibble-first hex digits. The second twelve bytes are a named copy tail, not a constant or NUL contract. |
| `$376EA..$376EC` | Two unbound bytes | Neither the 24-byte clear/copy nor the canonical variable view requires them. |
| `$376EC..$37754` | 26 canonical four-byte SCP cells | Literal base `$37EEC`, four-byte parser scaling, independent `a ` through `z ` name pairs and last-start `$37F50`. Only the WORD at cell +2 is named `valueWord`; each leading WORD remains unbound. |
| `$37756..$383D6` | Existing 100 text slots | Preserve the prior 31-byte input plus appended-NUL grammar. This is different from string operands. |
| `$383D6..$38566` | Existing reserved LONG plus 99 label cells | Preserve existing reciprocal label/program links. |
| `$38566..$386A6` | Ten physical 32-byte string slots | Parser address scale is 32. SETSTR copies up to sixteen bytes and appends NUL: a 17-byte parse write window, not a fixed terminator at +16. Fifteen bytes per slot remain unnamed. |
| `$386A6..$386AA` | Count/cursor WORD pair | Image values are 0/1. NEW writes 0/0. Insert advances both; replace retains both; delete decrements count. |
| `$386AA..$3A5EA` | Existing 500 physical 16-byte program records | Preserve mixed operands, prefix classification and the existing handler field; no uniform pointer or capacity claim. |

The old `hexChars` backing does not justify sharing the encoder's lifetime with
all following variables. Conversely, the 24-byte caller window must not be
shrunk to the encoder's twelve writes. The four preceding bytes at `$376CE` are
used as a positioned-text prefix, and that path clears the WORD at `$376D6`
inside the hex digits. These mutable uses preclude a universal preserved-digit
or constant-tail claim. No storage allocation is transferred by these views.

## Parse, commit and consume

`ParseSCPInstruction` clears its three staged LONGs, selects one of the already
bounded keyword records, and can write string storage before an editor commits
a program record. The first and second variable forms use different byte/WORD
subtractions before shifting; neither proves every input is canonical `a..z`.
The string selector subtracts ASCII `0`, masks to eight bits and scales by 32;
ten physical slots are not a global selector bound.

SETSTR's handler, `SCPCheckStringUpperOffset`, does not perform the text copy.
At execution it tests only signed `(operand - string base) <= 320`, with no
lower or alignment check and an inclusive one-past value. Keep that original
comparison. Screen and printer string consumers copy at most sixteen bytes
through a period test and append a new NUL into their existing 17-byte scratch;
that proves their destination window, not a source-slot or loaded-data invariant.

`CheckSCPVariableAddressRange` is likewise a signed inclusive start-address
interval, not an alignment test. LET, arithmetic and display/print value readers
access the WORD at accepted address +2. Canonical cells are a useful physical
layout, not a receiver type imposed on every accepted address. Leading cell
WORDs, malformed/mixed operands and wider work-cell lifetime stay explicit.
Label operands, tagged immediates and the special work-cell marker retain their
prior distinct representations. No loaded target closure or new code seed is
asserted.

## NEW, SAVE and LOAD

NEW clears 100 LONGs from the reserved label prefix (400 bytes) and the two
count/cursor WORDs. It does not erase variable/string cells, text slots or program
records. Editor entry and RUN setup are also not evidence of a workspace clear.

SAVE starts at `$37756`, adds `3924 + 16*zero_extended_count` bytes, and therefore
serializes 3200 text bytes, 400 label bytes, 320 string bytes and four count/cursor
bytes before the requested program records. The earlier variable cells and
GalNet workspace are excluded from this direct copy. LOAD uses the same base
but a directory-supplied byte length; string/count state is replaced only if
that length reaches it. The loader provides no EDI capacity or record-content
validation. Failure paths call NEW; this does not clear all potentially modified
bytes. These are direct-copy observations, not global persistence guarantees or
claims of a reachable user-visible defect.

## Maintenance result and limits

Four checked layout bindings describe 452 physical bytes: 250 named field bytes
and 202 deliberately unnamed per-record gap bytes (26 leading WORDs and ten
15-byte string tails). The native record-layout footprint counts all 452; it
must not be read as complete semantic understanding of the gaps. Six concise
source contracts connect the typed views to the established callers. Prior
handlers, text slots, label/program layouts, scalar grids, imported facts,
aliases, numeric overrides, journals and original assets remain.

No game/emulator observation was needed or made. There is no gameplay patch.
Safe canonical selectors, loaded operand/handler validity, general alias lifetime
and source string termination remain unproved. The surrounding storage is not
made safe by naming its physical extent.

## Remaining high-value paths

* Loss/exit protocol: source `$2B3AA..$2B3E6` has many real frame/Hartley/damage
  writers and consumers, including whole-WORD `$F0F0` and BYTE-set writes. Next
  work must carry the exact low-byte state through transitions, rather than
  infer an invariant from one initialization.
* Conversation tokenization/pronoun expansion: `$3AA94..$3AB34` has real readers
  and writers; destination capacity and expansion bounds are still a concrete
  ownership question.
* Panel, orientation and overview backing tails: require a specific access or
  bounded owner extent before binding. No recorded reference is not deadness.
* Boot and Music5 remaining raw spans retain their earlier lack of supported
  roots/readers. No adjacent byte is admitted as code to improve the tally.

## Final publication evidence

[Machine-readable receipt](../validation/foft-scp-storage-lifecycle.json).

| Main native measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 196 | 195 | -1 |
| Unclassified bytes | 4,149 | 3,702 | -447 |
| Supported record-layout bytes | 53,492 | 53,944 | +452 |
| Blocks with no recorded inbound | 16 | 16 | +0 |
| Generic labels | 1,340 | 1,340 | +0 |
| Resolved typed operands | 7,288 | 7,301 | +13 |
| Unresolved typed operands | 260 | 260 | +0 |

The 452-byte native record-layout footprint includes 202 unnamed gap bytes; only 250 bytes are bound fields. Classification and physical layout are not semantic completion. All 32,077 Main instructions and the exact native accepted-code map are unchanged. Prior types/layouts, scalar grids, aliases, numeric overrides, imported facts and journal prefixes remain. Boot/music and all 37 assets are unchanged. One compatible apply and one independent full-media gate establish deterministic regeneration, native/vasm identity, four direct and one embedded placement, independent re-decode and original-identical IPF reconstruction. No emulator observation is claimed.

Current catalog/schema/codec, extent/save-prefix and literal-collision checks pass. The prior 50-case record/initial-owner/pointer fixture result is reused after exact backend identity and unchanged covered source/test paths were checked; it was not rerun. The two recorded baseline failures were not rerun. Reports use retained artifacts without a report-only native run.

Comparison identity: comparable. No completion percentage follows from the metrics.

Private collection took 442.8s, including 135.0s in 10 warm inspections. One apply took 686.0s (changed projection 581.0s; assembly 1.8s); independent final gate 700.6s. Cheap draft corrections preceded submission; target retries were zero. Nested native CPU counters are separate from these wall-time stages.
