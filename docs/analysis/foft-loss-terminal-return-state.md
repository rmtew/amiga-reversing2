# Loss, terminal and shared-input return state

This pass keeps three independently addressed state families separate. The flight/
Hartley loss WORD is not the SCP stop/error pair, and neither is GalNet's BYTE
flag array. Terminal entry and shared EDI input connect their caller lifecycles,
not their storage. No shared flag or general alias exclusion is invented.

All ranges below are Main source offsets; runtime addresses add `$800`.

## Flight loss: whole-WORD selectors and partial requests

`gShipLossTransitionWord` at `[$2B3D2,$2B3D4)` has original-member WORD zero. The accepted direct
access audit finds 27 uses: whole-WORD clears, one whole-WORD `$F0F0` assignment,
first-BYTE `ST`, WORD nonzero tests and two exact `$F0F0` comparisons. A first-BYTE
store changes the high byte on 68000 and preserves the low byte. Starting from
zero and using only those writers gives `0000`, `F0F0`, `FF00`, `FFF0`; this is a
conditional direct-writer closure, not a global runtime value domain. An unknown
low byte or an unproved indexed/indirect/IRQ alias defeats that premise.

The pending-approach path supplies `$F0F0` only after its existing orientation/
cue gates. Generic damage, near-object and scenery/Hartley failures set the high
BYTE instead. Exact `$F0F0` selects the palette transition and Re-Entry Burn-Up
text at separate reads, with drawing/calls between them. No invariant carries
the entry value to the later text selector. A nonzero WORD alone does not
identify that cause. A subsequent BYTE set
on `F0F0` produces `FFF0`, which is still nonzero but no longer passes equality.
No natural execution or player-visible defect follows from this arithmetic.

The source boundaries now name the connected view/loss dispatch and report
continuations. After packed-view/action construction, **negative D7.W bypasses the
main loss test**. On its nonnegative path, nonzero loss invokes the transition,
then the caller clears the WORD, restores cue `$DD`, clears approach-pending and
restarts the main frame. This does not prove every pending request is consumed
in the frame in which it was set.

`RunShipLossTransition` has a distinct escape-state-zero return: it skips the
report, key wait, game reset and the report path's local loss clear. The ordinary
flight caller still performs its own clear. The other caller requires keyboard
WORD `+2` zero and escape state 1, **clears escape before calling**, then updates
mode bits and writes escape state 4 without directly clearing loss. Preserve
this asymmetry. Clearing escape at the caller is not proof it remains zero at
the later callee test; the zero-state route is conditional on that read. This
describes explicit stores, not transitive memory preservation against all callback or IRQ aliases. Hartley entry/landing/ordinary return/failure paths have separate
clears and BYTE sets; no universal callback/return cleanup is asserted.

The report's existing category and text lists remain unchanged. Its negative
category selects Enemy Action, while nonnegative categories use the existing
sentinel scanner. No new category bound or outer-null safety is inferred.

## Terminal selection and QUIT

`gEDITerminalActiveWord` at `[$4DF16,$4DF18)` is another WORD. The keyboard path
writes `FFFF`; direct reset and QUIT paths clear it. Its six accepted direct
accesses are not its entire writer set: it is also inside the real reset/save/
resource-1-load copies. The reset-template value is zero, and reset explicitly
clears the field again after its other initialization. A copied value is not
proof that it survives later transition writers.

| Copy | Main source half-open destination |
|---|---|
| Reset, 4,178 bytes | `[$4DAC6,$4EB18)` |
| Save, 6,000 bytes | `[$4DAC4,$4F234)` |
| Resource 1 load, 5,120 bytes | `[$4DAC4,$4EEC4)` |

The loss WORD, SCP stop/error pair, EDI reader state and token prefix are outside
these **game-state** copy domains. The separate SCP file loader has its own base
and unvalidated directory length; this table is not a global alias or persistence
proof for arbitrary file lengths or indirect stores.

The terminal WORD selects the zoom/EDI entry path and bypasses later flight
layers. `fQuitCommand` draws the exit mark, clears terminal mode and discards one
BSR continuation before its RTS reaches the outer caller. Mode bit 4 conditionally
sets bit 5. This is neither SCP ENDPROG nor a ship-loss request.

The formerly generic QUIT helper is `DrawTerminalExitMarkBothBanks`. It paints
13 rows of three bytes in four planes at selected-root `+17EE`; the second root
is obtained by XOR `$8000`. Planes 0/3 receive FF, planes 1/2 zero, at forty-byte
row and `$2000` plane strides. The helper does not change the selector, restore a
saved image or establish presentation/IRQ/DMA timing or visible output.

## Shared editor state and return contracts

`ediInputReaderWords` binds the three WORDs at `[$36126,$3612C)`:
`inputOnlyMode`, `emptyFlag`, `inputLength`. Original image values are `0,0,10`.
The following six bytes remain outside this layout. Existing 128-byte input
storage, write-cursor pointer and staged mixed SCP operands retain their types.

`ReadEDIInputLine` writes input-only `FFFF`; `ReadAndParseSCPInstruction` clears
that WORD. Their shared entry clears length, resets the cursor and fills 128
bytes with spaces, **without clearing emptyFlag**. Append checks equality with
30 before storing and incrementing. Under the reset/append/erase provenance and
without competing writes, the ordinary count remains 0..30; equality is not a
general range guard for arbitrary loaded or aliased state.

Return appends space and NUL, updates the empty flag from length and conditionally
parses an SCP instruction. The left-boundary erase RTS bypasses that finalization.
Conversation input subsequently tests length; SCP/editor insertion/replacement
uses the empty flag. Therefore a return address alone does not prove the same
valid-line state to both consumers. No reachable stale-command bug is claimed.

The SCP editor and conversation also leave through different stack contracts.
`SCPEditorCommands` tail-dispatches to `SCPEditorExit`; that handler discards the
editor-command BSR continuation and returns to the EDI command loop, without
clearing terminal mode or setting SCP stop/error. Its write of FFFF to the
still-unnamed WORD at `$3534A` is not evidence that this slot is the terminal
gate: the current direct references show two writes (1 and FFFF) and no recognized
read. Wider aliases remain unclosed.

`ReadConversationInput` returns D0=-1 after a zero length and D0=0 after an ordinary
non-logoff input, restoring its local register frame in both cases. The outer BEQ
selects normal reply generation only for the latter. A matched logoff instead
sets the disconnect BYTE and branches to the conversation loop, whose saved-A7
reload abandons the local frame. Both finish paths restore that conversation
stack before RTS; they do not perform EDI QUIT or a flight-loss transition.

SCP RUN clears its stop/error WORDs, advances the current record before testing
stop, and reads error only when stop is nonzero. ENDPROG sets the stop high BYTE
without setting error. Range and other error paths set high BYTEs; the variable
access unwind writes error `FFFF` and consumes a different continuation. Printer
byte/string helpers independently clear error, while leaving stop alone. Error
is not a sticky history bit, and syntax feedback is not an unconditional writer
of the two flags. Existing handlers and unwind semantics are retained.

## Conditional tokenizer prefix, not an unchecked-expansion guarantee

A Return-finalized payload of at most 30 bytes gains one trailing space before
NUL. Decimal removal and filtering cannot enlarge those 31 bytes. Replacing the
NUL with FF therefore writes at most 32 raw-token bytes. The copy back into the
existing input scratch has the same bound. Each pronoun replacement emits at
most three bytes for an input byte; separators are copied and FF terminates.
The conservative result is `3*(30+1)+1 = 94` bytes, not a tight maximum.

The new `ConversationTokenPrefix` is exactly that **bounded physical view** at
`[$3AA94,$3AAF2)`, with token/separator bytes rather than a fixed-position
terminator. The rendered root is `conversationTokenWorkPrefix` (formerly
`conversationTokenBuffer`), at the same address. It is not a runtime range seed or a complete allocation/lifetime
claim. The remaining `[$3AAF2,$3AB34)` 66-byte tail stays unbound. Existing literal
pronoun pairs and their different lengths are preserved.

The bound requires finalized input, preserved editor count/cursor provenance and
no competing alias writes. Erase early returns, arbitrary direct callers and
unvalidated state do not inherit it. Tokenization, pronoun rewriting and their
marker scans have no dynamic destination guard. The separate reply expander,
pattern alternatives/capture buffers and general callback bounds are not proved
safe by this result. No malformed guest input, edited state or emulator run was
used.

## Scope and remaining work

Four layouts cover 104 bytes (two reused WORD records, a six-byte reader state and
94-byte token prefix), alongside caller/report/terminal routine boundaries and
local contracts. Prior SCP records, flags, variable/string views, assets and
journals remain. No executable root or gameplay patch is added.

Remaining evidence boundaries are the unknown writer/alias domains, nonfinalized
input returns and unchecked output from other conversation producers. The large
panel/orientation/overview backing tails still need an actual access establishing
a wider owner. Boot/Music5 raw roots/readers remain unsupported; none is forced.

## Final publication evidence

[Machine-readable receipt](../validation/foft-loss-terminal-return-state.json).

| Main native measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 195 | 196 | +1 |
| Unclassified bytes | 3,702 | 3,600 | -102 |
| Supported record-layout bytes | 53,944 | 54,048 | +104 |
| Blocks with no recorded inbound | 16 | 16 | +0 |
| Generic labels | 1,340 | 1,327 | -13 |
| Resolved typed operands | 7,301 | 7,301 | +0 |
| Unresolved typed operands | 260 | 260 | +0 |

The 104-byte layout increment comprises two WORDs, six reader-state bytes and a 94-byte token prefix. Its conditional write bound is not a general capacity, allocation or alias guarantee; the following 66 bytes remain unbound. Classification and physical layout are not semantic completion. All 32,077 Main instructions and the exact native accepted-code map are unchanged. Prior types/layouts, scalar grids, aliases, numeric overrides, imported facts and journal prefixes remain. Boot/music and all 37 assets are unchanged. One compatible apply and one independent full-media gate establish deterministic regeneration, native/vasm identity, four direct and one embedded placement, independent re-decode and original-identical IPF reconstruction. No emulator observation is claimed.

Current catalog/schema/codec, extent/save-prefix and literal-collision checks pass. The prior 50-case record/initial-owner/pointer fixture result is reused after exact backend identity and unchanged covered source/test paths were checked; it was not rerun. The two recorded baseline failures were not rerun. Reports use retained artifacts without a report-only native run.

Comparison identity: comparable. No completion percentage follows from the metrics.

Private collection took 833.9s, including 509.9s in 28 warm inspections. One apply took 1063.3s (changed projection 921.7s; assembly 2.7s); independent final gate 836.2s. Cheap draft corrections preceded submission; target retries were zero. Nested native CPU counters are separate from these wall-time stages.

One report-only attempt encountered the retained profile under `profile.json` rather than the expected `resident-profile.json`; the same pinned artifact was recovered without a native rerun. Recorded collection timings start with the private pinned record, after the initial read-only source selection.
