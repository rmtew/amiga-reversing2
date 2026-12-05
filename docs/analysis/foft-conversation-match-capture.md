# GalNet pattern captures and reply recovery

This pass joins the ordinary 48-rule selector, shared matcher/capture state and reply
decoder/recovery as one source unit. It builds on the already typed rule pointer table
and prior conditional token prefix; it does not revisit the 66-byte tokenizer tail. All
offsets below are Main source offsets; runtime addresses add `$800`. This is static
reconstruction, not a new gameplay witness.

## Producers, storage and consumers

`ReadConversationInput` tokenizes after a nonzero editor length and tests logoff before
ordinary reply generation. `GenerateConversationReply` checks the insulted flag, then
selects the first successful ordinary rule. `ExpandAndDisplayConversationReply` expands,
reloads the output root, draws through `DrawWrappedText` and advances a terminal line.
Other direct/list/trade matcher callers remain outside the initial-catalog bound.

The initial rule pointers at `$3D7B2..$3D876` already include 48 ordered LONGs and the
negative sentinel. Lookup order differs from physical text order. The first successful
pattern is followed through its NUL into its reply; guarded reply records may skip to a
subsequent record. The source inventory has 48 patterns and 58 reply records, ten
guarded. Existing pointers, shared text and variable-length script framing remain
intact.

Twelve bounded record views cover 398 physical bytes: four groups of runtime addresses,
two mixed-BYTE/WORD state groups, two existing WordValueCell states, and four
scratch/output windows. Ten APTR fields use the existing runtime-only address domain;
they describe address-bearing storage, not target closure, pointee allocation, constness
or exclusive lifetime. Saved conversation-loop A7 and decoder recovery A7 remain
distinct. Entry-pattern and entry-script snapshots have no established read; neither is
named a live cursor.

Standard record rendering chooses owner/field labels for several cells (for example the
saved loop A7 becomes `conversationSharedPointerSlots` at offset 0, and the
entry-pattern snapshot becomes its `entryPatternAddress` field). Prior authored/imported
name facts remain provenance; not every old spelling remains an emitted alias. This is a
representation change at the same addresses, not evidence of common dynamic lifetimes.

The literal and alternative scratch physical spans are 24/64 bytes. Their
initial-catalog copy windows are 13/20 bytes including NUL. The original 128-byte
capture window is a mixed stream: wildcard span text (token NUL becomes space) and NUL,
or an ordinal BYTE plus selected *source-pattern* text and NUL. FF ends the stream. It
is not a fixed-stride string list. Field presentation leaves 11, 44 and 6
scratch/capture bytes unnamed rather than giving them guessed roles. The separate
128-byte reply output stops before its error string.

| Physical view | Main half-open source span | Field bytes / physical bytes |
|---|---|---:|
| `conversationSharedPointerSlots` | `$3D3A6..$3D3B6` | 16 / 16 |
| `conversationReplyControlSlots` | `$3A6A2..$3A6AA` | 8 / 8 |
| `conversationCaptureCursorSlots` | `$3D476..$3D47E` | 8 / 8 |
| `conversationAlternativeRetrySlots` | `$3D6A8..$3D6B0` | 8 / 8 |
| `conversationWildcardStateWords` | `$3D648..$3D64C` | 4 / 4 |
| `conversationAlternativeStateWords` | `$3D6A2..$3D6A8` | 6 / 6 |
| `flagConvHandlingEnd` | `$3D676..$3D678` | 2 / 2 |
| `flagConvCopyEnd` | `$3D54C..$3D54E` | 2 / 2 |
| `conversationLiteralScratch` | `$3D5B6..$3D5CE` | 13 / 24 |
| `conversationAlternativeScratch` | `$3D3B6..$3D3F6` | 20 / 64 |
| `conversationCaptureBuffer` | `$3D3F6..$3D476` | 122 / 128 |
| `conversationReplyBuffer` | `$3A5EC..$3A66C` | 128 / 128 |

The receipt retains the preimage catalog's exact symbol-operand references for these
views. They are recorded references, not a complete writer/alias census.

## Matching and retry contracts

`SelectConversationPatternHandler` replaces the legacy `ConvCalcTableOption` entry name;
original imported local-prefix labels and historical comments retain that spelling. The
selector returns byte offsets 0,4,8,12 into four original executable BRA.W stubs. They
remain code, not a newly declared pointer table. Literal commitment, wildcard search,
alternative retry/success/rejection and reply spacing/capture copy/recovery receive
useful continuation names; no code root is added.

The subpattern helper saves 14 bytes: pattern LONG, end/wildcard/capture WORDs, and
wildcard-start LONG. Input/capture cursors carry progress. Shared retry slots, choice
scratch, ordinal/mode and copy-end state are not recursive frame locals.
Wildcard/capture/end cells use BYTE setters/tests and WORD stack preservation; copy-end
uses BYTE setters/tests and a WORD clear. A retry reloads the two saved cursors; it does
not restore buffer bytes. Successful choice appends the ordinal low BYTE and selected
source-pattern text, not the matched input. The ordinal WORD may advance once more after
a failed final choice; successful tag maximum 26 is not a global WORD range seed.

For the original nonnested catalog, source inventory gives 13/20-byte copy maxima. With
the prior finalized 94-byte token-prefix premise and preserved ordered
cursors/flags/retry cells, a conservative capture highwater is 122 bytes including FF.
The audit counts the largest wildcard span plus NUL and each choice's largest
ordinal/text/NUL contribution. It covers transient failed attempt highwater because
retry resets append cursors, not bytes. This is a conditional source result, not an
arbitrary-caller, nesting, alias or loaded state guarantee. The type records only that
explicitly conditional view.

## Reply consumption and recovery boundary

The machine accepts capture selectors 0..9; zero underflows the scan counter. At a
selected record it skips the first BYTE unless signed BYTE>31, then copies to NUL and
adds a space. This is not a nonempty-record check, and the copy does not use FF as a
stop. Thus the catalog/input bound does not imply a general reply-output bound. No
malformed-input case was constructed or executed.

A false leading guard skips its NUL record and restarts, replacing the saved entry
A0/A7. The decoder uses unchecked A6 output. Recovery compares the output cursor with
the start of the separately named error text (output+128); on that boundary it writes
the current byte and NUL there. It also stops on `!`, but not input NUL, and reloads
entry A7 before RTS. These exact instruction effects do not establish that the boundary
is naturally reached or a visible defect.

## Remaining boundaries and retained timing

General matcher callers, nested groups, reply destination growth and competing alias/IRQ
writes remain open; no global memory-preservation contract follows. Other raw
Main/Boot/music spans without a proved root or reader and the prior 66-byte tokenizer
tail remain separate obligations. This pass improves existing primitive storage and
accepted code contracts, not unknown-byte classification.

The requested comparison reuses three retained receipts only: applies 678.4, 686.0 and
1063.3 seconds, with changed projections 538.4, 581.0 and 921.7 seconds. Pre-edit
preparation was reused in all three. Each reports three control-read passes, 183
selector proofs, 6 pointer proofs, 32077 instructions and 48663 queue iterations.
Control-read CPU was 322.7, 344.8 and 529.4 seconds; render CPU 34.6, 35.2 and 54.3.
These nested counters are not wall-time partitions. Metadata and fact revisions differ,
and no per-pass dependency fingerprints establish identical inputs. No repeated-pass
reuse or tooling change is justified by these counters alone; no benchmark or new
analysis was run to collect them.

## Final publication evidence

[Machine-readable receipt](../validation/foft-conversation-match-capture.json).

| Main native measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 196 | 196 | +0 |
| Unclassified bytes | 3,600 | 3,600 | +0 |
| Supported record-layout bytes | 54,048 | 54,446 | +398 |
| Blocks with no recorded inbound | 16 | 16 | +0 |
| Generic labels | 1,327 | 1,318 | -9 |
| Resolved typed operands | 7,301 | 7,303 | +2 |
| Unresolved typed operands | 260 | 260 | +0 |

The record-layout increment is 398 physical bytes, including 61 unnamed field gaps; 337
bytes have field roles. It does not mean 398 newly classified or behaviorally complete
bytes. Ten runtime-only address fields carry no pointee/target/lifetime closure. Ten
continuations/selector names and six contracts connect existing accepted code. All
32,077 Main instructions and their exact native accepted-code map remain unchanged.
Existing owners/types, scalar grids, aliases, imported facts, numeric overrides and
journal prefixes are preserved; Boot/music and 37 assets remain exact.

One compatible checked apply and one independent full-media gate establish deterministic
regeneration, native/vasm identity, four direct and one embedded placement, independent
re-decode and original-identical IPF reconstruction. No emulator observation or
reply-output safety claim is supplied. Current catalog/schema/codec and collision checks
pass; one synthetic runtime-only APTR initial-owner fixture passed through normal APIs.
The prior 50-case fixture result is reused after exact covered source/test/backend
identity checks; the two recorded baseline failures were not rerun. No report-only
native run was made.

Comparison identity: comparable. No completion percentage is inferred.

Private read-only collection took 1754.3s, including 475.6s in 28 warm inspections. One
apply took 638.4s (preflight 19.8s; changed projection 539.8s; assembly 2.0s);
independent final gate 628.7s. Target retries were zero. Nested CPU counters remain
distinct from wall-time stages.
