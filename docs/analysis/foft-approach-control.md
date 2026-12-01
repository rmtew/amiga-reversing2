# F.O.F.T. retained-reference approach control

This source-only pass continues the flight-motion/input checkpoint `8ad81cf2` in
the split repositories. The pinned 489,472-byte main member has SHA-256
`85e2684b03badc7308e7eaa059b7c717441808798f55b4642e1d8b1895914c9b`.
Addresses below are Amiga runtime addresses; main's source base is `$800`.
No game or emulator was run. Member assembly cannot establish current pointer
lifetime, actual visible output, IRQ interleaving or physical disk placement.

## Connected source contract

The existing overlay updater reaches the controller only on its ordinary mode
gate. At `$C25C` it reloads the retained address at `$E6E4`. The accepted direct
store at `$2A970` retains the first paired category-12 ObjectState-shaped row
following its state/model initialization, before the partner append. That one
store does not close indexed aliases, current count, receiver extent or lifetime.
The address cell therefore has an APTR field, without a pointee type or inferred
receiver/control fact.

The controller computes three coarse/local differences using WORD operations:
`low16(((referenceOrigin - viewOrigin) << 14) - flightLocal + referenceLocal)`.
The depth term then gains 400. The first component receives the original signed
500 bias when the initial-pitch WORD is zero or the depth-test WORD is nonzero.
At `$C2CC..$C356`, each signed matrix product is reduced by fifteen bits before
the WORD additions. The three results occupy `$D6F0..$D6F6`. This is a retained
view tuple; it is not a promise of a fresh, orthogonal or bounded view matrix.

`SeekPitchWithinWordTolerance` (`$D662..$D69A`) and
`SeekRollWithinWordTolerance` (`$D6AA..$D6E2`) each contain twenty instructions.
A0 supplies the component WORD and D6 the depth WORD. Depth is conditionally
negated, arithmetically shifted right six, and given a signed minimum of 25.
The component controls a +1/-1 increment until its signed negated magnitude
passes the tolerance test; success clears the increment and D0.W. Failure sets
only D0's low BYTE to `$FF`. Preserve the different original negate order.
`NEG.W $8000` remains negative: this is finite source arithmetic, not a proof
that such an input occurs or causes a player-visible issue.

The 26-byte stage view at `$D5EE` contains eight separately read WORDs:

| Offset | Field | Direct stage behavior |
| --- | --- | --- |
| 0 | initialPitchWord | High BYTE set after initial pitch seek |
| 2 | depthTestWord | High BYTE set after signed depth-window test |
| 4 | initialRollWord | High BYTE set after initial roll seek |
| 8 | repeatPitchWord | High BYTE set after repeated pitch seek |
| 10 | finalPitchWord | High BYTE set after final pitch seek |
| 12 | finalRollWord | High BYTE set after final roll seek |
| 22 | terminalPitchWord | High BYTE set after terminal pitch seek |
| 24 | settleGateWord | Nonzero skips local settling; no completion set inferred |

When initialPitchWord is zero, six LONG clears cover `$D5F0..$D608` and a
separate clear resets `$D6F6..$D6F8`. The ten bytes outside the proved WORD
fields remain explicit gaps. Do not treat the sparse view as eight adjacent
latches or assign roles to its gaps.

The original `$4E712` gate suppresses each counted glyph message independently
of the later stage progression: fourteen WORD offsets at `$C46E` spell
`FINAL APPROACH`; fifteen at `$C538` spell `TRACTOR BEAM ON`. These are font-row
offsets, not ASCII. The local settling phase approaches 160/0/320 one unit at a
time, while later acceptance compares 160/10/320 with the original tolerances
and sets the mode bit. Both values remain unchanged. The connected path then
rejoins the existing conditional object rebuild and overlay producer ordering.

## Recheck and remaining boundaries

`tools/foft_approach_control_audit.py` consumes the accepted native instruction
rows, native section analysis and actual pinned member bytes. It checks the
234 controller instructions, forty helper instructions, six helper calls,
forty-five matrix instructions, direct retained-address producer/consumer,
sparse stage reads/BYTE sets/reset and both exact counted glyph streams.
Synthetic regressions exercise source-contract rejection; exhaustive host WORD
checks preserve negation overflow and partial status writes without guest runs.

The durable Restore facts add six bounded data owners (96 bytes including ten
unknown bytes), two new record types, one reused three-WORD type, one scalar,
two counted glyph arrays, twelve routine labels, six data-root labels and nine semantic comments.
No manual per-operand reference, callback target or new code entry is required.

This closes the static retained-reference → relative/view calculation → control
stage → message → overlay-return chain. It does not close the reference's live
lifetime/competing aliases, current matrix freshness, actual controller input
ranges, natural scenery 12-byte/10-byte handoff, writable callback closure or
live Copper/IRQ/DMA order. Those remain distinct from this source result. The
unavailable original media was not re-requested or replaced.

### Coverage boundary for this publication

| Stage | Source status | Remaining evidence |
| --- | --- | --- |
| Flight input, translation and view-basis production | Reused predecessor's accepted facts | No timing or matrix freshness inferred |
| Paired object setup to retained reference | Direct store and reload connected here | Current row validity, competing aliases and scene lifetime |
| Relative coordinates to view terms | Three bounded WORDs and all nine Q15 products checked here | Input range and current matrix contents |
| View terms to pitch/roll/depth/settling stages | Readers, writes, sparse layout and returns checked here | Reachable finite-WORD inputs and natural stage progression |
| Counted messages to overlay return | Both streams, gate separation and shared return connected here | Actual visible output |
| Scenery callback/count/backup and packed scanner | Prior conditional analysis retained | Natural multi-row receiver/count/read mapping; no manufactured witness |
| Copper, IRQ, DMA and active music-bank interaction | Prior bounded writer analysis retained | Live ordering, active bank identity and dynamic alias lifetimes |

A natural controller observation would need the actual address reloaded at
`$C25C`, its retained-record contents and intervening writes, the matrix and
component WORDs used, and the selected stage/overlay branches. That could test
current receiver and freshness assumptions; a static pointer label cannot.
Original-media execution remains a separate, unavailable qualification route.

### Tests

The final focused source/type/template run passed 151 tests, including all nine
publication-helper tests. Member-input and root-rename tests passed 22/22. The broad FoFT
source-audit run passed 961 tests. Three independent baseline issues remain:

- `test_native_array_keeps_independent_or_incompatible_scalar_footprints[partial]`
  retains its existing scalar-footprint expectation failure.
- `test_raw_address_producer_arithmetic_partial_copy_and_join` retains its
  existing native structure-size assertion failure.
- `test_review_plan_is_inert_and_existing_prefix_guard_still_refuses_foft`
  cannot read `docs/validation/plans/foft-natural-music-resource5.json`; that file
  is also absent at the starting framework commit `4831f75`. No plan was
  fabricated and no runtime guard was changed to satisfy it.

## Final member verification

Canonical Restore verified deterministic whole-package regeneration for main,
boot and music-5, followed by independent native and vasm assembly. Main is
489,472 bytes, boot 4,000, music-5 29,578; the shared music-9 is the same
50,000-byte main-owner slice. Exact hashes and the member-only revision/package
receipt are in `foft-approach-control-verification.json`. All 126 previous custom
type shapes, explicit code seed entities and the ordered journal prefix remain
intact; 39 authored actions were appended. All 37 asset extents and actual bytes
are unchanged. Fresh materialization and ordered replay of the reviewed bundle
reproduced all three effective checkpoints before publication.

No original IPF was available to rerun the five physical placements. No disk
rebuild or emulator result is claimed for this revision.
