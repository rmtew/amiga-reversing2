# Natural Hartley presentation handshake

The [filtered observation](foft-natural-presentation-handshake.json) joins the
normal scenery route to its actual wait, source-qualified IRQ writer, bank
switch, list copy and bitplane DMA. All 233 canonical phases and both complete
loaded-member comparisons pass on unchanged original inputs. The 202 input
acknowledgments are the existing approach/level-off controls; no PC, registers,
memory, count or callback is injected.

## Wait, writer and real interrupt frame

| Stop | Actual result |
| --- | --- |
| `$B422` | SP=`$B3C6`, caller return=`$475C4`, bank=`$8000`, pending WORD=0 |
| CPU watch at `$B422` | BYTE `$FF` written at `$16E6`; pending WORD becomes `$FF00` |
| `$B428` | Foreground still waits on `$FF00` |
| CPU watch at `$10A94` | WORD zero written at `$16E6`; stopped PC=`$10A9A` |
| `$B430` | Pending WORD=0, foreground SP restored, bank still `$8000` before EORI |

Both writers have independent native-code identity. The IRQ writer's ordinary
forward sixteen-byte sample crosses into mutable counters after `$10A9C` and
does not match. Its canonical writer window instead compares **sixteen bytes
at `$10A8C..$10A9C`**, wholly accepted code, mapping to source offset `$10294`
and base `$800`. The original failed diagnostic is retained. No threshold is
reduced and no data is exempted through a guessed mask.

At the clear, A7=`$B3C0`, six bytes below the foreground SP. The standard 68000
hardware frame contains SR=`$2008`, PC=`$B42E` in the wait loop; the caller
return at frame+6 remains `$475C4`. All fifteen D0–D7/A0–A6 values equal their
pre-interrupt wait-state values. The subsequent `$B430` has A7=`$B3C6`.
This checks frame, register result and continuation, rather than deducing stack
consumption from a return PC alone. It is not a 68010+ format-word contract or
a universal IRQ/callee effects summary. The checked count WORD is 1. The
sampled `musicTickSuppressed` WORD is zero; it does not identify an executed
music tick, current bank/callback or complete memory effects.

## Copy, Copper and actual new-plane fetches

The profile arms in actual frame 10486; committed labels are 10487–10490,
first partial, stopping at 10491. Preserve these conventions separately.

- Two physical WORD writes change the bank LONG from `$8000` to zero.
- Four template WORD stores supply low halves `$8000/$A000/$C000/$E000`.
- Eighteen WORD writes copy **36 bytes** into `$6F000..$6F024`. Each matches an
  earlier read of the corresponding updated template WORD. MOVE plus sentinel
  comparison account for 36 template WORD reads. The uncopied forty bytes of
  the captured list view remain unchanged.
- In the first profile bucket, the last copy write is row 11/hpos 176 and the
  first Copper read row 11/hpos 214: the copy completes first.
- Every bucket reads the eighteen-word early-terminated list, supplying plane
  pointers `$78000/$7A000/$7C000/$7E000`.
- Four 40-byte projections record **320 bitplane WORD reads** with matching
  channels/new roots; corresponding old-plane windows have no bitplane read.

Exact sidecars retain all matching records, without drops. CPU custom-register
directions remain unknown under the pinned emitter: the proof uses RAM
transfers, Copper source/action records and actual bitplane reads. Pixel values
and raw sidecars stay private. No full picture, buffer exclusivity, permanent
bank identity or universal frame order is inferred. The later `$4744C` capture
at 10494 again reads bank `$8000`; it is not assumed to be the first return
after profiling, since another switch can occur in intervening flow.

## Reproduction and verification

Generate a fresh recipe with
`python -m amiga_reversing.tools.foft_count_ownership_scenario --stage presentation --output <fresh.json>`.
Its SHA-256 is `5bcc897f7ae449aa4d8f414ab173cbc29bfef14ffe4e4446956c62c836a2977c`.
Use the documented original-media CLI, pinned inputs and a fresh private state
directory. Writer keys constrain qualification; they install no writer execution
breakpoint and steer no state. Each 76-byte list uses permitted 64+12 reads.

The qualified run has identical captures at all 233 phases and identical hashes
for all eight bus sidecars compared with the preceding unqualified-writer run.
That tests these two fresh runs, not arbitrary inputs/schedules. The earlier
forward-only IRQ sample remains unqualified; it is not retroactively blessed.

The focused suite passes **533 tests, two opt-in skips**. Cases include wrong or
missing writers, changed/ambiguous code, non-integer PCs, preserved timeouts,
conflicting mappings, non-CPU hints, forged windows and actual phase delivery;
existing native ownership/data-gap tests are reused. Fresh normal Restore builds
reproduce native/vasm members and all five independently re-decoded placements,
with identical IPF and 37 unchanged INCBINs. The public target build entry point
also reproduces its three outputs. Scalar-footprint, alias/ORG and missing
inert-plan baselines are unchanged, not claimed as passing this focused suite.

## Concrete remaining rendering boundaries

This closes the sampled Hartley scene/UI → wait → IRQ release → bank/list → DMA
chain. It does not close the writable callback set, all-input count/backup
preservation, outer 3,200-byte snapshot aliases, other modes/COP2, full-frame
visibility or source-built-media runtime parity.

The next executable observations need no new media or forced state:

1. Follow the successful Variant3 invocation's restored view directly into its
   first two ten-byte scanner groups, conditional on a natural first miss.
   The earlier cross-boundary scan and later successful callback are different
   invocations and must not be silently joined.
2. Qualify the enabled music entry/current `$583D0` callback and live frame/count
   effects through the IRQ path. Neither a zero suppression flag nor audio DMA
   establishes that identity.

Preserve the original twelve-byte producer and ten-byte reader; retain any
natural early return rather than changing behavior to obtain a witness.
