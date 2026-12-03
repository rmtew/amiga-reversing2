# Natural face/span inputs and the previously unrecorded frame tail

This extends [the accepted raster write frontier](foft-object-raster-writes.md)
without turning a sample into a global memory-effect summary. The same original
SPS 0613 disk, pinned Copperline 1.0.0, ROM, canonical main revision and normal
cold-boot/control recipe are retained. No guest registers or memory are injected.
Private captures and media are not part of this evidence publication.

## Actual inputs to the shared face reader

Two fresh normal replays reach `$19824` from the already reconstructed `$26D7C`
model. The JSR's actual entry and pushed return are qualified; the face-reader
stack continuation is one of that model's two accepted BSR continuations.
At the reader A0=`$26FCE`, D0.W=9. All 120 face bytes match the pinned main
source and the existing face grammar: ten four-vertex records, projection
stride ten and largest referenced row offset 110. The twelve captured projection
rows agree with ordinary signed division and the existing screen-coordinate
contract. In this sample Z is 696..824, screen X 219..277 and Y 52..73.
This is not an all-model range, clipping, allocation or exception proof.

The accepted twenty-instruction initializer `$190F4..$1912E` independently
establishes 320 eight-byte span entries. It writes WORDs at +0/+2/+4, skips
+6, wraps the two sixteen-WORD mask cursors, and advances to the next two-byte
plane-word displacement every sixteen pixels. The entire live 2,560-byte table
at `$186F4` hashes to the expansion of those checked seeds and the source's
preserved skipped WORDs. Its hash is
`247445d18d46e0e18757c2ee94d953ee3c6e96d4dd156061b492d24c84c548e5`.
The initialized live table appropriately differs from the original stored
image. This checks the actual input at this pause; it neither gives the skipped
WORD a meaning nor proves that the table is immutable for every call.

The reusable paused-window operation returns hashes only, reuses existing
source-owned Chip-window limits, and freshly checks the byte-bearing member
before and after reading. Raw capture limits, native anchor qualification,
member scope and input checks remain unchanged.

## The exact missing interval

The earlier four-slot profile stopped recording before its final debugger
pause. Do not use its later `ended` field or equal endpoint hashes to fill that
gap. The new tail recipe follows the exact ordinary return at CCK 447274231,
then the source-qualified `$B430` bank toggle. Its low-WORD bus write is at
`$16E4`, width two, CCK 447339444; the full captured bank changes 0 to `$8000`.
The next phase reuses the actual paused successor `$B43A`, not a later loop hit.

Pinned PAL native clocks satisfy `frame*71051 + vpos*227 + hpos`. Profile
containers are labelled one ahead of native frames. The checker validates
native clocks, partial/full status, geometry, consecutive containers and every
sidecar hash before translating. The old and new profiles' common recorded
suffix is **1,648,824 byte-identical slot-record bytes**; so is the independently
started face profile's suffix. These comparisons exclude the unarmed partial
prefix. They corroborate repeatability over that suffix, not all future runs.

In the new replay, complete recorded native frames cover the exact old missing
CCK interval **[447408147, 447509754)**. A small critical-range re-projection has
no omitted matching records, no dropped samples and no unknown directions:

| Window | Transfers inside that interval |
| --- | --- |
| View `$E816..$EB16` | 20 CPU reads and **16 CPU WORD writes** |
| Backup `$EB16..$EC16` | No transfers |
| Count `$4E726..$4E728` | **One CPU WORD write** |

The first view write is at CCK 447439061, after the captured callback return
and bank toggle. Endpoint agreement therefore does **not** establish continuous
preservation over following frame execution. This does not attribute the later
writes to the completed callback. The subsequent backup refresh occurs later
than the old missing interval and is kept separate. The new profile itself also
has execution after its last saved container; it is not silently credited.

This closes the *specific prior unrecorded interval in a reproducible replay*,
not by retroactively recording the original run, and not by claiming all-input
alias exclusion. `foft_face_tail_overlap` checks the clock/coverage relationship
and exact shared suffix; `foft_face_span_receipt` checks the accepted source,
actual inputs, initialized table and qualified architectural stops.

## Reproduction and remaining work

Generate with `python -m amiga_reversing.tools.foft_face_span_scenario --output
<private-recipe>`; add `--tail` for the ordinary-return/bank-flip profile. Execute
only through `copperline_session --original-media-prefix foft` with the locally
bound original disk, ROM and pinned executable. Raw sidecars stay private.
The receipt CLI takes that result/recipe, canonical target and member, plus the
accepted native rows/analysis and their revision identity. It refuses changed
member bytes, native framing, recipe, geometry or competing source identity.

The targeted `--tail --writer` variant follows exactly the same route but watches
the first subsequent view write instead of taking another broad profile. It
succeeds: `$2A6D2`, source offset `$29ED2`, executes the accepted `MOVE.W
D0,0(A1)` in `BuildPackedObjectViewRecords`. The unique sixteen-byte code sample
maps to the pinned main at base `$800`; the event and ordinary `$2A6D6`
continuation agree. A1 is `$E816`, D0.W=`$03AA`; source state, orientation and
action cursors agree on slot 3, and the destination is row 0. The CPU watch
reports the access at CCK 447439063 and pauses at 447439065. The separate slot
profile records its physical bus transfer at 447439061; those distinct capture
positions are retained, not equated. This connects the post-return overwrite to
the next ordinary packed-record producer. It does not identify every subsequent
write or prove the new frozen/live count domain. No forced count/callback or
direct guest write is introduced. Global callback closure, keyboard/music indexed domains, current
interrupt-vector identity and hardware-visible output remain separate limits.

## Verification

At unchanged owner revision `2b80333f226489ba29fc32e9a5022930ff63c7ec9286925dd4828351dd8ccf35`,
fresh native and vasm builds reproduce main, boot and music-5; music-9 remains
the checked main slice. The aggregate source-built image installs all five
placements, independently re-decodes 287 regenerated sectors and is identical
to the original IPF. Existing deterministic regeneration evidence at this same
revision remains valid; this proof-only pass changes no source package. The
normal target build entry point also reproduces all three owner payloads.
The 37 original INCBINs remain unchanged. No target export update is needed.
The selected broad suite passed 1,905 tests with two optional skips and the
pre-existing missing review-document test deselected. The historical scalar
footprint `[partial]` and alias/ORG failures are outside this suite and remain
separate, unchanged baselines.
