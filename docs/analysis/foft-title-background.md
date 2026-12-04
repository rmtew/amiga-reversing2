# Title background capture and restore

This pass links the title's four-plane background capture and restore loops to
one bounded saved view: runtime `$2CF1E..$2D41E`, source
`$2C71E..$2CC1E` in canonical `main`. It is 1,280 bytes, immediately before the
existing code at `$2D41E`; no larger scratch allocation is inferred.

## Producer and consumer

`TitleIncreaseMapDepthAndCaptureBackground` (`$2C2CC`) calls the existing title
helpers and map renderer, adds eight to the map-depth WORD, and loops while the
signed result is below 1,000. On the capture arm, A0 is
`BasePlaneBuffer + gDrawBankByteOffset + $6F0`; A1 is the saved view.
`TitleRestoreBackgroundAndDrawObjects` (`$2C352`) prepares the view and reads
that saved view back through the same address formula before constructing title
objects. This is caller-specific ordering, not a universal frame order.

Both loops initialize D0 to 39 and D1 to 3 and use DBF. Thus there are forty
scanlines and four word-columns. Each column transfers four WORDs, in plane
order, at framebuffer displacements `$0000/$2000/$4000/$6000`, while the saved
pointer advances by eight. A0 advances two per column and another 32 after the
inner loop: forty bytes per scanline. The saved pointer advances 32 per scanline.

For scanline `r=0..39`, column `c=0..3`, plane `p=0..3`:

```
saved offset = 8 * (4*r+c) + 2*p
plane address = BasePlaneBuffer + bank + $6F0 + 40*r + 2*c + $2000*p
```

The source declaration is 160 packed `InterleavedPlaneWordRecord` records,
eight bytes each, with four UWORD fields `plane0..plane3`. These are saved plane
words, not polygon control records. The imported base and append-only journals
are retained. The effective
projection replaces seven unnamed imported WORD entities in this view with
640 typed field entities; all other effective entities remain identical. The
remaining initial opaque bytes acquire proven WORD presentation.
The next routine is outside the owner. There are no manual per-cell references,
new code entries, register seeds, gameplay changes or authored comments.

The capture and restore instructions each read the current bank offset; this
alone does not prove they select the same bank. Current bank, capture execution,
pixel identity, visibility, exclusive storage ownership and broader lifetimes
are not established by this static type.

## Bounded natural title attempt

The tested scenario is
[`foft-original-title-point-connection.json`](../../runtime/scenarios/foft-original-title-point-connection.json).
It starts a fresh Copperline 1.3.0 process with the authenticated original SPS
0613 and Kickstart, follows the canonical prefix and normal English key input,
and gates all callback instrumentation on the proved `$29AA6` model-store writer
at `$2BF66`. There are no checkpoint loads, guest writes or alternate inputs.

At the executed preimage `7bf43bd429a0320ef18bf137a1adcd034a65c08a`, member revision
`be4e6008decf744fdc0ee469753e9ef71b8879dd7f883e89455bda1de0092f72`,
the writer was not observed within 1,200 emulated frames (60-second phase wall
budget). The stop was `$1DB28`, source `$1D328`, in the map renderer, with stack
return `$2BD04`. The phase ran from frame 2220 to 3420 and terminated by its frame
budget. The original-media and source-identity prefix passed. Callback phases
were never armed: no saved-point freshness, line call, return, or count-balance
witness results from this run. The planned A1 row read at timeout is not treated
as an object record because the admission writer was not reached.

The first source-supported enabling chain is: finish `GalaxyMapBeginFrame`,
return to `$2BD04`, run the following helper, subtract three from the depth WORD
at `$2BD0A`, and leave that stage on a negative signed result. Later expansion
must reach its signed scale comparison above 65 before initializing the four
states and assigning the connection model. The depth decrement is per completed
map pass, not per PAL frame. The source initial value is 1,200; live depth and
completed-pass count were not captured. The intro map path returns before
ordinary zoom handling. This negative attempt proves neither that the callback
is off-route nor that the title is stuck. No repeated route search is added.

The minimum useful next natural observation is depth and completed-pass progress
at `$2BD04/$2BD0A`, followed by the already gated model writer; only after that is
it useful to inspect the two saved XYZ triples and flags/count at callback entry
and return. Keep that live question separate from the independently proved
saved-background layout.

## Verification

The [filtered receipt](../validation/foft-title-background.json) records the
static member revision separately from the earlier executed runtime revision.
Thirty-six focused scoped-record tests pass. The immutable imported base, comments,
register seeds, source instructions (apart from the seven reviewed symbol
substitutions), journal prefixes, other member sources and 37 INCBINs are intact.
The typed view renders all 640 WORD fields, 160 per plane, without swallowing
the following routine.

One independent final gate passes deterministic regeneration, native and vasm
identity for boot/main/bank5, the shared bank9 view, all four direct and one
embedded placements, independent re-decode, and 287 regenerated sectors producing
the original-identical private IPF. Fresh fact materialization is exact. The
existing scalar-footprint [partial] and address-copy baseline failures were not
rerun and are not presented as passing. Raw media, states and captures remain
private. These byte proofs do not convert the bounded title attempt into a
callback or pixel-visibility witness.

## Measured cost

Owner/name validation took 486.72 seconds, including 429.29 seconds of candidate
projection and 1.43 seconds of assembly. The fresh owner inspection took 10.52
seconds; the record validation took 514.10 seconds. Both mutations reused their
exact resident pre-edit artifacts. The independent final gate took 452.94 seconds.
There were no refused target edits or expensive gate retries. Two local review
assertions were corrected for the effective field projection and rendered field
comment format before the gate began. A transport interruption preserved the
running gate; it was inspected and reattached, not resubmitted.

The one bounded title CLI run took 526.98 seconds. The compiled-scenario file was
written 432.81 seconds after CLI start; that interval includes native preparation
and setup, not a pure native CPU measurement. The remaining 94.18 seconds includes
original boot, bounded observation and cleanup. No additional benchmark or live
retry was added.
