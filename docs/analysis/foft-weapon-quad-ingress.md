# Laser and Plasma screen-quad submission

This source pass follows the original four-point ingress into the already
restored polygon rasterizer. Addresses are main-member runtime addresses (base
`$800`). The read-only audit checks the pinned member and accepted native
operand facts. It neither executes the game nor changes its behavior.

## Two consumers of one screen-point receiver

At `$2D902..$2D95E`, the laser path points A6 at `polygonScreenVertexPairs`,
sets the first point of both source quads to `(160,64)`, and copies four LONGs
per quad. The original initial first points remain `(158,72)` and `(162,72)`
in source. The two existing sixteen-byte WORD-array owners retain their identity
and primitive grid; `ScreenQuadRecord` names their four X/Y pairs. Existing
interior aliases still refer to those actual bytes.

The two calls pass vertex count four to `RasterizeProjectedPolygon` at `$15E60`.
Style 14 is explicitly installed before the first call. The receiver is reset
before the second copy. A claim that the second draw uses an unchanged style,
current bank or intact stack still requires preservation of the relevant state;
this source fact does not establish universal callback or IRQ closure.

At `$2E340..$2E3B8`, the Plasma path uses the existing declared two-column ABS32
data-pointer table. It shifts a mutable frame WORD by three to choose an
eight-byte row, reads column zero through `(A5)+`, saves A5 on the stack around
the first draw, restores A5 and reads column four through `(A5)`. Both pointees
supply four LONGs to the same four-point receiver. Style 8 is installed before
the first call. The equality check against eight is an exit, not a proof that
all possible current frame values lie in 0..7.

## Source-bounded records, automatic pointer mapping

The eight original rows at `$2E4DC..$2E51C` contain sixteen distinct initial
pointers. Column zero addresses `$2E51C + 16*i`; column four addresses
`$2E59C + 16*i`, for physical rows i=0..7. Their exact union is the 256-byte
pool `$2E51C..$2E61C`. One owner and one sixteen-record declaration represent
that pool, preserving its sixteen physical addresses. The existing pointer-table
renderer supplies symbols; no individual address-reference overrides or scans
of pointer-looking neighbors are added. This is an initial source relationship,
not immutability of writable pointers or a live indexing theorem.

`ScreenQuadRecord` has eight WORD fields (x0,y0,...,x3,y3), size and stride
sixteen. It is distinct from model face-index records, point records and
similarly sized mask/bitmap records. The shared screen-point receiver keeps its
existing `ScreenPointRecord` view; storage is not transferred to the source pool.

## Axis-aligned view-word reset

The already accepted twelve-instruction path `$FCFE..$FD3E` clears six
non-diagonal `viewOrientationWords` cells, sets its three diagonal WORDs to
`$3FFF`, and tails to `BuildDoubledViewBasis`. `ResetAxisAlignedViewWords`
describes those stores without claiming an exact unit matrix, reset angles or
translation. The accepted return-only stage at `$14DE4` is named for its actual
single RTS and retains its existing caller; this does not admit raw RTS matches.

## Remaining proof boundaries

The static contract checks 63 accepted instructions across these ingress/reset
spans. It does not settle the four state-derived model callbacks, the mutable
scenery callback or count/backup provenance, the 12-byte producer/10-byte scanner,
or current stack/IRQ/music and Copper/DMA lifetimes. No original disk image or
runtime witness is present in this member-only workspace. The same checkpoint also closes the independent scenery
window and frame/status source chains; see the current coverage map.
