# Checked reconstruction of the ordinary model receiver

The [actual-entry witness](foft-object-entry.md) and a fresh normal cold boot
now connect the ordinary object producer to reconstructed `$26D7C` source.
The [compact receipt](foft-object-receiver.json) separates the runtime revision
from the later source-classification revision. Original guest bytes, disk,
ROM and captures remain private.

## One observed entry, normal native discovery

After the interrupted executor disconnected, the owner revision, journal head
and generated listing were unchanged, and no classification result existed.
The same inspected, still-current command was submitted once to the restarted
Restore server. `row.seed.code` declares the existing `fShipUnknown1` entry at
source `$2657C`, with unknown incoming registers. The shared command validates
its source/member identity and ownership, preserves the imported name, and uses
the normal native code/data and exact assembly checks. It does not seed the
observed count or install a runtime breakpoint at raw code.

From that entry, native discovery recovers **476 instruction lines** across the
entry and three directly called geometry helpers. Previously these instructions
were emitted as raw bytes. The existing orientation and scale/vertex types now
resolve their operands automatically; no per-instruction references were added.
The original inline face and edge data remain data. The historical comment
calling the body unresolved predates this classification; the imported model
identity remains unresolved, but the body is no longer raw.

The complete source chain is:

- The three mutable prefix WORDs feed `BuildModelViewCoefficients` and
  `BuildModelSignedScaleTable`.
- A signed comparison of block 8's `valueShift8` and `negatedShift8` selects
  either helper order `$27046 → $26DD4 → $272B6` or its reverse. The central
  helper stays in the middle. This establishes source ordering, not a global
  geometric facing or visibility claim.
- Each helper writes X/Y/Z WORDs for twelve ten-byte projection rows, using
  the existing scale blocks and draw-input coordinates. D0=110 supplies the
  last row offset to `ProjectViewCoordinateRecords`.
- `$26DD4` passes D0=9 and the 120-byte list at `$26FCE` to
  `DrawProjectedPolygonFaces`: ten original four-vertex face records.
- `$27046` and `$272B6` share the 60-byte edge list at `$2727A`. Each DBF loop
  starts at 14, consumes fifteen pairs of WORD offsets and reads screen
  coordinates at row +6/+8 before `DrawClippedLineOnFourPlanes`. A6 and D7
  are saved around each line call. Their common list does not merge their
  different coordinate producers or confer a larger scratch allocation.

The twelve written rows are a caller-specific projection use, not an extension
of the separately declared one-row storage owner. In particular, the captured
A0 at return is `$769C8`, not the matrix root `$EEB0`; it remains unbound.

## View and backup at three endpoints

The exact same original controls, plus eight bounded read windows, capture
256 bytes at each of `$E816` and `$EB16` before JSR, at its actual entry, and
at normal `$E810` return. The existing CPU stack-write observer supplies the
middle endpoint. There are fifteen reads per call/return capture, each at most
64 bytes; the runner's existing limits remain unchanged.

This invocation has N=1 at all three endpoints. Both complete 256-byte windows
match at all three endpoints; their actual `16*N` prefixes also match each
other and have no changed offsets. The 64 saved outer frame bytes agree at
return. The receipt retains differences and changed counts on other inputs;
missing or oversized windows are refused rather than clipped.

These are three samples across a naturally executed call. They do **not** prove
continuous exclusion of IRQ/DMA or transient writes, a global count bound,
closure of the other mutable callback values, or preservation on every path.
The code classification is supported by the independently observed transfer
and checked native decoding, not by endpoint equality.

## Remaining connected work

The observed ordinary callback now has a source-visible transform, projection,
polygon and line chain. Next, carry this newly accepted body through the
existing effect summaries to distinguish its direct scratch writes from
transitive raster, sound and IRQ effects. The source-specific twelve-row use
must stay separate from backing allocation and lifetime. The four general
state-derived callback transport obligations and mutable count bounds remain
open. The established natural multi-row scenery witnesses remain valid but do
not turn the distinct 12-byte producer and 10-byte scanner into one layout.

## Verification at the reconstructed revision

At revision `2b80333f226489ba29fc32e9a5022930ff63c7ec9286925dd4828351dd8ccf35`,
deterministic regeneration matches all three source packages, native and vasm
match all independent members, and shared music-9 matches its main-owner slice.
Four direct and one embedded placement are rebuilt with complete write coverage;
287 regenerated sectors independently re-decode, and the template-backed IPF
is byte-identical to the pinned original. All 37 INCBIN assets are unchanged.
The normal outputs-repository build command also reproduces its three FoFT
payloads. These build checks are separate from the earlier natural callback
observation and do not prove rebuilt-media boot or universal live preservation.

Focused tests: 68 passed. The broader runtime/FoFT selection: 1,814 passed, two
optional skips and the existing missing inert-plan test deselected. The recorded
scalar-footprint `[partial]` and alias/ORG baselines were not changed or rerun in
this selection. Reviewed fact refresh validates the original journal prefix and
re-derives the new effective checkpoint; only one authored code-entry fact was
appended, with no media bytes, private paths or capture arrays added.
