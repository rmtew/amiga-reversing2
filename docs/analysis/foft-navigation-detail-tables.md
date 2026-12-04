# Navigation base layouts and generated system attributes

This pass connects the catalogue's coordinate bases to the generated system
attributes consumed by the map detail display and procedural panel flags. It
builds on [the seed/arrival lifecycle](foft-navigation-seed-lifecycle.md), without
changing game bytes or using a staged N=255 run. The exact source checkpoint,
metric availability, independent verification and static-map export are pinned
in [the validation receipt](../validation/foft-navigation-detail-tables.json).

## Coordinate bases: storage is larger than this reader's use

The three existing 198-byte owners now bind the shared six-byte
`CoordinateTripleWordRecord` as arrays of 33 records. Their explicit source
symbols match the authored owner names; creation of an owner alone had not
renamed them. Each record's x/y/z WORDs are the three stored coordinate-base
components, not a proof of physical axes or handedness.

| Source span, exclusive end | Runtime start | Symbol | Packed record count |
|---|---|---|---:|
| `$151A..$15E0` | `$1D1A` | `systemCoordinateBaseSet1` | 33 |
| `$15E0..$16A6` | `$1DE0` | `systemCoordinateBaseSet0` | 33 |
| `$16A6..$176C` | `$1EA6` | `systemCoordinateBaseSet2` | 33 |

The existing 18-pointer table repeats set 0,1,2 six times. It retains all
addresses and sharing. The recognized generator loads its stored layout
candidate, then replaces D1 with literal 1 before the indexed pointer read.
Only set 1 is selected on that path. Each other set has six references from
this pointer table plus its storage label; this pass found no additional direct
recognized consumer. That is not a global deadness or unused-content claim.

For normal generated last index N=101..255, a base triple supplies
`(N>>5)+1` consecutive output triplets. The reader adds masks 31/15/31 to its
three WORD bases, stores BYTEs and advances the base pointer six bytes after
each group. `floor(N/((N>>5)+1))` is at most 31: at most the first 32 physical
triples are consumed. Record 33 is retained as physical storage, not declared
reachable by this reader. No fixed pointer was converted into a claim that
all 18 slots or all 99 records execute.

## Six-row technology adjustment lookup

`systemTechLevelAdjustments` is source `$1F48C..$1F54C` (runtime `$1FC8C`),
a bounded 192-byte table. The internal loop
`SystemDetailAccumulateTechAdjustment` remains inside
`GenerateSystemDetailState`; it is not a new routine root or entry admission.
It starts A1 at `gSystemStarportTypeIndex`, sets D7=5 and performs six
WORD-indexed additions while A0 advances 32 bytes per iteration:

| Row | Input WORD, in order | Input phase |
|---:|---|---|
| 0 | `gSystemStarportTypeIndex` | generated starport index |
| 1 | `gSystemDiameter` | selected-body diameter, possibly retained if selection is zero |
| 2 | `gSystemAtmosphereTypeIndex` | generated atmosphere index |
| 3 | `gSystemFreeWaterPercent` | still an **unscaled index** here |
| 4 | `gSystemPopulationIndex` | generated population index |
| 5 | `gSystemGovernmentIndex` | generated government index |

Each row physically holds 16 signed WORD adjustments. The government row has
-2 at index 13; WORD addition and original wrapping are preserved. The initial
technology component is a mapped nibble, shifted right once and incremented,
then these six adjustments are accumulated. The result is stored to
`gSystemTechIndex` before water scaling.

Only afterward does the generator multiply the water index by ten and store it
back. The detail display's numeric water read and the later mask predicates
therefore consume a different unit from the table's water input. The existing
name is retained; the phase boundary is explicit in source. Physical row capacity
is not proof that every later mutable attribute is in range or that a selected
body always refreshed the diameter.

The table now has a named bounded owner, but its imported mixed LONG/BYTE
footprints are preserved. A later structural binding must use a fresh accepted
owner context and pass overlap/width validation. It must not hand-split imported
LONGs or overwrite them merely to obtain a six-by-sixteen presentation. No
intermediate apply was used for that optional dependency.

## Stored law value and descriptor-word predicates

The law-level calculation stores D0 to `gSystemLawLevel` and separately clears
the stored WORD if the value is negative. The continuation now named
`SystemDetailCheckTemporaryLawCap` compares D0 with 9 and conditionally subtracts
4 **only from D0**. There is no upper correction write to the stored law WORD.
The immediately following `NextProceduralValue` call replaces D0. This is a
local source consequence, not a played upper-law-level defect or an intentional
patch. The ordinary detail display later formats the stored WORD.

Four panel-mask operands at source `$1F384/$1F390/$1F3A0/$1F414` read the first
WORD at `panelIndexedGlyphDescriptorsB`, source `$1E6FE`. That is the high WORD
of its first `glyphOffsets` APTR, not `gSystemAtmosphereTypeIndex`. The pinned
image pointer is runtime `$1EF6E`, so its initial high WORD is 1. The checks
include comparisons against 5/8, a subtract-five range test and a parity test.
The original operands are retained; the pointer has not been renamed to an
attribute or declared globally constant. No full writer/alias exclusion or
runtime visibility claim follows from this image initializer.

The final mask still feeds the existing sixteen descriptor scan, which draws
a counted glyph stream for each enabled bit. The technology/law numeric readers
and mask reader are established consumers, but this pass does not invent an
intended classification from the suspicious operand or equate a set bit with
visible pixels. The shared generator is not treated as a pure function of its
seed: retained diameter and descriptor memory are separate inputs.

## What the maps measure

The exported F.O.F.T. README uses facts retained by the required independent
regeneration. It does not rebuild to make a chart. Native code ownership,
accepted data/text, authored record contracts and packaged assets remain distinct
from complete semantic understanding or live execution. Overlaps are partitioned
without summing them twice, and music-9 is a shared main-member span.

The preceding publication did not retain full native JSON, so current counts
are the first exact report point and the per-publication gap/block/label delta
is unavailable. The pre-edit profile supplies the accepted-instruction control
only. No primitive-only aggregate was distributed across tiles. Future reports
can reuse this exact snapshot as a preimage when revision, payload, analyzer and
metric identities match.

The real apply's existing profile identifies the same expensive convergence
phase: `collect_control_read_proofs` rebuilds render lookup state and runs platform
passes on each iteration. It must be rerun after new callback entries change
the accepted set. The smallest next measurement is per-pass input/output
fingerprints and subphase timers on a real edit, with a synthetic expanding-entry
negative control. The current aggregate timings do not justify skipping a pass,
a whole-analysis cache, or a performance claim; none was implemented here.
