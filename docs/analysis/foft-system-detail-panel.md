# System-detail generation and panel presentation

This source pass connects the generated attribute lookup, panel-mask selection and
the existing counted-glyph display. [The verification receipt](../validation/foft-system-detail-panel.json)
pins the source revision, exact byte/disk proof and paired native metrics. No game
run, visible-output result or gameplay change is claimed.

## Attribute lookup and selector boundaries

The generator at runtime $1F804 starts the six-row lookup at $1FC8C, reads the six
contiguous attribute WORDs at $1FD50 in order, and adds one WORD per 32-byte row.
The rows are starport, diameter, atmosphere, unscaled water, population and
government; each row has sixteen indexed signed adjustments. Normal completed
producers bound starport to 0..5, atmosphere to 0..13, water to 0..10, population to
0..10 and government to 0..13. Diameter is freshly 1..15 only when the selected
countdown matches; selected zero can retain it. Therefore neither a global table
index bound nor purity in the seed follows. The water field is multiplied by ten
only after technology accumulation.

The draw reader uses the starport index for six eight-byte glyph pointer/LONG-count
descriptors at source $1E86A..$1E89A. The following eight bytes also resemble one
NONE descriptor, but stay outside this bounded reader. Atmosphere selects the
fourteen descriptors at $1E6FE..$1E76E; entries 12 and 13 use the same INSIDIOUS
stream. Do not merge distinct descriptor addresses with shared target storage.
Nine static ten-byte label records and two auxiliary records are already typed;
those records are reused, not claimed as new typing.

## Panel-mask branch and text contract

The sixteen descriptor streams use WORD offsets into the existing five-row glyph atlas.
Bit 0 CIVIL WAR; 1 INTERSTELLAR WAR; 2 ECONOMIC CRISIS; 3 MILITARY BASE,
4 PIRATE STRONGHOLD; 5 MINING BASE; 6 RESTRICTED ACCESS; 7 WATER WORLD,
8 ROBOT WORLD; 9 PLAGUED; 10 RADIOACTIVE; 11 HIVE COMMUNITY; 12 DESERT WORLD,
13 UNDERGOING SERRAFORMATION (original S glyph, not corrected); 14 GALNET REPEATER,
15 PRISON PLANET. $008C selects S; $0091 selects T in the pinned five-row atlas.
The reader tests mask bits 0..15 in increasing order and consumes the corresponding
pointer/count record, advancing the glyph row by 7 after enabled entries.

Generator branch observations, not classifications of arbitrary mutable state:

* War selection needs mapped random value 9 and population >= 7. Technology <= 6 exchanges
  interstellar for civil war.
* Water 100, or water 90 with population >= 8, sets water-world. Water <= 10 and
  nonzero atmosphere sets desert-world.
* Diameter <= 4, technology <= 4 and population >= 8 sets economic crisis.
* Airless selection initially sets robot-world; population/technology can replace
  it with military-base, then population < 3 replaces that with GalNet repeater
  and filters the accumulated mask with $50C0 before early completion.
* Pirate path checks law 0, population <= 4, technology > 5, atmosphere 5..6; it filters
  with $1090 and returns to the common store.
* Mining and restricted/plague/radioactivity predicates contain four exact reads
  of the high WORD of the first atmosphere descriptor pointer. This is initially 1,
  not the atmosphere index, and must remain named as descriptor memory.
* Hive uses population > 8, technology >= 7, diameter < 4.
* The last candidate uses population <= 3, diameter >= 7, atmosphere 7. It sets bit 13
  then ANDs $90C8, which immediately clears bit 13. Starting from D6=0 and the
  enumerated operations, this completed local producer leaves bits 13 and 15 clear.
  This is not a global write-exclusion, a reachable symptom, or a proposed fix.

The ordinary display consumes the shared stored mask later, not the live D6.
Static descriptor identities, selector bounds and branch algebra do not establish
visible pixels, frame timing, later alias exclusion or player-visible defects.

## Paired native counts

The retained preimage has the exact prior member revision and payload. The
native backend, scorecard/inventory definitions and non-report compiler inputs
are unchanged; only the three report implementation/test files differ in the
pinned framework inventories. The stricter whole-report history retains that
implementation break rather than silently connecting it.

| Main measure | Before | After |
|---|---:|---:|
| Native unclassified ranges | 219 | 218 |
| Native unclassified bytes | 14,074 | 13,890 |
| Supported record-layout bytes | 43,862 | 44,054 |
| Blocks with no recorded synchronous inbound | 12 | 12 |
| Generic labels | 1,546 | 1,531 |

All 184 newly classified bytes are inside the technology owner; no new unknown
bytes appeared. Its other 8 bytes were already recognized, so the supported
record-layout increment is 192 bytes. Generic labels include ordinary generated
branch/fallthrough labels; this population is not the earlier filtered naming
candidate list. Naming is not a reviewed-code byte measure. No-inbound does not
mean dead or unexecuted. Boot and Music5 counts are unchanged, and the music9
view is counted only through its Main owner.

## Durable source and remaining limits

The six lookup rows use the shared `SystemTechAdjustmentRow` contract: 32 bytes,
sixteen WORD columns named for their input index. Row order supplies the
attribute role; the type does not claim every mutable index is valid. The
checked record contract renders all 96 fields as WORDs. The two original LONG
footprints and mixed BYTE facts remain in the unchanged imported baseline and
append-only history; no suppression or import deletion was used to obtain the
presentation. Source review verifies the complete 192-byte span and all original
instruction operands.

The mask continuations have names tied to their actual text selection and
conditions, including the airless/military/repeater exchange and early mask
filters. They remain internal continuations of `GenerateSystemDetailState`,
not separately admitted function roots. Descriptor roots now distinguish
starport, atmosphere and panel flags. Flag target names describe the exact text,
including the original `SERRAFORMATION` spelling; they do not assert a live
classification of the world.

If the first atmosphere pointer WORD retains its image value 1, the mining
branch's descriptor comparisons take its low arm, the restricted/plagued
range test fails, and the radioactivity parity test skips its setter. These are
conditional source results. The pass does not exclude every later alias/writer
or replace those operands with atmosphere. Likewise the bit 13 self-clearing
mask is an exact local result, not a played symptom or a proposed repair.

The next meaningful ownership boundary is the contiguous attribute state used
by the market/scenery callers: six technology inputs, result, law, selected body
and mask have distinct temporal roles. A larger record declaration needs its
own accepted owner context and validated widths. The unproved global diameter
freshness, later state preservation and neighbouring seventh starport descriptor
remain explicit; none is hidden behind a global in-range fact.
