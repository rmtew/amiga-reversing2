# Boot resources, decoded-track prefix and title presentation

This subsystem pass connects the original 4,000-byte Boot member's resource
catalogue, track reader/recovery state, decoded-sector storage and title/Copper
presentation through its ordinary Main handoff. The existing Boot instructions
were already accepted: **no code root, raw executable range or callback is added**.
The [filtered verification receipt](../validation/foft-boot-resource-presentation.json)
binds the exact facts, generated source and independent disk reconstruction.
No game/emulator run or gameplay/protection change was made in this pass.

Offsets here are **Boot source offsets**; runtime adds `$78000`. Main is a
separate assembly owner. Prior [original-boot observations](foft-original-boot-qualification.md)
remain historical evidence, not new observations from this source pass.

## Resource-to-display and Main handoff

`ConfigureBootTitleDisplay` configures four low-resolution planes, writes the
fixed Copper-list address to COP1LC and strobes COPJMP1. It initializes the reader,
selects resource 0 and calls `LoadBootResource`. The existing three 16-byte
`DiskResourceDescriptor` entries describe:

| Index | Destination | First logical track | Track offset | Byte count |
|---|---:|---:|---:|---:|
| 0, title input | `$58000` | 85 | 0 | 32,000 |
| 1, first Main segment | `$800` | 3 | 0 | 456,000 |
| 2, adjacent Main segment | `$6FD40` | 79 | 0 | 33,472 |

The two Main segments are contiguous and total 489,472 bytes. These are existing
catalogue contracts, not newly inferred physical placements. The independent
media gate checks the actual placements separately.

`CopyBootTitlePlaneWords` executes 4,000 groups of four WORD transfers. It consumes
32,000 source bytes and writes four 8,000-byte planes at `$70000`, `$71F40`,
`$73E80` and `$75DC0`. The next loop copies sixteen palette WORDs to COLOR00 onward.
The eight Copper MOVE records contain the corresponding high/low plane pointers;
two following WAIT pairs retain their separate format. No active-Copper timing
or visible-pixel claim is derived from those programmed values.

The existing sync-track path then reads track 158 to `$800` and checks `$4124`
word separation. `CheckBootSyncWordSeparation` requires the first WORD to match,
then counts intervening WORDs until the next match, without an explicit scan
bound. The original signed subtraction/test of 6,400 and both original failure
paths are preserved. This pass neither changes nor requalifies that mechanism.
After the check, entry loads resource 1, clears the raster DMA enable bit, loads
resource 2, stops drive 0's motor and jumps to `$800`.

## Resource work and track lifetime

`LoadBootResource` copies the selected descriptor's sixteen bytes into the
already-typed `bootResourceWork`, retains its address in A3 and seeks its starting
track. After a successful decoded-track read, it copies
`min(6000 - track_offset, remaining_bytes)` bytes. It updates destination, advances
the logical track, clears the first-track offset and subtracts the copied count.
The original signed comparisons and DBF copy are unchanged; arbitrary mutated
descriptors do not acquire a validity bound.

A failed read takes `MarkBootResourceReadError`, stops the motor, sets the BYTE
at source `$93A` and returns. Ordinary entry does not test that error flag before
continuing. The seven adjacent bytes `[$93B,$942)` have no newly proved ordinary
field contract and stay unclassified. This static ordering is not a played
failure or a proposed fix.

The original `DiskResourceDescriptor` work/catalogue facts and field operands are
retained. A redundant new field-presented declaration made existing A3 field
operands render as raw offsets during source review. Normal journal undo withdrew
its binding and owner before the final disk gate. Both authored actions and their
undo history remain; no imported fact, journal prefix or generated source was
hand-edited. This exception repaired a review regression rather than providing
an intermediate discovery checkpoint.

## Capture, sector validation and recovery

`ReadBootDecodedTrack` clears four completion bytes once at entry. Its accepted
reader/writer chain proves the following contracts:

- `ReadBootRawTrack` programs a 6,076-WORD/12,152-byte capture at `$7A4F8` using
  `$4489` sync and waits for DSKBLK. Index-event polling and motor/seek helpers
  keep their original order; these are programmed operations, not measured timing.
- The raw header track byte is decoded and compared with the current logical-track
  WORD. A match begins three sector-record attempts at 4,040-byte stride.
- `DecodeBootMfmByte` masks its result to 0..255. The following signed `BGT 2`
  therefore admits only sector IDs 0, 1 or 2. Already-seen sectors are skipped.
- The checksum loop XORs 2,000 encoded WORDs. Only a matching checksum reaches
  `AcceptBootDecodedSector`, which decodes 2,000 bytes to decoded base + ID*2,000
  and sets that sector's flag to `$FF`.
- Completion compares the four-byte flag aggregate with `$FFFFFF00`. The fourth
  BYTE belongs to that comparison and initial LONG clear; it is not a fourth
  sector. Success and failure return the aggregate in D1 and 0 or -1 in D0.
- Separate recovery, capture and three-record loop WORDs govern retries.
  `RecoverBootTrackPosition` saves the current track, recalibrates, stops/restarts
  the motor and seeks the saved track. It does not clear already-set sector flags.

`SeekBootLogicalTrack` chooses a side from bit 0 and derives the cylinder by
shifting. Its signed `>=160` return occurs after the side write. The ordinary
catalogue/entry inputs are known; a global nonnegative mutable-track invariant
is not established.

### Recalibration has a concrete decoded-buffer alias

At source `$602`, recalibration loads A4 with current-track storage `$7889C` and
clears that WORD. At `$608`, `BCLR.B #2,$100(A4)` consequently writes **one BYTE at
`$7899C`**, decoded-buffer offset `$5A`. It is not a CIA write. This follows from
the actual retained A4 value and displacement, without a global alias hypothesis.

The recovery path can reach that write while retaining sector-seen flags. Thus
flag completion alone is not a proof that all decoded bytes survived recovery
unchanged. This pass records the exact write and state boundary; it does not claim
an observed corrupted load, a reachable player-visible defect or a repair.

## Bounded data ownership

| Boot source span | Declared storage / actual consumer |
|---|---|
| `[$1C8,$1CC)` | Four completion BYTEs: three sector flags and the low completion byte |
| `[$898,$8A2)` | Five reader WORDs: recovery budget, saved track, current logical track, capture budget, sector-record countdown |
| `[$8B2,$8D2)` | Eight four-byte Copper register/value MOVE records |
| `[$8D2,$8DA)` | Two four-byte Copper WAIT match/mask records |
| `[$91A,$93A)` | Sixteen 12-bit color values stored as WORDs |
| `[$93A,$93B)` | Separate resource-read error BYTE |
| `[$942,$FA0)` | 1,630-byte member-backed initial decoded-buffer prefix |

The decoder's three output windows are runtime `[$78942,$79112)`,
`[$79112,$798E2)` and `[$798E2,$7A0B2)`: 6,000 bytes in total. Boot ends at
`$78FA0`, so only the first **1,630** output bytes have backing in this member;
the remaining **4,370** lie beyond it. The declared prefix is a BYTE array, not a
6,000-byte allocation or a declaration of the initial bytes' artwork/record
semantics. The decoder and resource-copy paths can pass its end at runtime.
No allocation, independent larger owner, continuous lifetime or integrity claim
is transferred from this partial backing.

Seven retained bindings cover **1,717 bytes**: the plain 1,630-byte buffer prefix
and 87 bytes of flags, state, Copper commands and palette. Six type definitions
are new in Boot; the original resource descriptor remains in use. The native
record-layout metric includes these byte-array containers and therefore must not
be read as 1,717 bytes of rich semantic records.

## Why this unit, and what stays open

The two largest Main gaps are the reviewed 580-byte tails after the 420-byte
panel-transition captures. Accepted loops consume 21 x 5 x 4 bytes from their
respective bases; no reader in this pass justifies extending those typed prefixes.
The separate 462-byte Main gap has no recorded direct symbolic operand reference
in the retained inventory. Neither observation implies deadness or excludes
computed aliases. Main's unknown bytes and all its source/owners stay unchanged.

Boot's remaining raw spans `[$31E,$4E2)` and `[$6B8,$7E8)` total 756 bytes. Their
bytes resemble additional disk-write/encoding bodies, but no ordinary accepted
call/entry has been established here. The retained Main, Boot and bank-5
runtime-reference/address-observation inventories contain no references into
those two ranges; computed/unknown aliases are not excluded. They are not promoted from adjacency or
linear decoding. Together with the seven-byte gap, they remain the concrete Boot
unknown boundary. Wider track-workspace ownership, asynchronous writers and live
DMA/Copper ordering require separate evidence.

## Verification and iteration cost

The final source review requires all 367 accepted Boot instruction mnemonics in
the original order, unchanged Main/music sources and all 37 unchanged INCBINs.
No new code roots are authored. The ordinary scoped member mutation checks both
assemblers before acceptance; a separate final full-media gate authenticates
physical placement and rebuilt-disk equality.

Cheap catalog/codec checks preceded submission. An initial candidate was rejected
because owner and struct names differed only by case, making generated field
labels collide with constants. It left revision/journal unchanged. The collection
now checks those generated names case-insensitively. The immediate/address filter
also reviews all 367 accepted instructions; its sole match is the actual COP1LC
pointer, not a scalar collision. The redundant work-owner review repair above
uses two ordinary undo operations and is reported separately from final validation.

No native benchmark, emulator replay, web-viewer change or report-only rebuild is
performed. Static elapsed-UTC history is refreshed only from already-retained
export commits, with the current export's own timestamp pending until a subsequent
normal publication. The receipt records actual stage times and comparable member
counts; two known unrelated baseline failures are listed separately rather than
rerun against unchanged implementations.

## Publication counts

| Boot native measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 6 | 3 | -3 |
| Unclassified bytes | 2,472 | 763 | -1,709 |
| Supported record-layout bytes | 0 | 1,717 | +1,717 |
| Blocks with no recorded inbound | 0 | 0 | +0 |
| Generic labels | 60 | 32 | -28 |
| Resolved typed operands | 10 | 14 | +4 |
| Unresolved typed operands | 1 | 4 | +3 |

Main remains at 4,549 unclassified bytes; all its listed metrics are unchanged.
Boot comparison identity: comparable. The native layout total includes
the 1,630-byte primitive buffer prefix. These are classification/typing measures,
not a completion percentage or new runtime proof. Existing historical identity
breaks remain explicit.

The prior zero record-layout-byte metric does not mean the existing descriptor
struct annotations were absent: that metric counts native bounded layout
ownership, not every legacy struct seed. Four typed-access obligations remain.
The old dynamic catalogue index is unchanged; two sector-ID-indexed flag accesses
are not automatically named by native propagation, despite the source-level
0..2 guard, and recalibration's byte write is outside the reader-state struct.
That last access remains a field-gap diagnostic rather than an invented field.
No premise is added just to clear these presentation obligations.


## Follow-up: raw write/encoding families remain unadmitted

The [inventory follow-up](foft-inventory-display-ownership.md#why-the-raw-boot-and-music5-leads-remain-bounded)
checks both raw families across the retained member references and aligned LONG
candidates. Their internally connected write/encoding instruction shapes still
have no ordinary external entry. Candidate `$774`/`$7A8` would write/read six
bytes before the admitted decoded base, but do not justify typing those bytes.
The accepted failure-clearing loop can overwrite the gap too; it supplies no
reader or record-layout contract. The one Main candidate-address literal is
bitmap storage, not a called pointer. No Boot facts, source, assets or counts
change in that follow-up: 756 code-shaped bytes and seven gap bytes remain
unclassified, without a dead-code or intentional-opaque-media assertion.
