# EDI memory images and user-disk directory ownership

This unit follows EDI text storage and LOAD/SAVE callers through the original
user-directory, allocation, catalogue and track I/O routines. The large remaining
raw spans here are **storage**, not executable entries. No code root is added.
The [receipt](../validation/foft-edi-user-file-ownership.json) records exact facts,
source identities and the independent original-image rebuild. That rebuild is
not a live user-file round trip; no game, format, save or load was executed.

## Caller-to-storage map

- `SCPEditorStoreTextRecord` computes a slot address from fresh input scaled by
  32, stores that address in the program record, copies 31 input bytes including
  their prefix, then appends NUL. It does not use program-line count as the slot
  number or establish a valid live index.
- `fSaveCommand` serializes from `scpTextLineSlots`: 3,924 bytes plus sixteen
  times a **zero-extended WORD** program-line count. `fLoadCommand` gives that
  same base to `LoadUserDiskFile`. The loaded bytes are not parsed or relocated
  into a different file representation.
- `fCatCommand`, erase, SAVE and LOAD independently read the shared user-directory.
  Format initializes it; SAVE appends an entry; erase replaces a removed entry
  with the last entry. The existing fourteen-byte `UserDiskEntry` type already
  describes the readers and is now bound to its actual backing array.
- The loaded-directory signature check, name lookup, logical byte count, track
  chain and physical writer have different contracts. None is a substitute for
  validating the other parts. Existing error, SR and hardware sequences stay
  unchanged.

All offsets below are Main source offsets; runtime addresses add `$800`.
This pass binds physical extents proved by original storage and actual access
widths, not capacities manufactured from incoming values.

## The serialized EDI memory-image prefix

| Source span | Bytes | Contract |
|---|---:|---|
| `[$37756,$383D6)` | 3,200 | 100 physical `SCPTextLineSlot` records, stride 32 |
| `[$383D6,$383DA)` | 4 | Reserved LONG, now `LongValueCell` |
| `[$383DA,$38566)` | 396 | Existing 99-cell label-pointer owner, unchanged |
| `[$38566,$386A6)` | 320 | Existing string workspace, carried by file I/O but not newly typed |
| `[$386A6,$386AA)` | 4 | Existing program-line count and editor cursor WORDs |
| `$386AA` onward | Variable | Existing sixteen-byte program records, owner unchanged |

The difference `$386AA-$37756` is exactly 3,924. Thus the serialized prefix
ends at the program-record base. The existing program-record backing view is
8,000 bytes (500 physical records); that is not a runtime guard on the WORD
count used by SAVE. The file is a memory image of this fixed layout, including
address-bearing state, not a newly designed portable format.

`SCPTextLineSlot` has `inputBytes` as a fixed 31-BYTE span and
`appendedTerminator` as one BYTE. The existing checked BYTE-span convention
represents those bytes directly; no thirty-one-field workaround, forced string
interpretation or new renderer is needed. A fresh editor write appends zero,
but loaded files and aliases can change it. The first span can contain early
NUL and old buffer contents after it; it is not asserted to be 31 visible text
characters.

The reserved LONG belongs to the file prefix. `fNewCommand` clears it plus the
99 label LONGs, then resets count and cursor. It does **not** erase text slots,
program records or string workspace. Both EDI wrappers use NEW after a normally
returned I/O error, so that path is not a memory-image rollback or a full erase.
No existing pointer-cell interpretation, program-record type or register seed
was replaced by these new storage owners.

## Directory image, entry array and track prefix

Resource 3 describes a read of 2,408 logical bytes from track zero into runtime
`$3F6EE`, the `userDiskEntries` base. Its source layout is:

| Source span | Bytes | Contract |
|---|---:|---|
| `[$3EEEE,$3F7AE)` | 2,240 | 160 physical `UserDiskEntry` records, stride 14 |
| `[$3F7AE,$3F84E)` | 160 | Declared `UserDiskTrackLink` BYTE cells, logical tracks 0..159 |
| `[$3F84E,$3F850)` | 2 | Carried storage bytes, purpose unassigned |
| `[$3F850,$3F856)` | 6 | Existing entry-count WORD and DIRA signature LONG |

The chain area is physically 162 bytes. Only the 160-track prefix is bound;
calling the other two bytes padding or extra track cells would add an unproved
purpose. `FormatUserDisk` formats tracks 0..159, clears all 2,408 logical image
bytes, then sets DIRA and marks chain cell zero `$FF`. Zero denotes a free
cell; `$FF` serves as terminal/reserved. These scalar BYTE roles do not make
the chain an address pointer table or prove that loaded links stay in range.

The exact existing `UserDiskEntry` type is reused without changes:

| Offset | Size | Field/actual use |
|---|---:|---|
| `$00` | 4 | `byte_count`: LONG supplied from D6 by SAVE and used as remaining length by LOAD |
| `$04` | 8 | `filename`: fixed BYTE span, written/copied as bytes and two LONG chunks |
| `$0C` | 2 | `start_track`: WORD consumed as LOAD's initial track; SAVE writes it on each track iteration |

The physical 160-record extent is not an authored range for the live directory
count. `ReadUserDiskDirectory` checks DIRA but does not validate count, names,
lengths or links. Find advances by 14 using that count; erase copies three LONGs
and one WORD from the last entry, then clears that record and decrements count.
Existing name matching stops successfully at a stored NUL, so it can accept a
stored-name prefix rather than require equal lengths.

LOAD masks the initial track and each subsequent chain BYTE to 0..255. That is
not proof of 0..159 or of a bounded chain. It stops from the remaining byte count,
not from recognizing `$FF` as a terminal. The new declaration does not suppress
any such accesses, manufacture a capacity check or close wider aliases.

## Logical lengths, physical writes and retained cursors

`Write6000ByteTrackFromA0` remains a 6,000-byte physical operation. The general
`WriteUserDiskTracks` loop also writes a full track when its logical D1 remainder
is shorter. EDI SAVE advances A5 by 6,000 between chunks; LOAD sets a resource
read of at most the remaining 6,000 bytes and advances its destination by 6,000.
Neither a padded source nor sufficient caller storage is proved merely by the
logical length. This pass changes no padding or disk format.

First-free SAVE scanning starts at chain cell 1 and tests only cells 1..158;
reaching 159 after increment takes the refusal path. In the continuation scan,
D5 increments **before** `(A1)+` is tested. A1 is then backed up, A2 retains the
previous cell, and the original two BYTE stores write through those two pointers.
The terminal commit writes `$FF` through retained A1, not an address recomputed
from D5. Keep the logical track number and chain-cell cursor separate.

A local source trace illustrates why that distinction matters. Assume a freshly
formatted empty directory, zero data-track links, successful normally returning
I/O helpers and no other writer of this state:

| Source point | D5 / physical track | Stored `start_track` | A1 chain cell | Relevant chain write |
|---|---:|---:|---:|---|
| First data write | 1 | 1 | 1 | None yet |
| Continuation selection | 2 | 1 | 1 after back-up | Cell 1 becomes 2 through retained A2 |
| Second data write | 2 | 2 | 1 | The same directory field is written again |
| Two-chunk commit | 2 | 2 | 1 | Cell 1 becomes `$FF`; cell 2 remains zero under these premises |

A one-chunk commit instead leaves `start_track=1` and cell 1 `$FF`. The two-chunk
case is the signed positive length range 6,001..12,000; EDI count 130 gives
3,924+16*130=6,004 as an arithmetic lead, **not a played editor/save route**.
According to LOAD's source it would consume the stored track and subsequent
links, but no actual track readback or user-visible failure is claimed here.
The exact helper memory effects and a natural user-file round trip would have
to be observed before promoting this conditional trace to a runtime conclusion.
The source's existing-name SR-pop path is also retained verbatim; no repair is
included.

## Catalogue presentation and error boundaries

`fCatCommand` uses the stored count, copies eight filename bytes into a shared
positioned text row, and calls `DisplayText1`. It does not first test the error
flag returned by `ReadUserDiskDirectory`. LOAD likewise performs name lookup
without checking that flag first. A signature/read failure therefore does not
prove that consumers avoided the prior shared contents.

Only the catalogue row's position WORDs and eight copied name bytes are bound:
`UserDiskCatalogueRowPrefix`, `[$2FAD8,$2FAE4)`, twelve bytes. The following 32
bytes stay unassigned. Their initial zeros do not establish a global NUL or
scratch-lifetime invariant. No forced full string or 44-byte record is created.

## Scope and remaining work

Five bindings cover 5,616 storage bytes, 422 records and 844 field instances,
including the BYTE spans. These repeat ten field definitions (seven new and
three in the reused directory type); they are not 844 distinct named fields.
Four new types reuse the established representation;
`UserDiskEntry`, the directory header, label-pointer and program-record owners
remain unchanged. Thirteen existing formatting/catalogue labels and twelve
purpose comments connect the same source-level callers, loops and returns.
No instruction, code root, register value, gameplay behavior, protection or
asset is changed.

The lost-ship action initializer at source `$29AC8` stores the packed WORD pair
4/40 as LONG `$00040028`. The new chain field at source `$3F828` has that same
runtime address, but the initializer does not take its address. An explicit
numeric presentation keeps these distinct contracts readable. The generic
symbolized-immediate fix retains the native operand identity, existing data
facts and journal history; it does not infer or admit a pointer relationship.

The 320-byte string workspace, two chain bytes, 32-byte catalogue tail and all
overview gaps/tails retain their prior status. Loaded data validity, helper/IRQ
memory effects and real user-file I/O remain unproved. The remaining shop
callback at source `$32548` has a direct Stores dispatcher lead, but was not
admitted by appearance or adjacency during this file-persistence pass.

Native timing counters are nested: `control_discovery_seconds` encloses
`control_read_proof_seconds`, which accumulates all proof passes. The loop in
`m68k_analysis_facts_v2.c` separates those passes with callback seeding, a
reachable fixed point and accepted-byte/reference rebuilding. Existing counters
do not fingerprint per-pass inputs, so they do not prove redundant work or
justify skipping a pass. The resident pre-edit artifact's cached construction
profile is historical when `reused=true`; it is not new preparation cost on
each query. Measurements below use this real edit and final gate only.

## Source review and publication counts

Review caught the packed scalar `$00040028` in the accepted lost-ship action
initializer being rendered as a coincident track-cell address. A separate
regression-backed framework correction exposes checked numeric presentation
for native immediate elements. One ordinary scoped hex fact restores the scalar
meaning; the directory facts and prior journal remain intact. This required a
second checked apply, not a hidden edit to generated source.

| Main measure | Before | After | Delta |
|---|---:|---:|---:|
| Unclassified ranges | 216 | 214 | -2 |
| Unclassified bytes | 10,504 | 4,891 | -5,613 |
| Supported record-layout bytes | 46,288 | 51,904 | +5,616 |
| Blocks with no recorded synchronous inbound | 15 | 15 | +0 |
| Generic labels | 1,398 | 1,385 | -13 |
| Resolved typed operands | 7,281 | 7,282 | +1 |
| Unresolved typed operands | 239 | 245 | +6 |

The renderer correction changes backend identity. The report preserves that
comparison break; these paired values describe the pinned artifacts and are not
a continuous same-analyzer trend. No-inbound is not deadness, and generic labels
include normal branch/fallthrough labels. Layout extents are not reviewed-code or
runtime-byte totals. Existing artifacts supply all counts without another build.
