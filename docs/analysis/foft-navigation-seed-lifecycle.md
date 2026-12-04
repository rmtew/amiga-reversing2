# Galaxy seed, catalogue and navigation state

This source pass follows the saved galaxy seed through catalogue rebuild,
map reference insertion, course lock and arrival. It extends the
[map subsystem](foft-rendering-current-coverage.md#galaxy-map-subsystem-transforms-projection-and-restore),
without changing the original game. Source offsets below belong to canonical
Main; its established load mapping adds `$800` for the runtime addresses shown.
The arithmetic result is not an original-game execution witness or a gameplay
bug diagnosis.

## Seed and rebuild ownership

`gGalaxySeed` is a mutable LONG at source `$4DB80` / runtime `$4E380`.
Both the image initializer and reset-template value are zero. Catalogue rebuild
seeds the shared procedural generator from this LONG. System details, placement,
market/mission generation and map designation readers use the same galaxy value;
per-system calls commonly XOR it with a duplicated system-index WORD. The
map's designation display masks it to ten bits, which does not bound the stored
LONG or its other consumers.

The recognized ordinary transition is:

1. Map selection and ordinary course lock store a destination index, a fuel cost
   and three coordinate-cache BYTEs. Closing the map restores its separate saved
   orientation and returns to the caller. It does not rebuild the catalogue.
2. In flight, a hyperspace request needs a locked course and the ordinary mode
   guard before `BeginHyperspaceCountdown`. The shared completion path requests
   destination refresh (bit 0 of runtime `$4E37C`), subtracts the locked-course
   fuel cost and clears course lock.
3. If galactic lock is set, `CompleteGalacticJump` additionally clears that lock,
   adds `$00010001` to `gGalaxySeed` modulo 32 bits, requests catalogue refresh
   (bit 1), and subtracts another 100 fuel. This preserves the original ordering;
   it is not a claim that the common cost is always zero or that total cost is
   uniformly 100.
4. `CheckNavigationSystemRefresh` checks bit 1 before bit 0. Rebuild clears bit 1
   and sets bit 0; destination initialization then reloads catalogue coordinates,
   commits the destination as current system, reseeds and rebuilds system state.
   Ordinary completion does not itself increment the galaxy seed. These are
   dispatch-order facts, not a promise of refresh on the very next displayed
   frame: the enclosing Hartley/mode branches can bypass this dispatch.

`GalaxyMapCheckGalacticJumpKey` checks the input WORD at keyboard offset `$44`,
drive range >=100 and fuel >=100. Its accepted transaction,
`GalaxyMapLockGalacticJump`, sets galactic/course lock and selected range 100.
It does **not** store the destination index or `gLockedCourseFuelCost` there.
These state roles must not be merged just because the displayed range is 100.
No new player-visible fuel judgment is made by this pass.

Other recognized rebuild timing remains distinct: reset invokes rebuild and
arrival after its template copy; startup also invokes them after reset; title
exit invokes them; successful game load saves the loaded current-system index
on the stack, rebuilds, restores that index as destination and initializes it.
Rebuild itself temporarily writes its generated last index to destination.

## Generator inputs and base tables

`SeedProceduralSequenceAndNext` stores the seed and falls through to a generator
step. It does not merely initialize the state. Rebuild's first returned value,
masked by 7, is stored in the WORD `gCatalogueLayoutCandidate` at runtime
`$4E686`. The second returned value supplies the low-byte last index: values
0..100 receive 128; values 101..255 remain unchanged. Hence this producer gives
`N=101..255` and writes `N+1` three-BYTE coordinate triplets.

The reader loads the candidate, then immediately executes `MOVEQ #1,D1` before
indexing `systemCoordinateBaseSetPointers`. Thus the current generator selects
set 1 regardless of the stored candidate. This is not a restored eight-way
layout selection or a claim about intended design.

The existing 18-LONG pointer table repeats the distinct targets in order
0,1,2. It was already typed and symbolic; this pass names it and gives the
existing imported WORD spans explicit bounded owners:

| Owner | Source span, end exclusive | Runtime start | Physical contents |
| --- | --- | --- | --- |
| `systemCoordinateBaseSet0` | `$15E0..$16A6` | `$1DE0` | 99 WORDs, 33 triples |
| `systemCoordinateBaseSet1` | `$151A..$15E0` | `$1D1A` | 99 WORDs, 33 triples |
| `systemCoordinateBaseSet2` | `$16A6..$176C` | `$1EA6` | 99 WORDs, 33 triples |

The generator reads WORD bases at +0/+2/+4, adds masked procedural offsets
31/15/31 and stores the low BYTEs. A base group serves `(N>>5)+1` generated
triplets, then A1 advances six bytes. Across `N=101..255`, the largest consumed
base-group index is `floor(N/((N>>5)+1))=31`. A physically present 33rd triple
is not evidence that this reader consumes it. The other two sets remain
separate shared targets, not aliases of set 1.

These are authored owner names, not new assembly labels: the existing
`abs_0_00001DE0/1D1A/1EA6` labels remain in the rendered pointer list. Owner
creation does not implicitly rename those symbols. Explicit table-symbol
renames are retained with the pending record presentation, not silently claimed
as automatic output or applied in another intermediate transaction.

No record binding was forced. The parent catalog exposes owner creation for
these unowned imported WORD spans, but record declaration requires an accepted
owner context. Their `CoordinateTripleWordRecord[33]` presentation is recorded
as a dependent follow-up; it was not indispensable to this lifecycle pass.
There was no intermediate target apply to obtain that context. The owners now
exist at the final accepted revision; a later collected pass can inspect them
for the record binding. This is deferred presentation, not a missing engine or
a proof that all 33 records are dynamically used.

## The adjacent three bytes and their consumers

The map appends current coordinates after catalogue row N, then projects N+2
points into the already bounded 257-point output buffer. Cursor matching scans
only N+1 catalogue points. At `N=255`, the three append destinations are:

| Runtime byte | Stored value | Existing storage affected |
| --- | --- | --- |
| `$4E686` | current coordinate 0 | layout candidate high BYTE |
| `$4E687` | current coordinate 1 | layout candidate low BYTE |
| `$4E688` | current coordinate 2 | `gLockedCourseCoord0` high BYTE |

The extra projected point fits the output buffer. The input catalogue owner
still ends at `$4E686`; it was not extended across these different fields.

Credible consumers/writers found in this pass:

- The candidate's recognized direct reader is in rebuild; the candidate is
  freshly written first and D1 is replaced with 1 before selection.
- Ordinary course lock writes coordinate-cache BYTEs at `$4E688/$4E68A/$4E68C`
  and separately writes destination and fuel cost. Arrival reads three BYTEs
  from `systemCoordinateTriplets + destination*3`, not those cached bytes.
- Bulk reset, save and load include the seed and all three affected bytes.
  These are real indirect copy/read consumers even though an exact-symbol
  search finds no direct navigation read of the first course-cache BYTE.

| Operation | Runtime span, end exclusive | Subsequent relevant work |
| --- | --- | --- |
| Reset template copy, 4178 bytes | `$4E2C6..$4F318` | rebuild, arrival, encounter setup |
| Normal game save, 6000 bytes | `$4E2C4..$4FA34` | disk/error handling; no cache repair inferred |
| Resource-1 game load, 5120 bytes | `$4E2C4..$4F6C4` | on success, rebuild then loaded-current-system arrival |

The reset template has zero for the seed, candidate and course-cache bytes.
This is an initializer fact, not an invariant during play. A saved cache BYTE
can be loaded; successful load regenerates the candidate, but the examined
arrival path does not reconstruct the three cached course bytes. This does not
establish a functional consumer of a changed cache BYTE. Arbitrary aliases,
unresolved indirect writes and runtime interleavings are not globally closed.

## Arithmetic boundary and remaining decision

WORD-modular evaluation of the pinned generator gives the second returned
value low BYTE `$B8` for seed 0. Along the source-supported arithmetic ladder
`seed = k * $00010001`, the first `$FF` low BYTE is at k=126:
seed `$007E007E`, second return `$0102A4FF`, last index 255. The calculation
accounts for updating procedural state between the first and second steps.
It does not mean 126 jumps have been played or that this state was reached by
a particular player's route. Save/load can also supply the galaxy seed.

The concrete boundary is an adjacent write; a player-facing effect remains
unproved. A staged-seed run would sample the write but would not establish the
missing functional consumer or natural reachability, so none was run here.
Before proposing a patch, find a source-backed direct/alias consumer whose
value matters, or an independently reproducible ordinary-game effect. Do not
expand the input owner, alter the forced selector, or patch the append merely
because the arithmetic reaches the boundary.

The final scoped source and exact-media results are recorded in
[the navigation validation receipt](../validation/foft-navigation-seed-lifecycle.json).
