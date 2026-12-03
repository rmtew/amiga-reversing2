# Presentation during the following scenery interval

The [filtered bus receipt](foft-scenery-following-presentation-bus.json) reuses
the complete four-frame slot sidecars from the
[natural count/snapshot run](foft-scenery-count-ownership-observation.json).
It adds no emulator run, inputs, snapshot load or guest writes. The existing
`read_bus_partitions` rechecks the same frame metadata, sidecar hashes and exact
extents for each projection. Both bounded partitions retain every matching
record; no sample drop or omitted match is reported.

The first profile frame, 10481, is partial. Positive comparisons below use the
three complete frames 10482–10484, not a presumed alignment with the earlier
arming stop at 10480. No instruction identity is inferred from frame-boundary
PC samples.

## Actual list and bitplane reads

In each complete frame, Copper transfers cover eighteen WORDs at
`$6F000..$6F024`: eight pointer MOVE pairs and the `$FFFF/$FFFE` terminator.
The eight register-action records supply pointer LONG values
`$70000/$72000/$74000/$76000`. The corrected decoder treats their instruction
source addresses as reads, retaining the separate register-write attempts.
It does not claim RAM writes to the Copper list.

Four independent 40-byte projections observe bitplane channels 1–4 reading
the first twenty WORDs from those four roots in every complete frame:
**240 actual DMA read records**, width two, matching the channel subtypes.
Pixel values and raw sidecars remain private. This establishes sampled fetch
addresses, not the visible picture, complete frame output, software buffer
exclusivity or an arbitrary display mode.

No read of the interior `$6F024` COP2 entry occurs in this capture. That is a
bounded negative result consistent with the observed early terminator, not
proof that COP2 never runs. There is no CPU write to either the copied list or
its 76-byte template view in this interval.

## Selector, vector and wait flag are different observations

Every observed pair of selector WORD reads reconstructs `$8000`; no write to
the four-byte selector is recorded. The observed selector and displayed plane
roots differ, as the source's old-draw-bank presentation protocol allows.
This capture does **not** observe that protocol's toggle or list copy. Shared
overlays and other writers are not excluded globally.

Three CPU vector reads, two WORDs each at `$6C/$6E`, reconstruct `$10880`.
Three later WORD stores write zero to wait flag `$16E6`. The slot records
do not attribute those stores to instruction PCs. A zero store alone does not
show that foreground presentation was waiting: the recognized VBlank epilogue
clears that flag unconditionally.

| Frame | Last Copper pointer action | Level-3 vector WORD reads | Wait-flag zero store | First selected bitplane read |
| --- | --- | --- | --- | --- |
| 10482 | row 0, hpos 32 | row 0, hpos 37/39 | row 10, hpos 76 | row 44, hpos 57 |
| 10483 | row 0, hpos 32 | row 0, hpos 73/75 | row 12, hpos 116 | row 44, hpos 57 |
| 10484 | row 0, hpos 32 | row 0, hpos 25/27 | row 10, hpos 64 | row 44, hpos 57 |

These positions establish recorded event order only. The vector reads and
Copper activity interleave differently across the samples. No universal
IRQ-before-Copper order, handler branch, callback effects or source timing
contract is inferred. Audio DMA also occurs in the full sidecars, but does not
by itself prove music tick/callback identity or which sound is playing.

## Recheck and remaining connected proof

The JSON contains explicit `partition_ranges` and hashes for all four sidecars.
With the privately retained profile directory, call
`read_bus_partitions(directory, receipt['partition_ranges'], 4)` from
`amiga_reversing.tools.copperline_bus_trace`; require the same frames, hashes,
counts and zero omissions. Its `copperline-1.0.0-address-v2` marker distinguishes
these results from the earlier raw-flag-derived receipt.

The source checks, 516 runner/profiler tests with two opt-in skips, exact
native/vasm members, all five independently re-decoded placements and 37
unchanged assets are recorded in the linked checkpoints. This projection
changes no generated source and does not promote original-disk runtime to a
source-built-disk runtime test.

The next discriminating observation is a natural call to
`WaitIrqAndPresentDrawBuffer` (`$B422`), its actual BYTE flag set, the writer
that clears it while foreground waits at `$B428`, and then the `$B430` bank
toggle through the template/copy into subsequent Copper and bitplane reads.
Normal Hartley control flow calls this helper after its scene and UI layers.
Capturing that handshake is more informative than extending this unchanged-list
interval or treating three unconditional clears as presentation.
