# Ordinary model: raster and interrupt write frontiers

This continues the [checked receiver reconstruction](foft-object-receiver.md)
at the same canonical owner revision. No source annotation, game byte, asset,
code admission or target export changes in this pass. The
[compact receipt](foft-object-raster-writes.json) distinguishes fixed software
stores, caller-scoped projection views and open alias/device effects.

## Checked source, not inferred purity

The fresh native snapshot has 31,092 accepted instructions: the previous 30,616
plus the 476 recovered receiver instructions. Every retained instruction's bytes
match the complete hash-authenticated main member. The audit reuses the existing
native CFG/write inventory; it adds neither another decoder nor a target-set
assumption. Its roots are the observed `$26D7C` entry, polygon/raster/edge/line/
mask helpers, and the four directly source-installed interrupt entries.

| Root | Reachable accepted instructions | Fixed store operands | Open explicit store operands |
| --- | ---: | ---: | --- |
| Observed model `$26D7C` | 1,308 | 122 | 133 register, 6 indexed, 8 stack |
| Polygon faces `$19824` | 320 | 34 | 25 register, 2 indexed, 2 stack |
| Raster `$15E60` | 274 | 33 | 25 register |
| Mask blit `$183A0` | 82 | 29 | none |
| Line draw `$1916E` | 239 | 59 | 2 stack |
| Edge builder `$15FF4` | 65 | none | 5 register |
| Source VBlank entry `$10880` | 645 | 32 | 156 register, 1 indexed, 5 stack |
| Source keyboard entry `$10AE4` | 44 | 6 | 3 register, 1 indexed, 4 stack |
| Source audio acknowledge `$4F458` / `$584DE`, each | 10 | 3 | 1 stack |

These are overlapping graph frontiers, not additive function sizes or path
execution counts. No fixed direct/PC-relative non-bulk store in these frontiers
intersects the view `$E816..$E916`, backup `$EB16..$EC16` or count WORD `$4E726`.
The model frontier's fixed stores comprise 45 Chip RAM operands and 77 custom
register operands. Programming a blitter register is not itself a framebuffer
RAM write. The inventory does not silently count register/indexed or MOVEM
receivers as fixed, and encoded high addresses need an explicit bus mapping.
Implicit JSR/BSR and interrupt-frame writes are not counted as explicit operands.

No non-return edge is unresolved within the model's accepted graph. This does
not cover exceptions, return-stack corruption or all possible values of its
callers' mutable callback cells. The VBlank frontier retains the real unresolved
call at `$583D0`. Source vector installations do not prove current vector values.

## Projection producer and consumer together

Each of `$26DD4`, `$27046` and `$272B6` has a checked straight arithmetic prefix:
one A1 root at `$15BD0`, no intervening A1 clobber, and exactly 36 WORD stores
covering X/Y/Z at offsets +0/+2/+4 in twelve ten-byte rows. Each supplies D0=110
to `$FD3E`. The entire eighteen-instruction projection loop is also rechecked:
A0 is fixed, D0.W changes only by subtracting ten, the signed BPL edge returns
to the first row read, and the only explicit stores are screen X/Y at +6/+8.
Thus these callers' ordinary completed projection writes 24 screen WORDs within
`$15BD0..$15C48`. The source check rejects changed widths, field offsets,
register clobbers, decrement, branch condition or edge.

This closes those caller-specific coordinate write ranges. It does not transfer
the separately declared one-row backing owner or prove a global projection
count. Division exceptions, asynchronous register/code changes and ordinary
return remain separate premises. The existing signed-scale, polygon chain,
edge-row, mask-table and programmed-plane source contracts retain their own
premises; they are not upgraded merely because this entry reaches them.

## Remaining alias questions

The six indexed model-frontier sites are `$EEA2/$EEA6` (signed scales),
`$FD56/$FD6A` (now bounded for these three callers), and `$1988E/$19894` (face
point collection). Register-carried raster writes still require their original
chain, edge and span-table contracts. The keyboard indexed WORD store at
`$10B56` depends on current mutable map values; an initial map bound is not an
invariant. VBlank's indexed BYTE store at `$58D7C` and actual callback at
`$583D0` retain their audio domain/target obligations. Stack nonaliasing and
DMA source/destination lifetime cannot be inferred from absence of fixed
intersections.

## Reproduction and build scope

`tools/foft_model_raster_write_audit.py` consumes the ordinary checked native
`instructions` pages and `analysis_payload()` from the selected main owner,
plus its freshly hashed complete member. Use the supported 100-row pages and
retain the revision and snapshot hashes. It accepts the native whole-analysis
JSON or its one canonical section; no manual fact or source edit is emitted.
Raw native snapshots stay private because they include original instruction
bytes. The public receipt contains only authored structure and hashes.

A fresh aggregate build at the unchanged revision reproduces native and vasm
members, all five actual placements and the original-identical IPF with 287
regenerated sectors independently re-decoded. Deterministic regeneration is
already certified at this exact source/package revision in the preceding
receiver receipt; it is not falsely reported as rerun by a build-only command.
The original 37 INCBINs and published export remain unchanged.

## Natural four-frame interval

Use the same normal original-media replay with
`foft_object_draw_scenario --aligned --extra-pitch 64 --capture-buffers --trace-raster`
and the matching receipt options. The producer, header and selection checks
remain in place. The first attempt retained the ordinary return guard at
`$E810`; that stopped profiling after two frames. Its result remains
`incomplete`/`unavailable` and is not credited as the requested four-frame proof.
The corrected recipe deliberately profiles across that expected return and
following execution, without a subsequent phase that could accidentally match a
later return. The generic runner, admission rules and original controls are
unchanged. Both original inputs and full boot/main handoffs are checked afresh.

The corrected cold boot reaches all 320 requested anchors and captures all four
requested full-slot sidecars. Their container frame labels are 6294..6297, with
the first flagged partial. Preserve those backend labels: the first container
also contains blits whose own start-frame label is 6293. No coverage before
arming is inferred from that partial frame.
The run-until endpoint is also later than the recorded histogram: 47,186
instructions retire between the arming stop and final pause, but only 37,719
are in the profile. The 9,467-instruction difference is explicitly outside the
recorded evidence. The before/after snapshots therefore bracket additional
execution and must not extend write exclusion through that tail. The profile
summary's later `ended` timestamp is not a substitute for slot coverage.

| Retained range | Recorded transfers in the interval |
| --- | --- |
| `$E816..$EC16` (whole 768-byte view plus 256-byte backup) | 3 CPU reads, **no writes or unknown directions** |
| `$4E726..$4E728` count | 2 CPU reads, **no writes or unknown directions** |
| `$15E60..$16090` raster code | 5,246 CPU reads, no writes; original bytes match before/after |
| `$70280..$71280` plane-zero slice | 423 blitter reads, 423 blitter writes, 238 CPU reads, 232 CPU writes, 2,048 bitplane reads |

The combined view/backup and count hashes agree before/after. They are live
state, so they do not match the original file's zero-filled data; that is
correctly distinct from `source_bytes_stable`. The raster code does match its
original bytes and has 3,599 retired instructions at 179 distinct source PCs in
that checked window. Retirement counts elsewhere are discovery candidates,
not automatically source-qualified executions.

An additional read-only projection of the **same sidecars** observes the
already captured 64-byte callback head and the bank WORDs. Its slot hashes match
the main projection. The callback head matched the pinned member at the call,
has no recorded write or unknown direction, and its entry `$26D7C` retires once.
This joins the sampled actual entry to this interval without assuming closure
of other callback values or constness of all other code. The bank projection
records a WORD `$8000` at `$16E4`, then WORD zero at `$16E2`, at container frame
6297/row 10/hpos 76 and 78. These are physical bus WORD observations, not a
source-qualified architectural LONG writer. Bank snapshots change 0→`$8000`,
while the count stays 1.

All 8,615 matching transfers are counted. Only the first 4,096 detailed records
are retained in the initial projection; its 4,519 omitted records are explicit.
Absence claims use the complete transfer counts and validated full sidecars,
not just that retained prefix. The smaller additional projection is untruncated.
Raw sidecars, instruction histograms, captured pixels and guest memory remain
private; the public receipt retains hashes, counts and the two bank WORD facts.

This establishes **no recorded write in the selected critical windows in
the four recorded sidecars**, alongside actual framebuffer and presentation
activity. It is not an all-input callback effect summary or hardware parity.
The bank changes and following execution also mean the plane-slice CPU writes
must not all be attributed to this model's raster callback. The exact return
was separately captured in the preceding receiver pass, not newly captured as a
phase here. Current vector closure, wider asynchronous writes, buffer allocation
and global callback/count bounds remain open.

## Next concrete step

For an invariant beyond this sample, carry the original face-list and monotone
span-table premises through their current readers/writers, or qualify a specific
remaining IRQ/indexed writer's live domain. The concrete sites are the face
point stores `$1988E/$19894`, scale stores `$EEA2/$EEA6`, keyboard store `$10B56`,
and music pattern store/callback `$58D7C/$583D0`. Reuse the earlier bounded
scale/raster contracts rather than re-inventory unchanged code. Another equal
endpoint capture would not settle those premises. No input or emulator blocker
remains for such a targeted observation.
