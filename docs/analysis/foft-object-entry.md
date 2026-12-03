# Actual entry of the ordinary object's raw model receiver

The [object/header/packed-return case](foft-object-header-draw.md) now has an
independent **actual receiver-entry observation**, using the existing checked
CPU access observer. No raw-address breakpoint, entrypoint seed, runner
permission or guest-state write was added. The [compact receipt](foft-object-entry.json)
retains the exact transfer and source identity without exporting code or captures.

## Observe the original JSR, not a supplied entry

The normal recipe stops at accepted `$E80E` with A1=`$26D7C`, A0=`$E816`,
SP=`$B38A`. It watches the low return-PC WORD at current A7 minus two,
qualifying the actual writer against that same canonical JSR instruction.
Copperline reports the enclosing **LONG write**, not two separately observed
bus WORD writes:

| Observation | Actual value |
| --- | --- |
| Writer PC | `$E80E`, canonical source offset `$E00E` |
| CPU stack access | LONG `$E810` at `$B386`, CCK 447,184,878 |
| Paused entry | PC/A1=`$26D7C`, SP=`$B386`, CCK 447,184,882, frame 6293 |
| Retired-instruction count | 72,061,006 → 72,061,007: exactly the original JSR |
| Complete captured return LONG | `$0000E810` at the new SP |
| Current target bytes | Unique 64-byte main window at source `$2657C`, runtime base `$800` |
| Normal return | `$E810`, frame 6295; same 64 saved frame bytes as before the call |

The validator accepts only the exact full LONG at SP-minus-four or its exact
low WORD at SP-minus-two, preserving the backend's real width. A different
width/address/value, an IRQ transfer, another target, an extra retired
instruction, mismatched capture roots or a different source window rejects
entry qualification. The full return LONG is read back; a low-WORD event alone
does not certify its high WORD.

The first 16 target bytes repeat at 28 main-member offsets. They cannot identify
this receiver by themselves. The normal payload detector expands to 64 bytes,
which are unique at `$2657C`; the retained target capture independently matches
that exact pinned-owner slice. The full original main handoff, fresh owner
hash/revision and known source writer remain required. The value in a packed
record is not used as a substitute for actual PC and transfer evidence.

## Repeatability and reconstruction boundary

These are two separate original-media cold boots. All **321 retained phase
captures match** the preceding natural-turn run, including the producer and
three header writes, post-cull row, call frame and returned samples. The new
observation adds the real target entry while leaving the original controls and
captured gameplay state unchanged. This is repeatability of the retained
observations, not equality of all memory, every DMA/IRQ event or visible output.

Use the established original-input CLI and fresh private state directory with
`foft_object_draw_scenario --aligned --extra-pitch 64 --observe-entry` and matching
options for `foft_object_draw_receipt`. The existing access-watch path already
supports this; no new emulator or arbitrary control surface is necessary.

The imported `$26D7C` body is still raw in generated source. This positive
runtime edge does not become an invariant that the mutable state count is
always 12, or that the four native callback candidates form a closed set.
Source conversion must use a normal checked analysis fact with this provenance,
retaining code/data ownership and other possible edges. No seed or hand edit is
smuggled into this observation pass.

The next concrete memory-effect check is to capture the declared view and small
backup windows at both `$E80E` and `$E810`, compare the actual `16*N` prefix for
this invocation, and retain any difference. Current count endpoints and intact
saved frame do not certify backup preservation. The existing read budget has
room for two 256-byte windows (eight reads) alongside the current seven reads;
this requires a fresh normal replay, not a fabricated addition to old captures.
Then connect the observed raw receiver through its transform/projection/raster
calls using normal native analysis. No disk/ROM input blocker remains.

## Subsequent checked reconstruction

The [receiver pass](foft-object-receiver.md) has now performed the two next steps
above: fresh three-endpoint view/backup capture and normal native classification
of this entry. The original receipt remains bound to its original runtime
revision; it is not retroactively a code-admission or whole-disk receipt.
