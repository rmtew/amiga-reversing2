# Sand Dispenser point-cloud receiver

`DrawSandDispenserPointCloud` reconstructs source `$295F8..$296A0` (runtime
`$29DF8..$29EA0`): **43 instructions / 168 bytes**, ending in RTS immediately
before the existing encounter initializer. Native admission discovers the body
from one explicitly reviewed entry with unknown incoming registers; no entire
range, register values or closed callback set is prescribed.

## Entry evidence and source identity

The [retained pitch experiment](../runtime/foft-type4-pitch-call-return.md)
connects the Sand Dispenser purchase/type-4 installation and activation to model
`$29DF8`, through state +16, view +6 and the actual `$E80E` call. Normal pitch
produced an eligible `(0,188,271)` view. A CPU WORD read at `$29DFE` matched source
`$295FE`, then execution returned to `$E810` and restored all sixteen saved
registers. Funding alone was staged. That evidence is not natural funding,
source-built execution or a proof of every input/callback.

The entry initially had no source label, only a canonical anonymous data row.
The generic point-naming fix
[`5ce3fd6b`](https://github.com/rmtew/amiga-reversing2/commit/5ce3fd6b87d52e39e75b057c0278743226b8dfbe)
lets the normal catalog name that existing row start without classifying bytes.
After that point-only transaction, a fresh inspection offered the separate
existing `row.seed.code` action. Its ownership and admission checks are unchanged.
The original data-row identity was not forged into a zero-width label locator.

## Input to projected point and clipped output

| Stage | Recovered source contract |
| --- | --- |
| Input | Copy shared `gModelDrawInputX/Y/Z` WORDs into projection row zero at `$15BD0`; pass D0=0 to `ProjectViewCoordinateRecords`. Existing `ProjectedVertexRecord` fields x/y/z and screenX/screenY render automatically. |
| Spread terms | Load current shared depth into D6.W, divide unsigned LONG `$8000` by it, compare the quotient's **signed low WORD** with 5, substitute 5 when smaller, then form its logical half. Preserve DIVU, signed comparison and WORD arithmetic. The receiver supplies no independent zero-depth or competing-writer proof. |
| Color | Write BYTE 15 to the first/high BYTE of the existing `gClippedPointColorWord` WORD. Do not split or reinterpret its low BYTE. |
| Random offset | One existing random call supplies a value masked to 255; the original compare/subtract/negate loop reduces that term. Another random call is masked to 511 and doubled, selecting WORD offsets 0..1022 in the existing sine/cosine arrays. Only that bounded prefix is used; their larger owners remain intact. |
| Screen point | Multiply the two signed table WORDs by the reduced term, use their signed high-WORD products, and add the projected screen center. This is procedural camera-plane geometry, not a new vertex or face list. |
| Draw loop | D7 starts at 50 and DBF repeats: 51 calls to `DrawClippedColoredPointFourPlanes` on ordinary completion. The existing random helper and clipped point/kernel paths leave D5–D7 untouched. Interrupt/stack integrity remains a separate premise. |

The clip wrapper accepts signed X=27..294 and Y=16..127. Only its accepted path
copies the pending color BYTE into `gPointColorBits` and reaches the four-plane
clear/set kernel. Thus **51 attempted point calls is not 51 pixel stores**.
Color bits 15 select all four plane bits; this establishes no RGB value, palette
visibility, active bank, live Blitter behavior or visible result.

The generic packed-view builder still writes the separate six-byte
`type4ModelOrientationWords` header immediately before the entry. This receiver
does not read that header or build an orientation matrix; it reads shared XYZ
and uses the single projected center. Keep the header's proven writer contract
without inventing a read, alias or allocation lifetime.

## Change and verification scope

Four normal scoped actions add the source point, classify its entry, explain
the sampled receiver and update the launch store's stale raw-target comment.
The body automatically uses the five existing projection field names and
ordinary helper/table symbols. No manual operand/address reference, new type,
data owner, sample or other asset is added. Existing journals, imported facts,
entry-register seeds and other members are preserved.

Outside the new body, all **31,291** previous instruction texts agree after
normalizing the new entry spelling. The [restoration receipt](../validation/foft-type4-receiver-restoration.json)
separately records member acceptance, deterministic package regeneration, native
and vasm identity, all five physical placements and independent re-decode of
the rebuilt original-template disk. All 37 INCBINs are unchanged. The previous
runtime receipt retains its actual revision; it is not relabelled as execution
of this new analysis revision. No new emulator run was needed.

The body writes projection inputs and pending color; its known callees update
projection results and shared random state. Accepted point output additionally
depends on the existing bank and framebuffer contract. The recovered source does not establish continuous count/backup
preservation against every interrupt, arbitrary bank or other writer. At this
checkpoint the adjacent Fusion receiver at runtime `$29D3C` remained raw.
The subsequent [Fusion source pass](foft-fusion-point-cloud.md) uses its own
launch/model provenance; this Sand Dispenser witness is not Fusion execution
evidence.
