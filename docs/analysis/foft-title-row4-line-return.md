# Natural title row-4 line call and return

The [tested recipe](../../runtime/scenarios/foft-original-title-row4-line-return.json)
now joins the title depth transition, row-0 motion threshold, temporary row-4
inclusion, point snapshot, actual line-helper call and callback return in one
unedited original-media cold run. All 31 canonical phases hit. A subsequent
checkpoint-save identity check failed; the CLI therefore reports **failed**,
not a qualified saved checkpoint. The successful observations and that tooling
failure are separate results.

## Producer to selected callback

| Stop or effect | Observed value | Frame |
| --- | --- | ---: |
| First row-0 Z compare | `(50,50,-35)`, latch/copy flag zero | First capture retained |
| Qualifying compare visit 64 | Z 910; previous conditional bound was 895 at update 63 | 5238 |
| Before copy-flag store `$2C0A2` | Phase latch `$FF00`, copy flag zero | 5238 |
| After store `$2C0A8` | Copy flag `$FF00`; live count still four | 5238 |
| Next iteration before inclusion | Row-0 XYZ `(50,47,925)`; count four; source offset 12 | 5243 |
| After inclusion increment | Live count five | 5243 |
| After XYZ copy | Row 4 XYZ equals `(50,47,925)`; model remains `$29AA6` | 5243 |
| Builder / cull / draw stops | D7 five; row-4 model and state-byte offset 80 present | 5243 |
| Actual callback entry `$29AA6` | Copy flag `$FF00`, live count five, saved count five | 5243 |
| After callback's first stores | Copy flag zero, live count four, saved count five | 5243 |
| Actual return `$E810` | Live count four, saved count five, source offset 12 | 5243 |

The natural local-Z goal matched the source prediction on compare visit 64,
not PAL frame 64. Its independently declared bounds were 64 visits, 1,024 frames
and 120 seconds. The earlier signed-depth goal also requalified normally; model
and row-inclusion probes were reached only after their actual enabling stages.
No memory/register edits, checkpoint loads or extra inputs were used.

The builder, cull and pre-draw snapshots each contain five views, including
callback `$29AA6` with state-byte offset 80. This closes one observed row-4
transport/selection chain; it does not turn the generic mutable model domain
into a closed set of possible callbacks.

## Point inputs, line and return

The post-cull/pre-draw snapshot and callback entry agree on the two saved XYZ
inputs: `(49,46,924)` and `(199,69,624)`. After projection, their screen points
are `(173,52)` and `(241,36)`. The line-call registers and actual
`DrawClippedLineOnFourPlanes` entry at `$1916E` carry those same four WORDs.
The helper returns to `$29AF8`, then the callback reaches its RTS and returns
to the actual caller at `$E810`.

All D0–D7/A0–A6 register endpoints agree between callback entry, before RTS and
the caller return. SP before RTS equals entry SP; caller-return SP is entry+4.
SR is not included in that preservation claim. Saved XYZ endpoints agree too;
no continuous exclusion of intervening memory writes is inferred.

The observed live-count 4→5→4 sequence is consistent with the caller's temporary
inclusion and callback cleanup for this invocation. It is not a global balance
proof: callback rejection, other writers and pre-/post-cull count differences
remain important. The outer draw's restore is still pending at the final stop.
Actual helper entry/return does not establish visible pixels, live Blitter
behavior, general point freshness or original-versus-rebuilt runtime parity.

## Checkpoint divergence after the witness

The standard CLI requested a private checkpoint at the final verified return.
The phase and terminal matcher use the native-owned accepted-code window ending
at runtime `$E816`; its unique 16-byte sample begins at `$E806` and matches
canonical source `$E010` for PC `$E810`.

`copperline_checkpoint.save`, however, calls the identity matcher with the last
phase's broad `runtime_view`, not its accepted-code `identity_view`. A 16-byte
sample starting at `$E810` then contains six bytes of code followed by ten bytes
of mutable view records beginning at `$E816`. The captured six code bytes still
match source; the following view bytes differ from the initial source data.
The guard refuses with `Checkpoint needs exact final canonical source identity`
before `state.save`. Neither receipt nor snapshot exists. No fresh-process
restore was attempted and no fallback or retry was used.

The concrete framework follow-up is to compose checkpoint save **and restore**
with freshly validated canonical code-window identity while retaining the full
member/runtime mapping and all revision, byte, uniqueness and input checks.
Accepting only the six code bytes or trusting a receipt-supplied window would
weaken the proof and is not a fix. The runner was not changed during this case.

## Provenance, unchanged source and next source work

The [filtered receipt](../validation/foft-title-row4-line-return.json) binds
executed analysis `033d44bca625246828c0541bba6cfce92e25f2b1`, member revision
`e2e1ce3cb2ca3839f8a0389150e345d105648f6af8da12a2cfd59bfcfd9d608d`, authenticated
Copperline 1.3.0/ROM/original SPS 0613, exact boot/main handoffs and zero guest
edits. Raw media, state and captures remain private.

No source facts, generated listing or asset bytes change. Member/package/main
source identities and all 37 assets match the existing native/vasm and
five-placement receipt; no unchanged build, disk gate or export was repeated.
The two known scalar-footprint/address-copy baseline failures were not rerun or
presented as passing.

The single case took 594.05 seconds: 459.92 seconds through compiled-scenario
write (preparation/setup included), then 134.13 seconds including cold boot,
observations and cleanup. There were no failed authoring retries or second
emulator sessions. Checkpoint refusal occurred only after the witness.

The next source pass should establish a cheap pinned-source maintainability
baseline and restore the title motion/connection state-machine unit: meaningful
phase-flag and threshold names, clear state-entry versus routine boundaries,
and shared typed record relationships. Rank unresolved executable/callback or
ownership gaps by maintenance risk; do not count intentional INCBIN media assets
as raw executable work or report byte identity as reconstruction completion.
The stable review bar lives in the existing [source map](foft-rendering-current-coverage.md),
not a second checklist.
