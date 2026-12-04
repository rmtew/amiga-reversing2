# Natural title threshold and connection-row admission

The first title depth threshold is now witnessed in an unedited original-media
run. The later connection callback remains unobserved in the declared window.
The result also corrects a prior row-index error: the title initializes five
physical state rows, assigns the line model to row **4**, and initially includes
only rows 0..3 in its live count of four.

## Goal and observed transition

The [scenario](../../runtime/scenarios/foft-original-title-depth-threshold-line.json)
first requalifies depth 1,200 and the third-pass result 1,191. At the actual BPL
at runtime `$2BD10`, it then samples a WORD sign-bit goal with a limit of 398
additional visits, 3,600 frames and 120 wall seconds. The runner departs the
current third-pass branch before the first additional visit. The arithmetic is
`1191 - 398*3 = -3`, predicting pass 401; the frame limit is an allowance, not a
proved per-frame rate. No model probe is armed before this goal and the following
phase-clear store.

| Observed milestone | Value | Frame |
| --- | --- | ---: |
| Third pass, after subtraction | Depth 1191 | 2235 |
| First additional branch visit | Depth 1188 | Not separately retained |
| Additional visit 398 / total pass 401 | Depth -3; SR `$2019`, N set | 4547 |
| `$2BD1A`, after the fallthrough clear | Phase WORD `$2CF00` is zero | 4547 |
| `$2BF66` / `$2BF6E` | Model `$29AA6` stored at row+16 | 4814 |
| `$2C046`, before shared depth draw | Live count 4; saved render count 4 | 4819 |

The sign goal matched after all 398 additional visits. The subsequent canonical
stop proves the original BPL fallthrough and phase clear; this is more than a
negative-depth snapshot. It does not establish a universal depth-writer invariant
or timing rate. Setup/expansion reaches its model store within 267 frames of the
threshold, inside the separately declared 600-frame allowance.

The mixed-use round scale slot deserves care: setup stores LONG 1 at record+22,
whose first WORD is zero, rather than setting that WORD to one. No fixed expansion
iteration count or frame rate is claimed from the sampled result.

## Corrected physical row and first draw prefix

The writer's observed A1 is `$4E868`. The existing state base is `$4E818`, with
20-byte records, so `(A1-base)/20 = 4`. The following stop reads model `$29AA6`
at `$4E878`. Source independently initializes:

| Physical row | Initial model | Included by initial live count 4? |
| --- | --- | --- |
| 0 | Protector `$23788` | Yes |
| 1..3 | Pylax P41D `$201F2` | Yes |
| 4 | Title point connection `$29AA6` | No |

The captured first draw prefix at `$E816` contains four twelve-byte views. Their
model pointers are `$23788,$201F2,$201F2,$201F2`, and state byte offsets are
`0,20,40,60`. The connection row is absent; this is not evidence of a competing
model-pointer overwrite. Their captured transformed Z WORDs are
`-35,-335,-335,-335`; no visible-dot, culling decision or near-call result is
inferred from those values alone.

`TitleRoundObjectFrame` conditionally increments the live count when
`gTitleConnectionCopyFlag` is nonzero and copies row 0 XYZ into the already
initialized row 4. The earlier statement that its per-frame copy does not set
all row fields must not imply that row 4 was never initialized. The model,
origin, marker and category were supplied by setup.

One first-sequence flag setter loads row 0 local Z at `$2C092`, compares it with
900 at `$2C096`, and branches past the stores while signed `<=900`. On the other
arm it sets the phase latch and then the copy flag at `$2C0A2`. This is the next
concrete admission edge to observe, before the count-five packed builder and any
subsequent cull/draw selection. Row 0 Z at this predicate was not captured here;
no step count, always-fresh points or global count balance is inferred.

The [earlier analysis](foft-title-point-connection.md) and its filtered receipt
are corrected to row 4, retaining the old value in an explicit correction entry.
Original private source journals and byte-proof receipts are not rewritten.
The same writer still proves the callback's static entry; the correction changes
its physical row attribution, not the source bytes or code boundary.

## Bounded callback absence and evidence limits

After the first draw context, the callback entry `$29AA6` was not observed within
128 frames. The run stopped at frame 4947, PC `$100B4` / source `$F8B4`, with
stack return `$FEDC` and a matched main payload window. Endpoint snapshots still
showed live/saved counts four, copy flag/offset zero, and both saved XYZ triples
zero. These endpoints do not establish continuous memory preservation or point
freshness. The projection, line call and callback-return phases were never run.
No additional cold boot, arbitrary wait extension or state edit was attempted.

The [filtered receipt](../validation/foft-title-depth-threshold-line.json) binds
executed analysis `b4064644e66a7a6a1c920e334bae0cfe99c4dcfd`, member revision
`e2e1ce3cb2ca3839f8a0389150e345d105648f6af8da12a2cfd59bfcfd9d608d`, exact original
SPS 0613 and ROM identities, Copperline 1.3.0, byte-exact boot/main handoffs and
zero guest memory/register edits. Normal English selection/release is the only
input. The overall scenario is **incomplete**, with a successful threshold and
model-store prefix and a bounded negative at callback entry; it is not a full
line or visibility witness.

## Verification and cost

Source, complete package identity, member revision and all 37 assets match the
existing independently verified native/vasm and five-placement checkpoint. No
reconstruction fact or buildable listing changes, and no unchanged assembly or
disk gate is rerun. The two known scalar-footprint and address-copy baseline
failures are not rerun or presented as passing. Raw media, states and captures
remain private.

The actual run took 648.16 seconds: 520.62 seconds to compiled-scenario write
(including preparation/setup, not a pure native CPU timer), then 127.54 seconds
including boot, observations and cleanup. A separate draft wait of 180 seconds
was refused by the CLI's existing 120-second limit in 5.68 seconds, before native
preparation or emulator launch. Cheap preflight also caught the existing
3,600-frame cap. The corrected case retained both limits; one actual cold run
was performed. Neither refusal caused an expensive preparation retry.


The subsequent [source inclusion audit](foft-title-row4-inclusion.md) resolves
the caller-specific order and conditional motion arithmetic without replaying
this cold prefix. It retains the missing live-Z/setter observation explicitly.
