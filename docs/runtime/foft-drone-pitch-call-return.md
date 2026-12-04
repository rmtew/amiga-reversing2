# Drone normal-view change, actual receiver and return

The [filtered comparison](../validation/foft-drone-pitch-call-return.json) follows
one purchase/departure/deployment through the ordinary Drone model receiver.
It extends the [row-to-renderer selection proof](foft-drone-first-view-selection.md).
Each case starts in a fresh Copperline 1.3.0 process, resuming the same immutable
clean docked root, then using the reviewed balance-only 150→3000 fork and the
normal shop/exit/departure/F4/fire route. Funding is staged; the subsequent
controls and receiver execution are original game behavior. There is no object,
position, count, PC or register edit and no saved edited descendant.

## Discriminating control and orientation change

The control reaches `$E792` after loading the Drone's depth into D2.W: depth=-19,
SR=`$2008` (N set). Its next accepted stop is the `$E814` return, retaining the
same row. This captures the negative-depth return that the previous entry-only
probe could merely predict.

The second process agrees through that return. It then holds **ordinary port-2
stick down**, expressed as `port1 down` in the existing scenario DSL. Source
`CaptureJoy1InputBits` maps the direction to bit 1; `$C17C..$C1B0` performs positive
pitch increments, while the opposite direction decrements them. At frame 2928,
`$C19E` observes input BYTE `$02` and pitch WORD `$C20A`=1. Pitch updates the source
orientation columns before the doubled/transposed view basis. The direction
was chosen from that source relationship, not a coordinate edit or blind wait.

At frame 2983, the actual near call `$E80E` has A0=`$E816`, A1=`$29B16`, state
offset 100 and viewXYZ **(0,243,297)**. Positive depth exceeds both absolute lateral
components and is below 4000, matching the original frustum and near/far branches.
The count-two row was selected by the ordinary depth draw; no callback entry was
forced. Input is released at the named callback phase, after its bounded watch.
Queued release is not asserted to have already been sampled by the game at return.

## Actual raw-receiver execution without forced admission

From the accepted `$E80E` anchor, the existing CPU data-read watch covers only
`$29B0A..$29B16` for at most two frames. Its filter readback agrees with the request.
The event records **PC `$29B16`, WORD read `$29B0A`, value 0** at frame 2983 / CCK 211993642.
A unique 64-byte comparison maps that instruction to source offset `$29316` in the
pinned main member. The paused PC is `$29B1E`, after the accessing instruction;
it is not substituted for the event's reader PC. This is an actual data-access
witness, not merely a selected pointer, instruction prefetch or an invented
canonical instruction at a raw address.

The next ordinary stop is `$E810` in the same frame, then `$E814` after the
wrapper restores its 64-byte MOVEM frame. Fifteen captured registers match their
saved slots; A5 was not requested in the after-restore capture, and SR is not in
that frame. D0 at the indirect call differs from restored D0 because the wrapper
loads depth after saving the snapshot. That expected difference is not a callee
preservation failure. The measured call-site-to-return interval is 9263 emulated
CCK; it is one sampled interval, not a performance or hardware-timing claim.

The first six complete ten-byte projected rows at `$15BD0` changed during the
call and are retained as filtered field tuples. The state count remains six at
the sampled stops. These are endpoint observations; they do not establish every
write, continuous scratch/count preservation, all callbacks, or visible output.
Both processes automatically reload the clean root, check saved CPU registers
and balance 150, and confirm the snapshot unchanged.

## Source reconstruction and remaining boundary

The normal checked Restore batch admitted the existing source-global point at
`$29316`, renamed it **`DrawDroneModel`**, and regenerated 117 instructions over
442 bytes, ending at runtime `$29CD0`. It copies three PC-relative angle WORDs into
`gModelOrientation0/1/2`, builds the model/view coefficients and signed scale
terms, prepares ten ten-byte projected rows, projects maximum byte offset 90,
and tail-dispatches eight variable-length faces to the shared polygon reader.
Existing scalar/record field names now render through ordinary native references;
no per-operand manual address references were added.

The six-byte read prefix is a durable WORD layout named
`droneModelReadAngleWords` in Restore. Its existing assembly anchors
`abs_0_00029B0A/C/E` are preserved; a container name does not itself rename those
labels. The separately named generic write prefix is unchanged. Previous
journals, entry-register seeds, boot/Bank 5 metadata and all 37 INCBINs are preserved.
The member-only acceptance verified native/vasm byte identity and explicitly
made no media claim.

The existing bounded face checker also validates the adjacent
`$29CD0..$29D30` 96-byte list: five quads, two triangles and one hexagon, styles
inside 0..31 and references to all ten projected rows. It remains raw in this
source checkpoint; its future checked record-list presentation has exact bounds
and a known grammar, rather than needing another runtime search.

The receiver's sampled data read is twelve bytes before its entry. The generic
packed-view builder separately writes the current orientation triple six bytes
before the model pointer. Those are different physical spans; do not merge the
read prefix and the existing `type6ModelOrientationWords` write view, infer that
the sampled zero angles are permanently constant, or patch original behavior.

The remaining useful receiver work is its inline variable-face data presentation
and wider write/lifetime contracts where source proof supports them. This sample
closes a real entry/read/return and normal frustum path; it does not close the
writable callback set, targeting branch, all IRQ aliases or hardware visibility.

## Replay and cost

The [compact comparison fragment](../../runtime/scenarios/fragments/foft-drone-pitch.json)
adds two control stops and four orientation/callback stops to the hash-pinned
[visibility fragment](../../runtime/scenarios/fragments/foft-drone-visibility.json).
It is composition data, not another runner or injection surface. Resolve both
base hashes, compose the existing complete purchase recipe plus visibility
phases, then add `control_phases` to both cases and `turn_phases`/`turn_input` to
the second. Give the composed files distinct identifiers and private paths.
Run the normal canonical CLI through one `--session-group`, using the same
checkpoint, original media and reviewed credit adapter, but fresh state directories.
Keep raw states, captures and original media private. A stale source revision or
checkpoint refusal must be resolved through normal qualification, not ignored.

Measured preparation was 487.60s for the first case and 1.38s for the second;
emulator sessions 29.40s/30.21s, total group 568.50s. One invocation-owned native
artifact served two fresh processes. Read-only catalog inspection took 476.45s
and overlapped the replay work. Two cheap authoring errors were corrected before
the group; there were no failed emulator attempts. A separate comment-length
check rejected an overlong draft before any target submission. Native fixture
tests initially lacked the normal backend-root override; their corrected run
passed 49 tests without a code change.

At source revision
`dae44344091d573151d6f26f218e908426feae0b9af45e596e8ef7b9750d9a57`,
the final 508.55s gate passed deterministic whole-package regeneration and
native/vasm equality for main, boot and Bank 5, plus main's shared Bank 9 slice.
All four direct and one embedded placements were rebuilt, 287 sectors independently
re-decoded, untouched bytes preserved and the rebuilt IPF remained byte-identical
to the authenticated original. All 37 INCBINs are unchanged. The source-only
member acceptance and this subsequent full-media receipt remain distinct.
The runtime witnesses above use the earlier annotation revision; no rebuilt-media
boot or new physical-hardware result is claimed.

Two publication prechecks needed correction without changing any target guard:
the layout container's name does not replace its preserved assembly anchors,
and the existing multi-target fact bundle uses namespaced input identities.
The first local precheck stopped before full verification was invoked; that full
gate ran once. Fact refresh then authenticated the complete existing input map,
changed only FoFT templates and verified fresh materialization plus ordered
journal replay. No other live target or experiment was changed.

## Subsequent source-only data pass

The [counted face reconstruction](../analysis/foft-drone-face-records.md) later
typed the eight inline faces using the existing shared records. Its separate
revision and source/media checks do not extend this historical runtime sample.
