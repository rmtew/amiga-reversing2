# FoFT normal level-off and multi-row callback

The [filtered observation](foft-levelled-multirow-entry-observation.json)
closes the previously missing natural multi-row callback and actual restore
witness for one measured route. Two fresh original-media runs agree on the
level qualification, call state and restore checks; the second also observes
the recognized callee entry. Both use the existing canonical owner, supplied
ROM, pinned Copperline 1.0.0 and original read-only SPS 0613 IPF. No guest
register, memory, count, altitude, target or PC is assigned by the debugger.

The member revision remains
`20621bfa1a7e5b83a8a09975d30a88171e0496ba43d87edccc533267fa478a35`.
The singleton/approach scenario is reused only as the regression prefix.

## Original controls and level qualification

After the previously verified singleton return, let the original pitch-7
descent continue. At `HartleyControlViewIteration` (`$4744C`), the 94th
observation reaches vertical offset -3191 inside the -3200..-3000 goal.
The field is a signed game WORD, not an asserted physical height in metres.

Press ordinary joystick down, then observe `$10992` after the original IRQ
decrement and mask of the pitch WORD. Seven observed IRQ visits decrease pitch
7 to 0. A0 is the fixed Hartley header receiver `$25A54`; its WORD at -4 and
the absolute pitch read agree. Release the physical down input at that stop.
This is a measured controller sequence, not a pitch write or forced entry.

Pitch zero does not instantly erase the previously calculated vertical step.
The captures show a residual step 18 at offset -3170; the following ordinary
updates consume it and settle at -3152 with step zero. Two subsequent checked
control-view iterations retain pitch zero, step zero and offset -3152. The
same values are captured at the later call, return and restoration stops.
These are observations at named endpoints, not a continuous memory trace.

The bounded call search allows 512 shared call-site visits and 3,600 emulated
frames, with original abort, automatic-landing and palette-exit guards. The
sampled page WORDs move from row/column 39/9 at the settled view to 51/12 at
the successful call; local selectors are then column/row 12/6. Failure,
landing-selected and automatic-takeoff WORDs are clear at the checked stops.

## Actual call, entry and return

On shared call-site visit 192, frame 10472:

- At `$E80E`, the current row's callback LONG equals A1 = `$28080`, the
  already recognized `DrawSceneryVariant3`; its sampled address prefix matches
  pinned main bytes. No code target is admitted from pointer-looking data.
  The captured current view XYZ WORDs are 926/-2806/5304, not asserted world
  coordinates or physical metres.
- The actual PC reaches `$28080` at accepted source identity
  `s0:00027880:instruction`. Entry SP is call-site SP -4 and its return LONG
  is `$E810`. The saved 64-byte draw frame and sampled backup prefix agree
  with the call capture.
- The natural `$E810` return has the same call-site SP, saved frame, current
  global count 2 and sampled 32-byte backup prefix.
- The caller stack contains `$E752` then `$4AEB2`, identifying the multi-row
  ordering loop and the enclosing scenery call. D7.W is 12 at the callback,
  a loop byte offset, not a callback argument of 2.

This observes the current row/A1/entry value. It does not identify every writer
of the writable callback cells or establish a closed target set. The helper's
initial input N was not directly captured for this later invocation; the
observed ordering-loop path establishes that it is a multi-row invocation.

## Actual restore count and bytes

The new observations follow the same invocation through the original restore:

| Stop | Checked result |
| --- | --- |
| `$E778`, count reload | Global WORD is 2; source and destination roots are the small backup and view |
| `$E780`, first copy | D7.W is 1, establishing actual M=2; A0=`$EB16`, A1=`$E816` |
| `$E78C`, copy complete | D7.W is `$FFFF`; both cursors have advanced 32 bytes |
| `$4AEB2`, enclosing return | Restored view prefix matches the checked backup; stack unwinds the final return |

The 32 copied bytes equal the backup at copy initialization, and the checked
backup prefix remains equal. The reload/copy stack return is `$4AEB2`;
completion SP is unchanged, then enclosing SP advances four. Relative to the
callback call-site SP, the enclosing delta is 72 bytes.

Current count at the observed callback and actual M are both 2 in this case.
This is not a universal M=N invariant or a proof of the unobserved initial N.
The four-LONG copy extent does not redefine the twelve-byte producer record,
the ten-byte scanner step, or a wider allocation/lifetime boundary.

## Direct comparison with the singleton

| Property | Earlier singleton | Levelled multi-row case |
| --- | --- | --- |
| Observed target | Variant0, `$283FC` | Variant3, `$28080` |
| Current global count | 1 | 2 |
| Saved draw frame checked | 64 bytes | 64 bytes |
| Backup prefix checked | 16 bytes | 32 bytes |
| Entry SP relative to call | -4 | -4 |
| Enclosing SP relative to call | +68 | +72 |
| Restore loop | Source tail-entry path skips it | Actual M=2 and 32-byte copy observed |

These are two particular inputs and different callbacks sharing the original
wrapper. They do not prove all-input equivalence, register purity, continuous
immutability or preservation by every callback and interrupt.

## Reproduction and remaining scope

```sh
python -m amiga_reversing.tools.foft_approach_scenario \
  --stage levelled-scenery --output /private/fresh-levelled-scenery.json
```

Run that exact declaration through `copperline_session --original-media-prefix
foft` using the pinned inputs and a fresh private state directory. The generator
reproduces the confirmed declaration byte for byte. Its expected Variant3 entry
has return/exit guards; a different path stops instead of being redirected.
All 222 source phases pass identity checks, complete boot/main bytes match,
normal input cleanup succeeds and original input hashes remain unchanged.

The missing concrete multi-row callback/restore witness is now present.
Complete mutable-target provenance, other callback inputs and targets, the
outer 3,200-byte window, and continuous IRQ/DMA/audio ordering remain open.
The downstream scanner had a separate earlier witness; it was not re-observed
after this new invocation. Source-built-media runtime equivalence is untested.
Native/vasm and independent five-placement source rebuild checks remain exact;
all 37 INCBINs and generated exports are unchanged. Original media, ROM, raw
captures and output images remain private.

Focused control/session/recipe/source-binding checks: 510 passed and two
opt-in tests skipped. This does not claim a clean global suite or rerun the
separately recorded scalar-footprint, alias/ORG or missing inert-plan baselines.
