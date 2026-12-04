# Title row-4 inclusion protocol

This source-backed pass joins the first row-0 motion threshold to temporary
row-4 inclusion, packed-view production, point snapshots and the connection
callback's cleanup. No new runtime execution is claimed. The missing observation
is the actual signed Z threshold and following inclusion, not title depth or the
already witnessed model store.

## Checkpoint decision

The canonical local stores contain four retained state/receipt pairs: docked,
in-flight, and two weapon-test baselines. Every receipt binds an older member
revision, not current main revision
`e2e1ce3cb2ca3839f8a0389150e345d105648f6af8da12a2cfd59bfcfd9d608d`.
The recent title runs saved no checkpoint. They cannot be resumed by renaming a
snapshot, rebinding an old receipt, or using a raw capture. None was loaded.
No cold boot or 401-pass title replay was performed for this pass.

The [filtered audit](../validation/foft-title-row4-inclusion.json) records the
receipt revision mismatch and the exact unchanged source/package identities.
Local states and raw observations remain private.

## One iteration, then the next

`TitleRoundObjectFrame` has this caller-specific order:

| Order | Source operation | Contract |
| --- | --- | --- |
| 1 | Clear/prepare view; fixed points and round drawing | Existing render helpers precede object actions. |
| 2 | `DispatchObjectStateActions` | Loads its current live count before temporary inclusion; category 6 takes orientation movement. |
| 3 | Test copy flag WORD `$2CEB0` | Zero skips both the count increment and row-4 XYZ copy. |
| 4 | `ADDQ.W #1` to live count `$4F218` | Increments the current WORD; it does not assign five. |
| 5 | Copy row-0 XYZ into physical row 4 | One LONG at +0 and one WORD at +4; other row fields retain prior values. |
| 6 | `BuildPackedObjectViewRecords` | Scans the live prefix; can reject rows and return a smaller count. |
| 7 | Save returned D7 at `$4E726`; transform/cull | Saved count is pre-cull; later draw D7 can differ. |
| 8 | If copy flag is still nonzero, copy point inputs | First packed XYZ and XYZ at `viewBase+12+signedOffset`, after cull, before draw. |
| 9 | Depth-ordered draw; optional burst layer | A row's inclusion alone is not a callback invocation. |
| 10 | Title subphase dispatch and row-0 Z threshold | A flag set here first affects the next iteration's inclusion test. |

The source state base is `$4E818`, stride 20. Row 4 starts at `$4E868`; its model
is at `$4E878`. Setup initializes all five physical rows, including connection
model `$29AA6` in row 4, then sets live count four. The first copy-enabled build
has a count-five input **if** live count four persists to that increment. Row 4
receives current row-0 XYZ; it is not newly allocated and no whole-row copy occurs.
The object-action pass has already run before this temporary inclusion.

## The first enabling predicate

The post-draw subphase dispatcher checks the earlier phase WORDs in order. In
the initial subphase their nonzero values reach the `$2CF04` test. If that latch
is zero, the following recognized instructions implement the threshold:

| Runtime PC | Operation |
| --- | --- |
| `$2C092` | Read row-0 local Z WORD at state+4 into D0. |
| `$2C096` | Compare signed WORD D0 against 900. |
| `$2C09A` | BLE skips the two setters while Z is at most 900. |
| `$2C09C` | ST.B sets the high byte of phase WORD `$2CF04`. |
| `$2C0A2` | ST.B sets the high byte of copy flag WORD `$2CEB0`. |

Later TST.W instructions test the complete WORD, not a Boolean BYTE. Once the
latch is nonzero, the handler advances row-0's second orientation WORD by 16
and masks it to 511. While its value is at most 64, it also writes source byte
offset 12 and sets the copy flag. Later recognized title phases select other
offsets and set the flag as well; this first threshold is not a global inventory
or invariant for every later state.

Crucially, the first threshold test is after the draw. The iteration that crosses
it has already built/drawn its count-four prefix. Inclusion is in the following
iteration after object actions, not in the frame's earlier model store or draw.

## Conditional motion bound

For the initialized first subphase, row 0 has category 6, zero orientation
WORDs, movement-shift WORD 11 and local Z -50. The category-6 dispatcher branches
directly to `ObjectMotionApplyOrientationMovement`; it does not use the steering
arm or treat the separate turn-step WORD 14 as a Z increment.

The movement reader uses the zero-angle sine/cosine values 0 and 32767. Its
positive product and Q15 extraction give 32766; ASR.W by 11 gives 15. The Y and X
increments are zero for these inputs. Thus, while those inputs and the ordinary
caller path persist without competing writes:

```
Z(n) = -50 + 15*n
Z(63) = 895
Z(64) = 910
```

Update 64 is the first signed value above 900 in this conditional sequence.
These are qualifying category-6 updates, not PAL frames or a claim that an
observed window contained 64 iterations. The title handler leaves the angles
unchanged while the initial phase latch is zero, and category-6 movement reads
rather than steers them. Other modes, aliases, IRQ effects and competing writes
are not globally excluded. After the latch changes, the orientation update
changes the movement inputs; this formula must not be extended unchanged.

The audit checks the pinned table values, positive arithmetic and threshold
boundary (895 fails; 910 qualifies). This is a finite source calculation, not
an emulator test or a measurement of row-0 Z in the previous run.

## Inclusion still has downstream gates

The packed builder can reject a row. Transform/cull can change its output count.
The draw receiver returns for negative depth or failed side/frustum comparisons;
its far-depth arm draws a point instead of invoking the callback. Only the
accepted near arm loads the row's callback and calls it. None of these gates is
closed by a model store, a count of five, or matching endpoint buffers alone.

If `DrawTitlePointConnection` is actually entered, its first stores clear the
copy flag WORD and subtract one from live count, before projection and the line
helper. Those stores do not prove a normal return. The nominal increment and
subtraction also do not prove global count balance: the callback may not be
selected, intervening effects may matter, and pre-/post-cull counts are distinct.
The protocol is not an atomic transaction across interrupts.

## Exact remaining observation and unchanged proof

A useful eligible unedited title checkpoint should precede `$2C096`. The narrow
suffix must read actual row base/Z, phase latch, copy flag and live count, observe
the qualifying setter at `$2C0A2`, and follow the next iteration's increment and
XYZ copy into its packed prefix. Only if the connection row survives and its
actual callback entry **and return** are observed may a callback witness be
claimed. This is a proposed suffix, not an implemented or executed case here.

The [previous natural run](foft-title-depth-threshold-line.md) still establishes
pass 401, the phase clear, model store and four-row prefix, with a bounded callback
absence. It does not supply the missing Z measurement. A future dedicated title
checkpoint root could end at that already reached successful prefix and avoid
repeating it for later suffixes; no such root was created in this pass.

The member revision, full package identity, main source and 37 assets match the
existing native/vasm and five-placement proof. No source facts, generated output,
runner controls or permissions change. No emulator session, native preparation,
assembly, disk gate or export is run. The two known scalar-footprint/address-copy
baseline failures remain separate and were not rerun or presented as passing.


The subsequent [natural witness](foft-title-row4-line-return.md) reaches the
predicted64th compare, row4 inclusion, actual line call and callback return.
Its failed final checkpoint save is recorded separately from those observations.
