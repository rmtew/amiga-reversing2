# Type-4 normal pitch, receiver read and return

The [filtered receipt](../validation/foft-type4-pitch-call-return.json) extends
the [successful launch/view proof](foft-type4-launch-lineage.md) with one
source-led normal orientation change. The same qualified docked root is resumed
in a fresh Copperline 1.3.0 process. Funding alone uses the reviewed 150→3000
balance fork; purchase, installation, departure, activation and pitch use normal
controls. No object, camera, orientation, count, PC or callback value is edited.

## Why this input

`DrawPackedObjectViewRecord` rejects negative depth, then requires signed depth
to exceed both WORD-negated lateral magnitudes. The near arm additionally needs
depth at most `$4000`; the far arm does not invoke the model callback. The
sampled coordinates here avoid the signed-WORD minimum-value corner case.

The preceding attempt selected `(0,0,-19)`. Its lack of a call is now positively
controlled: `$E792` reads D2.W=`$FFED`, SR=`$2008` (negative), and the next stop is
the `$E814` return with the same model/key and coordinates. Only then is normal
`port1 down` held. `CaptureJoy1InputBits` supplies bit 1; `$C17C..$C1B0` increases
`gViewPitchIncrement` with its existing countdown and clamp to 15. The view-basis
consumer rotates the second/third components using the existing 512-phase Q15
lookup. This direction was selected to turn toward the rearward point, not by
changing the view fields or extending an arbitrary idle wait.

At frame 2921, `$C19E` observes input BYTE 2 and pitch increment 1. At frame
3033 the actual `$E80E` call has increment 10 and view `(0,188,271)`: 271 is
positive, exceeds 0 and 188, and is below `$4000`. The goal succeeds within the
original 256-frame budget, 121 frames after the negative return. Input release
is scheduled after that callback phase's watch; immediate game sampling of the
release is not asserted. No failed authoring or emulator retry occurred.

## Row, selected target and actual execution

The replay again observes count 5, allocated row `$4E87C`, model `$29DF8` and
count publication 5→6. At the view builder, that same row supplies view +6,
which is independently reloaded into A3. The later selected view at `$E816`
retains model `$29DF8` and state byte-offset key 100, even though its construction
address was `$E822`. These are linked sampled values through the known copy and
selection code, not a claim that those two view addresses are one storage owner.

At the accepted indirect call, A1 is `$29DF8`. The narrow CPU read watch over
the established XYZ globals records **PC `$29DFE`, WORD read `$15E5A`, value 0**.
A unique 64-byte match identifies source offset `$295FE` in the pinned main
member. The paused PC is `$29E04`, after the accessing instruction; it is not
substituted for the event's reader PC. This qualifies actual receiver execution,
not just a callback pointer. It does not manufacture a static code fact or claim
that a breakpoint stopped on the raw receiver's first instruction.

The watched SP is four bytes below call-site SP, with return LONG `$E810` on top.
The following 64-byte saved frame agrees with the call-site frame. The ordinary
`$E810` return has the original call-site SP and the same saved frame; `$E814`
then restores **all sixteen captured registers**, including A7, to their saved
slots. SR is outside that MOVEM frame. Saved D0 is 188 whereas call-site D0.W is
271 because the wrapper loads depth after saving its frame; that difference is
expected. Call-to-return takes 27,321 emulated CCK across frames 3033→3034.

The count is six at these sampled stops. Endpoint/frame agreement does not
exclude all intervening writes or establish complete IRQ, DMA, backup or callback
lifetimes. No visible output, live Blitter behavior or source-built parity is
claimed.

## Reproduce and scope

The [source-only fragment](../../runtime/scenarios/fragments/foft-type4-pitch.json)
pins the prior full purchase/launch recipe. Compose it without changing inputs:

```python
import json
from pathlib import Path
f = json.loads(Path('runtime/scenarios/fragments/foft-type4-pitch.json').read_text())
s = json.loads(Path(f['base_recipe']).read_text())
names = [p['name'] for p in s['phases']]
s['phases'] = s['phases'][:names.index(f['retain_through_phase']) + 1] + f['phases']
s['input_events'].append(f['input_event'])
s.update(identifier=f['scenario_identifier'], description=f['description'])
# Write json.dumps(s, indent=2) + '\n' to a fresh private scenario path.
```

Use the existing [session-group CLI](copperline-session-groups.md): first the
composed scenario with explicit `--checkpoint-experiment foft-credit-3000`, then
`runtime/scenarios/foft-type4-clean-control.json` without that flag. Both resume
the same unedited root and use fresh state directories. The recipe test checks
its base hash and composition; the filtered receipt pins the fragment and
composed scenario hashes.

The fork automatically reloads the clean snapshot and verifies saved CPU/source
identity, balance 150 and unchanged snapshot. This time the subsequent **fresh
clean process also completes**, checking zero Type-4 units/install/damage, empty
tracker, original slots and balance 150. It inherits the cold root; it is not a
second cold boot or natural funding proof.

Preparation took 405.14 s for the fork and 0.37 s for the unchanged clean suffix;
fresh emulator sessions took 25.18 s and 5.29 s. Group wall time was 448.13 s.
No target metadata, source, bytes or assets changed, so no export or repeated
assembly/disk gate is appropriate. Media, snapshots and raw captures remain
private. The next source reconstruction boundary is the still-raw Type-4 body
at source `$295F8` (runtime `$29DF8`), now backed by an actual read and return;
its full geometry/write set and static callback bounds remain separate work.
