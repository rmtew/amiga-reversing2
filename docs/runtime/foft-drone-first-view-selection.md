# Drone row to renderer: first post-deployment frame

The [filtered nine-stop result](../validation/foft-drone-first-view-selection.json)
closes the allocated-row → packed-view → category update → transform → draw-selection
edge for the staged Drone from [the deployment checkpoint](foft-drone-deployment.md).
It explains a concrete negative-depth draw attempt. It does not execute or admit
raw receiver `$29B16`, and does not establish every frame of the previous 256-frame
negative search.

## Source-first discriminating probe

Ordinary flight calls `BuildPackedObjectViewRecords` at `$ECA`, then
`DispatchObjectStateActions` at `$ED0`, then transform/cull at `$F02` and depth draw
at `$F24`. Thus packed positions precede this frame's action update. The initializer
appended physical state row 5 at `$4E87C`, saved offset 100 and model `$29B16`.

The builder scans its marker at `$2A6A2`. Zero prepares an ordinary view; other
markers have separate paths. Each origin-minus-current-origin WORD is shifted
left 14, with signed-overflow rejects, then combined with the local difference.
Category 8 is not excluded. Rejection preserves the packed cursor; acceptance
copies the model pointer and state offset into a twelve-byte packed record.

The category-8 update starts at `$2AB96`. A negative target-view key takes the
untargeted path: copy current view origin and player position, add 400 to the
second component, then apply the existing coordinate wrap. A nonnegative key
instead selects another state and steers toward it. This path does not allocate
another entity or independently decrement the deployment stock/count.

The experiment reused the **same reviewed balance-only fork**, normal shop
purchase, menu exits, departure and F4/fire activation. It made no new edits.
A goal at the accepted scan instruction matched the actual A0+16 model LONG;
subsequent stops observed the first following build, update and transform. Only
then did a sixteen-frame/128-visit goal select the model at `DrawPackedObjectViewRecord`
`$E78E`. It matched on the first draw-helper visit, so no extended flight search
was needed. All canonical stops matched the pinned member/revision.

## What the original game actually did in this fork

Deployment returned in frame 2915. The next scanned row was the same physical
row 5, marker 0, category 8 and pointer `$29B16`, in frame 2918. Origin words matched
current `$F5B6..$F5BA`; after the first origin shift, D0.W=0 and SR=`$2004`
(V clear). This is not an unvisited row or first-component overflow rejection.

The packed build returned two accepted views from six state records. The Drone
was packed row 1 at `$E822`, offset 100, with relative coordinates **(-19,400,0)**.
Its original local position was(457,400,256), while the player's first component
had advanced to476. The category-8 update was then reached on A0=`$4E87C` and
changed local position to(476,400,256), retaining category 8, marker 0 and model.
The already-built packed row stayed unchanged at the sampled action-return
endpoint. These endpoints prove the observed ordering, not continuous exclusion
of intervening writes or global row lifetime.

Transform/cull retained both views. The Drone became **(0,399,-19)**, still with
pointer `$29B16` and offset 100. At frame 2919, the depth-draw entry still had count 2;
its actual selection moved the Drone to row 0 at `$E816` and reached `$E78E` with
those same three coordinates. The row is therefore updated, packed, transformed
and selected by the ordinary renderer, rather than being omitted from it or
requiring a different callback-dispatch path in this sample.

## Exact remaining draw boundary

`$E78E` loads the depth WORD into D2. `$E792` branches to return `$E814` if negative,
before the frustum magnitude checks, the callback load at `$E7B2`, or the indirect
call at `$E80E`. The observed depth is -19, so **the original source predicts an
early negative-depth return** for this entry. The probe stopped at entry: it did
not record the post-load flags or the branch itself. Keep that distinction
explicit instead of labeling a predicted branch as a captured execution.

A minimal next confirmation would stop at `$E792` and `$E814` from this same
suffix. A useful callback-execution experiment instead needs a source-led normal
view/target change that produces positive depth and passes both frustum tests;
just waiting longer or changing the stored pointer would not test it. Do not
admit `$29B16` as code from its stored value or manufacture a draw visit. No
position/target edit or new checkpoint adapter is introduced here.

## Reproduce without duplicating the purchase route

The [suffix fragment](../../runtime/scenarios/fragments/foft-drone-visibility.json)
is composition data, **not a standalone CLI scenario or a new runner command**.
Compose it with its hash-pinned published base in private scratch, then pass the
result through the usual canonical CLI and the reviewed fixed balance adapter:

```python
import hashlib, json
from pathlib import Path
fragment = json.loads(Path('runtime/scenarios/fragments/foft-drone-visibility.json').read_text())
raw = Path(fragment['base_recipe']).read_bytes()
assert hashlib.sha256(raw).hexdigest() == fragment['base_recipe_sha256']
scenario = json.loads(raw)
scenario['identifier'] = fragment['identifier']
scenario['description'] = fragment['description']
scenario['phases'].extend(fragment['phases'])
Path('/workspace/scratch/drone-visibility.json').write_text(json.dumps(scenario))
```

Use `copperline_session --target amiga_raw_foft --original-media-prefix foft`,
the verified original IPF/ROM, `--checkpoint-load` with the immutable clean docked
receipt, `--checkpoint-experiment foft-credit-3000`, a fresh private state directory,
and that composed `--scenario`, with `--run`. The runner verifies source, checkpoint
and input bindings; the composition hash is not a replacement for those checks.
The edited run cannot save a clean descendant. Final automatic baseline reload
restored all saved CPU registers, balance 150 and the unchanged snapshot.

Total measured command wall time was 482.11s. Separate compilation/execution timers
were not collected for this standalone invocation; do not infer them from frame
counts. Native preparation was CPU-active during the waits. Two cheap authoring
errors were corrected before the successful run (non-instruction stop, oversized
read); the latter also caused one immediate canonical preflight rejection before
emulator execution. There was one successful emulator attempt, not a gameplay retry.

No source metadata, buildable listing, assets or exports changed. The existing
native/vasm and five-placement proof remains at the unchanged member revision;
those checks were not repeated or claimed as new disk proof for this experiment.
Raw states, receipts and captures remain private. Only the recipe suffix and
filtered field/phase evidence are published.
