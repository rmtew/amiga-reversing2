# Drone read-orientation prefix

The accepted `DrawDroneModel` reads source `$2930A..$29310` (runtime
`$29B0A..$29B10`) through three WORD loads at `$29B16/$29B1E/$29B26`.
They copy, in order, to `gModelOrientation0/1/2` before the coefficient builder.
The existing six-byte owner now binds one `ModelOrientationPrefix`, reusing its
three WORD fields. The native renderer derives consistent field labels from
`droneModelReadAngleWords`; all three PC-relative consumers resolve to them.
No per-slot address references, new custom type, owner or code entry are added.

The generic `type6ModelOrientationWords` header at `$29B10..$29B16` remains
physically separate and its source is unchanged. These facts describe the
reader's view; they do not prove exclusive storage, unchanged live values,
callback closure or the intended relationship to generic header writes.
Adjacent Fusion code/data is left alone because its new consumer proof was not
part of this bounded pass.

The normal Restore HTTP interface applied four authored actions in one atomic
batch at revision `2f59c96b11ea262911dd9af9bd88c3e6505ca3c2d0504c92fd64a47d3334af44`. The source test also exercised the
[resident preflight reuse](resident-disk-member-preflight.md): inspection and
action preflight share only the exact pre-edit owner, released before the
changed candidate. Existing journal prefixes, types, other layouts, references,
register seeds, members and all 37 INCBINs are preserved.

Final scoped full-media verification independently regenerated all packages,
reproduced native and vasm members, and rebuilt all four direct plus one
embedded placements. All 287 regenerated sectors independently re-decode;
the IPF equals the authenticated original. Its current main-member receipt
makes a duplicate standalone member verification unnecessary for this decision.
The exported reader is additionally checked through `build.py` when published.
There is no new game/emulator execution or runtime-lifetime claim.

The [compact receipt](../validation/foft-drone-read-orientation.json) records the
exact spans, source review, phase timings and final proof. The publication test
batch passes 168 cases. Historical scalar-footprint `[partial]` and alias/ORG
baselines remain separate, unchanged and not claimed fixed.
