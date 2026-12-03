# Observing replacement disk-set members

The original-media handoff authenticates boot and main at their load boundaries.
It does not identify a replacement member subsequently loaded over main's address
range. In particular, an address of `$58000` cannot distinguish FoFT music banks.

The initial supported operation observes a complete loaded member **before its
initializer mutates it**. Subsequent source-row phases may explicitly select that observed member. The
bootstrap stays bound to its original owner; replacement phases borrow the
selected member’s accepted native analysis without rebinding main.

## Checked input and result

At canonical single-visit source stops, a scenario may declare:

```json
{"loaded_member": {"action": "begin", "member_id": "music-5", "descriptor_register": "a0"}}
```

and, at the later pre-initialization stop:

```json
{"loaded_member": {"action": "verify", "member_id": "music-5"}}
```

The original-media coordinator supplies the canonical owner and actual recovered
bytes. The scenario cannot provide runtime addresses, lengths, hashes, private
paths, or a compiled plan. Compilation derives these from one unambiguous load
relationship. The first slice supports whole-member, absolute-address transfers
up to the transport's existing one-MiB read limit and descriptors up to 64 bytes.
Partial transfers and ambiguous relations fail closed.

`begin` checks the actual descriptor register against the canonical source
member's descriptor address and compares those descriptor bytes. It starts a new
load epoch and retires root identity windows intersecting the destination,
even if a later check fails. Descriptor selection is evidence of selection, not
proof of all subsequent reader semantics. Those require the actual caller and
copy-loop evidence.

`verify` requires that same member's pending epoch and compares every installed
RAM byte with the canonical member. The full source owner is authenticated by
size and SHA-256. An embedded alias is extracted from that authenticated owner;
a correctly hashed standalone child cannot substitute for its owner. Revision,
plan and owner-byte checks precede and follow each observation. Same bytes at
different member identities do not substitute for one another's load epochs or
descriptors.

The receipt has `kind: loaded_member_observation`,
`scope: sampled_runtime_member`, the revision/member/owner identities, exact
source window, runtime base, size, descriptor identity and epoch. It explicitly
reports:

```json
{"code_execution_admitted": false, "media_rebuild_verified": false, "all_placement_coverage": null}
```

This receipt is not a disk verification receipt or a boot handoff. A RAM match
establishes an affine observation at that stop; it does not prove that the bytes
remain unchanged, that a callback is reachable, or that a sample is audible.
Execution mapping selects that member’s accepted native code and freshly
compares its code window at each stop. Reusing the old main mapping in an
overwritten interval is refused, including overlapping identity windows and
observational writer/breakpoint hints.

## Current public route

Only the existing reviewed FoFT original-media coordinator currently supplies
this observation hook. The model and observer are disk-set generic and tested
against the independent DOS/NDOS fixture. Existing SGII/direct/checkpoint paths
cannot execute these actions without such a checked coordinator. Their behavior
and bootstrap policies are unchanged.

Generate the normal FoFT menu scenario with:

```sh
python -m amiga_reversing.tools.foft_music_load_scenario --output <private-scenario.json>
```

Run it through `copperline_session --original-media-prefix foft` with the pinned
original IPF, authorized ROM, explicit pinned Copperline executable and a fresh
private state directory, as documented in `copperline-runtime.md`. Keep media,
RAM comparisons and raw captures private. The author does not launch a runtime
or force guest state. Its bounded key route selects original menu choice 9
(resource 5, subsong 1), then observes the initializer body, a normal tick body and its IRQ return.

## Source-qualified overlay execution

After a preceding `begin`/`verify` pair, a phase may select a logical member:

```json
{"runtime_member_id": "music-5", "breakpoint_stable_key": "s0:00001036:instruction"}
```

Compilation borrows that member's native analysis owner under the existing
identity/revision cache key. It derives the source window and affine address
from the canonical load relation, and resolves the source key only within that
window. Embedded members borrow their existing owner with the bounded source
bias; they do not acquire independent analysis. No authored compiled plan or
subject is accepted. A new `begin` retires the current overlay epoch.

At runtime the selected member must match the current verified epoch, source
owner bytes and revision. Its identity window must be native-owned accepted
code with the existing minimum sixteen-byte rule; a short entry stub cannot
borrow mutable header data to meet it. Every stop still performs the normal
fresh PC/code comparison against the selected owner file. Observing an entire
member before initialization does not certify it forever after initialization.

Terminal resolution composes the original main handoff, the latest matching
begin/verify receipts, the current phase's member/epoch and the fresh owner code
match. It never pretends the replacement was the original boot payload. The
pre-initialization receipt itself continues to report
`code_execution_admitted: false`: code qualification belongs to each subsequent
phase, not to an unrestricted permission conveyed by that receipt.

Current bounds remain explicit: only one active observed replacement is kept,
whole-member transfers and unique load relations are required, and root-region
names cannot be borrowed for overlay captures. This is not a loader detector,
callback closure rule, disk receipt, permanent runtime mapping or audible-output
proof. New unrelated loaders need their own source-supported observation points
and an existing checked original-media coordinator.
