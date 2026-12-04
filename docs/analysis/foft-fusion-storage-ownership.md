# Fusion expiry: marked storage is not a freed slot

The [expiry witness](../runtime/foft-fusion-natural-expiry.md) ends at the
ordinary system-dispatch return `$2DFE2`: pointer `$4E87C` retained, lifetime
and active zero, state WORD +12 `$FFFF`, and object count six. Those are three
different domains. An inactive tracker does not clear its pointer; a marked
state is not a count decrement; a changed count alone would not prove reuse.

## First ordinary consumers

On the unrefreshed ordinary flight branch, the next object pass calls
`BuildPackedObjectViewRecords`, then `DispatchObjectStateActions`, then the
accepted-view transform and draw chain. Navigation/encounter refresh and other
mode branches remain separate; this is not a universal next-frame claim.

| Source/runtime site | Proven operation | Storage consequence |
| --- | --- | --- |
| `$29EA2` / `$2A6A2`, `ObjectViewScanState` | Read state +12; zero prepares a view, `$F0F0` copies the marker to view +10, other nonzero values branch to rejection | `$FFFF` does not produce a packed view on this branch |
| `$2A22E` / `$2AA2E`, `RejectPackedObjectViewRecord` | Advance state/orientation/action by 20/10/20, leave view cursor unchanged, reduce the stacked returned view count, continue DBF | No state-row copy, physical deletion or global count decrement on rejection |
| `$2A280` / `$2AA80`, `ObjectMotionNextState` | Nonzero marker is rewritten `$FFFF`, then advance; category motion is skipped | This row's movement is suppressed; its storage is not compacted by this arm |
| `TransformAndCullObjectViewRecords`, `.compact_tail` | Copy three LONGs at stride twelve between packed-view slots | View compaction is distinct from twenty-byte state, ten-byte orientation and twenty-byte action storage |

The rejected-view path adjusts a **stacked result count**. The caller later
uses accepted/transformed views separately from `gObjectStateCount`. Optional
paired-object appends inside the builder can independently increase the global
count; do not describe the whole function as count-write-free. Other rows,
callees, interrupts and broader aliases are not closed by this local proof.

## Next append and other count writers

`TryLaunchFusionProjectile` does not search for an expired marker or free-list
entry. It loads the current global count, forms the original WORD-indexed
`20*count` displacement from `objectStateStorage`, stores the new address in
the tracker, initializes that state and the separately indexed orientation,
then increments the global count. For the known in-range value six, **if it
remains six until the next accepted launch**, the destination is `$4E890`
(slot six), not the expired `$4E87C` (slot five). The new marker is cleared at
the new row; there is no old-row clear in this inline append. This is a source
conditional, not an observed second launch or a global count/range bound.

There are separate ways to change the prefix. The missile countdown-zero arm
at source `$5FE` / runtime `$DFE` decrements `gObjectStateCount` and clears its
own missile flags; it does not identify the expired Fusion receiver. Encounter
repopulation assigns a freshly generated base to the count at source `$29864`
/ runtime `$2A064` after writing new records. Neither operation is a Fusion
free-list claim. An address coincidence after such a writer would require
actual source/destination and row identity, not count equality alone.

## Durable source changes

Normal scoped Restore updates three existing authored comments: Fusion append,
Fusion expiry, and marker-based view admission. The append comment also removes
the stale claim that Fusion dispatch is unobserved while keeping the distinct
launch/entry-minus-six headers and unproved global bounds/lifetimes explicit.
No labels, types, register seeds, ownership facts, code or data are changed.
Comment source points, authorship identities and prior journals are preserved.
All noncomment source lines and other member sources remain identical.

The native comment codec checks the existing 191-byte limit before submission.
The three-comment atomic batch uses full candidate validation: the current
resident comment projection intentionally admits only **one** existing comment
edit. It is not widened or bypassed. One independent final gate follows on the
changed package, rather than repeating a separate member-only final gate.

## Exact live boundary

There is **no retained post-expiry checkpoint**. The funded scenario forbids
checkpoint saving and automatically reloaded the clean docked baseline; the
emulator process has ended. Scalar captures cannot reconstruct its full state.
Only an unedited docked root is retained for the pre-edit revision. The comment
edit changes the owner revision; no historical state is rebound to it. The old
in-flight checkpoint belongs to another revision and is not rebound.

Therefore no new emulator run or repeat of the 201 visits is performed. The
first ordinary `$FFFF` consumer is source-proved, not newly observed after the
expiry stop. A live storage transition would need an explicitly qualified
edited-state continuation/checkpoint that retains funding provenance, or an
observation added while a future expiry execution is still alive. This pass
does not introduce either runner capability or imply that raw captured bytes
can satisfy it. The exact missing observations are the first post-expiry state
scan and any actual overwrite of `$4E87C`, including its writer, source rows,
count and mode. Physical reuse and all-writer lifetime closure remain open.

## Verification and publication

The [filtered receipt](../validation/foft-fusion-storage-ownership.json) records
normal scoped authoring, protected metadata/journal/source checks and the one
independent full-media gate. Native and vasm match for main, boot and bank 5;
bank 9 remains the shared main-owner slice. All four direct and one embedded
placements are present, 287 sectors are regenerated, independent re-decode
passes, and the private rebuilt IPF equals original SHA-256
`da33fc1e068d73078094fc4cb6f72ab69a9c2f30f4094b8321033aedb6237b93`.
All 37 INCBINs remain unchanged. Fact-template refresh independently materializes
the updated journal/metadata checkpoint without adding raw media or byte captures.

The three resident inspections took **10.98 / 8.71 / 9.15 s**. Accepted batch
validation took **477.23 s**, including **1.62 s** candidate assembly; the
three-comment batch intentionally falls back from the single-comment fast path.
Independent final verification took **486.73 s**. A comment-length check and a
private backup-directory check were corrected before their respective RPCs;
there were no target resubmissions or repeated full gates. Existing comment
codec validation and exact protected-source/asset checks are the focused tests;
no unrelated suite or known baseline test is rerun.
