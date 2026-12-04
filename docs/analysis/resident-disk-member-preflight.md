# Resident disk-member preflight reuse

The ordinary Restore route now lends an exact immutable pre-edit native artifact
from the existing `ListingProjectionService`. Disk-member inspection previously
built and closed a native owner per request; the next edit rebuilt the same
preimage before constructing its changed candidate. This is process-local owner
reuse, not another daemon, persisted native cache, byte store or proof shortcut.

## Same interface, checked ownership

UI, CLI and MCP still reach `restoration.execute` and `execute_owner` under the
canonical target lock. No request parameter selects trusted cached input. Each
operation authenticates actual media/member bytes and checks journal/metadata
projection exactly as before. The resident identity includes canonical target
and project roots, selected member and analysis owner, source context/path,
revision, source package, freshly hashed source/metadata, loaded native backend,
loaded Python implementation and renderer stamps. Wrong bytes never become a
cache hit merely because their size or caller-provided digest matches.

A borrow cannot close the underlying resident owner; the service owns it. Ordinary edits release all member aliases for that owner after action preflight,
before allocating a full native candidate. A qualifying existing authored comment
may retain the borrow through metadata staging and its strictly checked immutable
view, then releases it before assembly or full fallback; see the
[comment transition](resident-comment-edit.md). Failed edits also invalidate. Changed
identities rebuild (or refuse, for unauthenticated/stale inputs); backend or
implementation changes require process restart. The target lock covers borrow,
validation and release. A restart or normal cache reset loses preparation.

## Independent checks retained

The changed candidate still constructs its own projection and independently
assembles native and vasm bytes before atomic publication. The final scoped
full-media `verify` independently regenerates final packages, assembles every
required placement, reinserts and re-decodes them, and emits a member receipt at
that same revision. No subsequent `verify_member` or separate `regenerate` is
needed solely to repeat that already covered final identity. A distinct review
policy or different revision would be a different decision, not duplicate work.
A member-only edit receipt cannot stand in for disk proof.

`workflow_profile` separates pre-edit input authentication, identity checks,
native preparation/cache hit, whole operation, action preflight, changed
projection and candidate assembly. Measurements below refer to actual commands;
uninstrumented internal subphases are not assigned guessed times.

On FoFT main at the recorded immutable revision, ordinary HTTP calls measured:

| Command or phase | Wall seconds | Result |
| --- | ---: | --- |
| First inspection, whole request | 478.32 | Cold resident owner |
| Native preparation within first inspection | 471.41 | One construction |
| Four following inspection requests | 25.13 total | All reuse; authentication retained |
| Edit action preflight | 6.33 | Same owner; zero new native constructions |
| Changed candidate projection/package | 487.18 | Fresh native projection |
| Candidate assembly/verification | 1.39 | Native and vasm exact |
| Whole edit request | 525.62 | Atomic accepted revision |
| Final scoped source/media gate | 491.58 | Separate deterministic/assembly/placement proof |

The cached edit still authenticated inputs in
5.19 seconds and checked resident identity in
0.054 seconds. Preparation on that hit was effectively
zero; the action preflight total includes those checks and native catalog validation.
The whole-edit remainder includes replay, packaging and atomic publication; it is
not assigned guessed internal timings. This eliminates the repeated preimage
construction, not the independently required changed projection or final gate.
No cache token or workflow timing can satisfy a verification policy.

The [FoFT receipt](../validation/foft-drone-read-orientation.json) binds the
source/member revision, actual command timings and final full-media member
receipt. No standalone `verify_member`, extra final `regenerate`, guest run,
rejected target submission or repeated disk gate occurred. One local assertion
was corrected to the renderer's field-derived labels before submitting verify.


## Regression coverage and evidence limits

The independent synthetic fixture checks repeated inspection/edit reuse, fresh
candidate verification, preimage release before candidate construction, edit and
failed/stale invalidation, embedded-view separation, owner-root isolation,
revision/package/context/metadata changes, same-size wrong bytes, missing bytes,
renderer changes and stale loaded backend refusal. Existing member-versus-media
receipt, journaling and scoped type suites remain in force. No guest execution
or original media is used by those fixtures.

The FoFT usefulness test is the separately proved six-byte Drone read prefix,
not the adjacent Fusion body. Its three PC-relative WORD loads feed the existing
orientation-0/1/2 globals. The existing `ModelOrientationPrefix` and bounded owner
can describe that view without equating it to the generic entry-minus-six
writable header. This is source reconstruction, not a new runtime lifetime,
constant-RAM, callback-closure or visibility claim.

## Retain the checked candidate for its unchanged revision

A second avoidable preparation remained after an edit: the changed candidate was
built and assembled, then destroyed; the next inspection rebuilt the same final
input. The normal member-mode `interpret`/`interpret_batch` path now transfers
that candidate to the **existing** resident owner after successful native/vasm
assembly and atomic publication. It is a preparation product, never a receipt.

The transfer is restricted to the selected raw analysis owner, not an embedded
child as a substitute for its owner. It checks the frozen metadata document,
source descriptor and freshly hashed bytes, backend, renderer/implementation
stamps and environment before using the new revision/package key. Runtime-view
and runtime-data-range attachments that the candidate constructor does not carry
are declined. Staging paths are not rebound: the native owner already owns its
metadata and analysis. Failure closes pending state; stale or failed mutations
invalidate aliases as before. Source, member, owner, revision, package, mapping,
metadata, backend, renderer, implementation or environment changes cannot borrow
this product under an old key. No new persistent cache or public request switch
is added.

This is **not semantic incremental analysis**. A type/owner/name change still
releases the preimage and builds the changed candidate in full. Subsequent reads
and preflight can reuse only that unchanged candidate. The ordinary qualifying
comment projection remains separate and clears its owner as before. Full-media
and standalone verification still construct independent artifacts; retaining an
owner cannot satisfy their proof or review policies.

The [colored-point validation receipt](../validation/foft-colored-point-renderer.json)
records the real changed FoFT candidate and following unchanged inspection,
alongside the independent final check. Synthetic regressions additionally cover
new record construction followed by reuse, staging cleanup, assembly failure,
wrong same-size bytes, environment/renderer changes and independent verification.

## Workflow skill qualification and the next decoupling boundary

The [target workflow skill](../../.agents/skills/target-reversing-workflow/SKILL.md)
owns the source/server loop; the
[runtime skill](../../.agents/skills/copperline-game-reversing/SKILL.md) links back
for catalog prechecks, batching and source verification. The
[qualification receipt](../validation/restore-workflow-skill.json) binds this
review to the real title-control batch and a fresh normal CLI inspection, not a
new unchanged assembly gate or another native benchmark.

At member revision `ee8004e977706f7bc6100a6d0e4ec4e574add8316c2b8b3c058827f5054ec096`,
`python -m amiga_reversing.tools.restoration ... inspect --request PRIVATE_JSON`
inspected the existing twenty-byte control owner. It took 12.218 seconds wall,
including 9.269 seconds of input authentication; `reused` was true and new native
preparation was below a microsecond. The CLI used the existing server, actual
pinned member bytes and exact expected revision. No mutation or emulator run was
performed. Existing skill/link, resident invalidation, member/media-scope,
comment-fallback and session-group tests passed: 64; the optional synthetic live
emulator test was skipped. Session-group tests are orchestration controls; the
previous actual runtime qualification remains separately linked in its guide.

The real title unit grouped 23 independent owner/name/comment actions, then one
record action that needed the newly created owner and fresh catalog. Both used
the resident preimage. Client waits were 597.705 and 539.276 seconds; candidate
projection/package took 524.498 and 478.954 seconds, while candidate assembly took
1.386 and 1.754 seconds. One independent final gate took 466.462 seconds. These
are nested components of different operations, not additive CPU attribution.
They expose why simply deferring assembly cannot eliminate the long wait. The
retained record profile separately measures 330.668/522.318 CPU seconds in three
control-read proof collections; unknown dependency changes still require full
analysis. No changed-fact speedup is claimed by updating the skills.

The exact current barrier to a browsable deferred batch is
`execute_owner -> _apply_member_change`: the target lock spans staged journal
replay, effective metadata, `_member_packages`, package composition, candidate
build, atomic state/package publication and resident promotion. Failed temporary
candidates are discarded. A canonical member revision currently represents that
combined transaction; there is no separately durable unverified draft revision,
and normal `verify` also holds the target lock. Merely omitting rendering/build
would change the meaning of accepted state and leave the package/receipt binding
unsound.

The smallest next boundary to qualify is an explicit pinned, unverified batch
under the existing owner, retaining its parent revision, exact input/metadata/
backend dependencies and failure history. Separate rendering/verification must
read an immutable snapshot, use isolated private outputs, report that batch and
never certify a newer edit. It must not create a second server or borrow the
candidate conclusion into the independent media gate. Until a real parity and
latency trial proves this, deferred fact commits, off-lock verification and
parallel emulator scheduling remain experimental, not the skill's default.
