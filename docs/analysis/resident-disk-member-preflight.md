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

At that pre-draft qualification, the barrier to a browsable deferred batch was
`execute_owner -> _apply_member_change`: the target lock spans staged journal
replay, effective metadata, `_member_packages`, package composition, candidate
build, atomic state/package publication and resident promotion. Failed temporary
candidates were discarded. A canonical member revision represented that
combined transaction; there was no separately durable unverified draft revision.
Normal current-owner `verify` still holds the target lock. Merely omitting rendering/build
would change the meaning of accepted state and leave the package/receipt binding
unsound.

That barrier motivated the immutable draft qualification below: pinned parent,
inputs and implementation, retained failures, isolated projection/verification
and actual concurrent stock inspection. Atomic promotion and dependent native
catalogs remain unimplemented. Neither private verification nor qualified
snapshot concurrency implies deferred accepted facts or parallel emulator
scheduling; the synchronous checked path remains the publication default.

## Opt-in immutable drafts

This first slice adds private drafts to the existing disk-set Restore owner;
it does not change the synchronous checked-edit default. There is no second
analyzer, emitter, accepted target path or persistent native cache. The staged
metadata is **authored and unverified**, not an updated accepted native graph.
The stock journals, metadata and generated package remain unchanged.

| Operation | Input / result |
| --- | --- |
| `draft_create` | Exact parent revision, canonical editable analysis member, actual hash-authenticated member bytes and normal scoped catalog `entries`. Reuses resident preflight, appends/replays the ordinary journal in private copies, returns immutable draft identity. No source projection or assembly. |
| `draft_query` | Parent + draft identities and member; bounded `metadata_field`, `offset`, `limit`. Returns authored metadata, staged actions, pin status and work attempts. It does not wait on the draft worker lock or create native catalog entries. |
| `draft_project` | Same exact draft/input binding. Existing `_member_packages` and package composer produce an isolated private candidate off the stock lock. Returns candidate revision/package hash; status remains `projected_unverified`. |
| `draft_verify` | Exact parent/draft plus `expected_candidate_revision` and `expected_source_package_sha256`; select media mode with actual original `media_paths`, removing member-mode paths. Runs normal independent full-media `verify` on that private candidate. |
| `draft_promote` | Always refused in this foundation, even with a successful private candidate receipt. No copy-back or bypass flag exists. |

The normal CLI accepts these operations with private request JSON. For long work:

```sh
python -m amiga_reversing.tools.restoration --timeout 7200 --target "$TARGET" draft_create --request "$PRIVATE_REQUEST"
python -m amiga_reversing.tools.restoration --timeout 7200 --target "$TARGET" draft_query --request "$PRIVATE_DRAFT_QUERY"
python -m amiga_reversing.tools.restoration --timeout 7200 --target "$TARGET" draft_project --request "$PRIVATE_DRAFT_BINDING"
python -m amiga_reversing.tools.restoration --timeout 7200 --target "$TARGET" draft_verify --request "$PRIVATE_MEDIA_CHECK"
```

`--timeout` sets only the positive finite HTTP wait, not a verification or guest
execution budget. The previous fixed default of 180 seconds is shorter than the
measured native preparation; a timeout does not cancel a server worker. Inspect
its actual draft status and owning process before retrying. This trial does not
add a UI draft editor or claim that every frontend advertises the new operations.

Each private draft retains a valid frozen parent and separate staged journal/
metadata under ignored `.amiga_reversing/restore-drafts`. The staged tree's old
package deliberately remains its parent package: **never open it as a current
target**. Projection loads the frozen valid parent, applies only the staged
state and invokes the existing renderer. Caller paths cannot select a different
snapshot/output root. Immutable-file hashes, canonical root/member identity,
actual owner bytes, parent/package/metadata, loaded backend, renderer/settings
and implementation stamps are checked; full-owner authentication remains
mandatory. A correctly hashed embedded child is not a substitute for its owner.

Failures retain their operation, reason and worker PID. Stale drafts remain
queryable as stale authored evidence; they cannot certify current facts. A new
render uses a fresh fixed private directory; failed output is not overwritten.
Verification pins the returned projected identity and uses separate native
regeneration, assembly, placement writes and re-decode. Its receipt names the
candidate revision; the existing stock review policy rejects it for the parent.
Full-media success never silently changes the current owner or marks a draft
accepted.

This slice stops at a privately verified candidate. The next subsection gives
the minimal receipt-bound promotion and conditional dependent-catalog boundary.
Neither can be replaced with relaxed validation, a second server, or manual
copying of staged files into the canonical target.

### Subsystem cadence and the next draft seam

The galaxy-map pass uses one publication freeze for the saved/retained matrix
lifecycle, projection layout and interactive return boundary. Its first local
group declared two existing 18-byte owners as the existing `WordMatrix3x3` and
added three comments. That checked member transaction took 528.15 seconds:
464.09 projection/package and 1.45 assembly, with exact pre-edit preparation
reused. It was **not published or disk-verified as an intermediate milestone**.
A local preservation review took no new native preparation.

The scope then expanded to the 257-point projection buffer and appended-reference
contract. Their owner/type already existed in the original parent. Fresh contexts
were required because the first normal transaction had advanced the revision,
not because this example needed a dependent draft type. Had the wider scope been
known up front, these compatible facts could have shared one ordinary batch.
The named cursor WORDs remain ordinary scalar globals. A cheap attempt to group
the marker's existing named scalar contracts refused with `record array overlaps
an existing element contract`; those valid contracts were retained, not deleted
to make a new record fit. No expensive failed target request was needed.

The current synchronous seam is
`execute_owner -> _apply_member_change -> _member_packages -> member assembly ->
atomic current-state/package publication`. Each accepted ordinary group must
project its changed facts before it returns. A private local group is therefore
not a cheap unverified native-facts iteration, even though resident reuse removes
duplicate pre-edit preparation. Full-media `verify` is separate and is run only
on the frozen final source. The source case records its matching groups and final
gate at that subsystem publication freeze. Notes and skill edits trigger no render.

#### Smallest safe next change; not implemented here

First add **receipt-bound atomic `draft_promote`** for an already projected and
independently verified immutable candidate. Under existing job/target locking,
recheck the exact parent revision/package, current byte-bearing owner inputs,
backend/settings/implementation identities, immutable staged files and candidate
revision/package. Require the matching verification receipt and its scope;
member proof must never become full-media proof. Publish journal suffixes,
effective metadata and the exact reviewed package atomically through existing
history/persistence helpers. Stale inputs, tampering or failed verification must
leave stock untouched and retain the failed draft. Test crash/failure rollback,
lock order, stale parent and receipt substitution before enabling the operation.
Do not copy a private candidate over stock or relax the accept policy.

Only when a batch genuinely creates a new owner/type that another action needs,
add a **revision-bound dependent draft catalog**. It must inspect the draft's own
checked native projection, return contexts carrying that immutable draft and
parent identity, and accept them only into a new immutable draft revision/lineage.
Stock contexts cannot be relabelled as draft contexts. Changed facts/inputs need
fresh preparation or conservative fallback, and only the final child candidate's
receipt may certify promotion. This map pass does not prove that such a feature
is required for its independent record declarations.

Existing `draft_query` exposes authored metadata, not new C admission or dependent
catalog facts; `draft_promote` still always refuses. Off-lock private projection
and verification with concurrent stock inspection were previously qualified over
real HTTP. Ordinary current-owner edits and verification still serialize; use
pinned snapshots for independent review rather than claim those locks are gone.
This pass changes the workflow skill and records the boundary, without adding a
second analyzer, cache, draft API or another renderer.

### Real opt-in qualification: same stock owner, separate private jobs

The [filtered live receipt](../validation/member-draft-live-trial.json) records
one real two-comment title-control batch. These are proposed draft clarifications
of BYTE-set/WORD-test representation and the strict signed post-draw `Z > 900`
predicate, not accepted source changes. The last accepted title analysis remains
`34dd93fa`; its matching verified export is `8fadc023`. Skill-only `f538ed72` and
this framework trial do not create another export.

| Measured operation | Wall seconds | Evidence |
| --- | ---: | --- |
| Cold parent inspection after required implementation restart | 461.93 | Fresh native preparation; reported separately, not omitted setup |
| Next same-revision inspection | 9.88 | Resident owner reused |
| Draft creation before source projection | 47.49 | Normal catalog, two journal overwrites/replay, no new native construction |
| Draft facts query before projection | 10.17 | Authored metadata, not new accepted C facts |
| Private projection | 510.98 | Existing renderer; only the two reviewed comment texts differ |
| Draft query while projection remained running | 12.01 | Normal HTTP/CLI route, pinned facts |
| Stock native inspection while projection remained running | 11.38 | Resident artifact reused; exact pre-draft row agrees |
| Independent private-candidate full-media gate | 501.81 | Separate normal regeneration/native/vasm/placement proof |
| Draft query / stock ownership query during that gate | 20.56 / 3.60 | Both completed before verifier exit |

This reduces interactive blocking by moving work to a pinned snapshot, not by
making native analysis faster. It is not an end-to-end A/B speedup against a
second normal mutation: the existing common renderer runs unchanged, and the
clean independent verifier reproduced the changed candidate package. Total
projection/verification work remains visible. The stock source, metadata,
journals, package and all 37 assets are byte-identical before and after; the
private candidate passed all four direct plus one embedded placement, independent
re-decode and original-identical IPF. No game/emulator run or raw capture was
needed, and no verified private candidate was promoted.

Two real seams were retained rather than hidden. First, direct domain concurrency
tests passed but the outer HTTP router still held the stock lease. A real query
waited 464.52 seconds; a controlled outer-route test reproduced it before the
narrow worker routing fix. Ordinary reads/writes/current-owner verification still
hold their lease and operation-local read snapshot. Unsupported promotion is now
rejected early in HTTP, avoiding a stock/private-job lock-order inversion without
implementing promotion. That disjoint refusal was regression-tested after the
live gate; the successful renderer/verifier paths were unchanged. Final focused
tests: 127 passed. Skill metadata/link checks: two passed.

Second, the first saved draft refused its preparation fingerprint after a
router-only restart. Actual input, metadata, backend and explicit helper hashes
matched, but the opaque key changed. It also includes process environment and
renderer file stamps that were not separately retained then; the contributor
was not retroactively guessed. No key was rebound. One fresh native preflight
and draft were required under the final process. New drafts retain component
hashes/stamps and name differences without storing environment values. A restart
can invalidate execution eligibility even though authored evidence remains
readable; do not promise restart portability from file persistence alone.

The first client also looked for changed comments on page zero of 1,438 entries.
It recovered the persisted draft and used the correct bounded page, without
recreating the batch or its native owner. Prefer returned action identities and
paged fields over assuming the first page contains a change. The CLI now accepts
a positive finite HTTP wait so a long native operation need not hit the old
180-second transport default; no engine/verification limit changed.
