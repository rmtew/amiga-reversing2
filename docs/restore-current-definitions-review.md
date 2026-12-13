# Current-definition Restore draft: architecture and review record


**Current direction:** [the single-workflow replacement boundary](#single-workflow-replacement-boundary--architectural-checkpoint)
below supersedes the operational recommendations in the historical prototype
sections. Those sections and receipts remain evidence, not a recommendation to
keep multiple authoring clients or representations. No cutover is authorized.

Latest focused checkpoint: [primary extent-reference contract](#primary-extent-reference-contract-after-5fa8015f--test-first) and [measured final-guard interface blocker](#layout-comparison-and-the-final-guard-interface-blocker). This is test-only; latest production code remains 5fa8015f. Storage adoption, strict total-work, allocation and replacement acceptance remain red.

This is an opt-in review prototype, **not the production Restore default**. It is
useful now for browsing accepted source, annotations, and the qualified bounded
source interpretations below. It is not yet a general replacement for semantic
analysis or a release verifier. Keep original inputs, checkpoints and generated
packages private. Git owns durable edit history.

## What is authoritative

A small component manifest binds complete current definitions through immutable
group/chunk indexes and JSON objects by hash and size. Reopen needs that root,
its reachable objects, compatible tooling and freshly authenticated original bytes.
It does not need prior manifests, a journal, generated source, a resident native
arena or a hidden analysis cache. Parsed JSON and native query indexes are
reproducible, disposable reader state.

Input and native backend identity are enforced. An old engine identity must not
be made current by rewriting its digest. Admission/migration is a distinct,
explicit operation. Earlier same-engine Main sessions required no new admission;
the new native interface below used one fresh, separately timed admission.

## Qualified entry points

| Task | Current route | Evidence boundary |
| --- | --- | --- |
| Open and browse | `RevisionStore.open_current(..., revision=...)`, then `.view().query(...)` | Immutable revision; does not claim latest HEAD or runtime observation. Only selected source rows are rendered. |
| Add, replace, remove annotations | `CurrentDefinitions` adapters / normal Restore and JSON-lines client | Shared scoped atomic publisher; exact owner, source-boundary and native codec checks; unrelated cells compose, overlapping cells refuse. |
| Routine input interpretation | `set_routine_source_inputs` / `reset_routine_source_inputs` | Explicit nominal-role subsets, or `from_call={start, site}` derived at an accepted direct PC-relative call; closed fixed-field callee source only, not global types or return effects. |
| Constant-base record interpretation | `bind_record_view` / `remove_record_view` | Qualified fixed producer/count/stride, retained row views and local scalar consumers. |
| Compose source interpretations | Shared operand-expression ownership | Independent keyed cells compose/reset in either order; overlapping claims and changed dependencies refuse. Source-page sharing is allowed. |
| Export a saved revision | `source_definition_records export --component-state` | Existing analyser-free emitter; source and asset package, **not disk verification**. |
| Inspect a counterfactual projection | `project-record` | Read-only result, not permission to save. |
| Wider dependency query/edit | `record-scope`, `owner`, `start_owner` | Experimental. Can require broad preparation, and may refuse uncertain calls/storage/aliases. |

Routine interpretations change local source operand bindings. They do **not**
retract legacy global type policy, accepted analysis facts or call/alias effects.
The listing's `KNOWN` input comments still describe that retained policy. Do not
present a source-only interpretation as a proved global type/layout edit.

The callee's local native preflight admits exact LONG field loads into A0–A6 through
the ordinary transfer, including their proved local pointee consumers. It still
refuses calls, unknown pointee dereferences, other LONG/index/stack accesses,
other address-register writes, interior input contracts and unowned memory
operands. Shared expression ownership does not make runtime memory disjoint or
prove IRQ, DMA, allocation or lifetime properties.

## Interactive review loop

Use a disposable private store. Existing accepted stores can reopen directly;
one-time migration is not normal startup. The existing review client is:

```sh
python -m amiga_reversing.tools.definition_edit_session \
  --store "$STATE" --original "$ORIGINAL" --revision "$REVISION"
```

Send JSON objects, one per line. Every request names `expected_revision`; every
successful write returns the new revision to use next. Supported commands include
`view`, `add_comment`, `replace_comment`, `remove_comment`,
`set_routine_source_inputs`, `reset_routine_source_inputs`, `bind_record_view`,
`remove_record_view` and `refresh`. See the [client](../amiga_reversing/tools/definition_edit_session.py)
for exact fields. A stale save refuses; `refresh` explicitly opens HEAD before a
new attempt. It never silently merges a background result over annotations.

Freeze a useful source revision for export. Continue unrelated analysis on a
newer HEAD if useful; the exporter reads its immutable subject. A success for the
older revision does not certify those newer edits. Broad `start_owner` work uses
a separate process; it is not a prerequisite for the foreground fast commands.

Source interpretation owners are current transformation definitions, not an undo
stack. Their shared baseline slots retain source presentation order, while
operand-location ownership determines which bindings may change. Last-owner
reset removes the registry and restores the exact baseline. Disjoint routine and
record owners can reset in either order. Unregistered expression changes do not
silently rebase the registry. Legacy single-family transforms can be adopted
without analysis; mixed legacy families still require explicit migration/reset.

## Export and independent proof

```sh
python -m amiga_reversing.tools.source_definition_records export \
  --component-state --revision-store "$STATE" --revision "$SAVED_REVISION" \
  --original "$ORIGINAL" --output "$PRIVATE_EXPORT"
```

The private output is `package.json` (`source_text` plus evidenced asset records)
and a receipt binding its hash to the requested revision. It is not itself the
sealed buildable-tree envelope. Use the existing
[`build_source_package`, `collect_package_includes`, `materialize_source_package`](../amiga_reversing/disasm/source_package.py)
with the pinned subject's policy hash, input identity and configured SDK to build
and validate that tree. Do not substitute newer HEAD metadata. `validate_source_package`
checks file hashes/inventory before either assembler is invoked.

The alternative `--checkpoint` route consumes a portable current definition
snapshot. It now validates shared ownership just as component export does. A
portable snapshot's revision and its originating component revision use different
encodings; retain their explicit mapping. Both routes produced identical source,
assets and complete materialized trees in the handoff case.

Export is off the edit path. It still hydrates and renders the complete member;
full diagnostics are deliberately unavailable from the source-only artifact.
Full semantic diagnostics require analysis. Native/vasm equality, original disk
placements and complete-media equality are separate checks. The prototype export
receipt has `disk_verified: false` and cannot satisfy a disk-proof requirement.

## Current acceptance and limits

The [handoff receipt](validation/definition-review-handoff.json) records the exact
Main input/backend/revisions, a disposable store with no copied history, a
composed routine/annotation session, export while newer edits and exact undo
continued, flat/component tree parity, and full Main native/vasm byte equality.
The changed source has four operand replacements and one annotation. All 32 Main
asset byte/path/span records remain exact; presentation row IDs can move when a
comment is inserted. Other disk members and the whole-disk placements were not
retested or newly certified.

Observed timings are evidence for this machine, not guarantees. Reopen/bounded
browse and local saves are interactive; filesystem/GC/load variation remains.
Full Main source export took about 26–31 seconds, not the proposed five-second
goal. Flattening a full portable snapshot took another 11.7 seconds and is not
needed for ordinary component reopen/edit/export.

The pointer-boundary follow-up is qualified separately in
[the compact receipt](validation/definition-pointer-boundary-review.json). The
existing atomic writer now saves/removes a closed routine's pointer-producing
source interpretation, with fresh client readback, annotation preservation,
clean ordinary-reference agreement and exact inverse. The shared field resolver
requires the exact four-byte pointer field; a scalar LONG, absent pointee,
wrong width or unresolved path remains unknown.

The native source-region interface can stop at explicitly admitted, already
accepted instruction boundaries. It joins **all** converged exit predecessors
with the ordinary register merge, records the contributing edges, and reports
nominal roles and explicit misses. By itself this is read-only evidence,
not permission to save or a self-authenticating accepted caller definition. The
writer below adds fact binding, ownership and atomic publication. Origin
descriptions alone cannot establish physical aliases or storage lifetimes.

On real Main, `$57BAA–$57BC0` yields four field bindings in seven instructions.
Both hold-count paths reach the direct period-update call at `$57BC0`. Their
joined result retains A3/Audio2 but leaves A2 unknown: `instrument_ptr` is an
accepted **scalar LONG**, not a pointee contract. A callee declaration and an
earlier initializer store do not prove that later load. Supplying only this A3
role to `$57CA4–$57CDE` yields nine bindings, exactly matching an independent
ordinary **regional** solve; the instrument read at `$57CCE` stays unresolved.

The next step is now a durable **call-context source view**, qualified on real
Main in [the writer receipt](validation/definition-call-input-writer-review.json).
Use the existing client operation or API; offsets below are Main source offsets:

```python
changed = current.set_routine_source_inputs(
    start=0x57CA4, end=0x57CDE,
    from_call={"start": 0x57BAA, "site": 0x57BC0},
    expected_revision=current.revision,
)
```

`enabled_registers` and `from_call` are alternative modes. The latter takes root
roles from current accepted definitions, verifies the original decoded call
actually targets the callee, and uses the ordinary solver's joined pre-call
roles. A callee demand cannot fill a missing caller role. Physical aliases,
memory, stack and platform state are not imported. The versioned current
`call_context` records the producer, typed/negative queries and read-set identity;
it is not a native-state dump or an action to replay.

The same atomic writer owns callee expressions, preserves annotations and checks
HEAD again before committing. Import/export checks the context's source/fact/type
identity without solving it again. An overlapping producer interpretation must
be reset before its dependent call view; unrelated comments do not invalidate it.
The bounded source lookup exposes `source_input_view`, including the selected
call and the fact that **global policy is unchanged**. Legacy `KNOWN` input notes
remain the original callee preconditions, not proof that this caller supplies them.

The real Main client saved this view in **3.17 s**, then reopened the saved view
in a fresh process in **0.47 s**. A deliberately untyped *source-view* control
(not guest state or original policy) gained nine Audio2 operands from that call
and withdrew them with exact revision restoration. Both creation routes reached
the same immutable source revision. Callee instructions and the complete
expression table match an independent full clean analysis; all accepted code/fact
tables match as well. Original global policy and unrelated source are retained.
The one-line source difference, full 489,472-byte native/vasm reproduction and all
32 Main assets were checked. No disk placements or runtime behavior were retested.

One-time new-engine Main admission took 696.8 s; the separate clean reference took
636.8 s. Neither runs on ordinary open/view/save. The frozen source export still
took about 25 s off-path, with ten client operations completing while it ran.
These are measured scoped results, not a general near-instant semantic editor.

The qualified lane is one raw Amiga member, a bounded producer ending at BSR,
and an already accepted, closed fixed-field callee. Earlier unproved calls,
nonzero extents/cursors, conflicting roles and unowned accesses refuse; there is
no silent broad solve. It does not introduce new callee types/declarations or
compose effects back into the caller. The writable callback, A2 pointee,
shared-slot/alias lifetime and global diagnostic parity remain unproved. Wider
preparation remains experimental in
[`RecordEditSession._prepare`](../amiga_reversing/tools/definition_edit_session.py).
Old backend identities were not resealed; the current Main fixture was admitted
fresh. Keep the release verifier independent.

Recommended review decision: retain the useful opt-in core, **keep the PR draft**
and keep production defaults untouched. The next semantic cut is the shared
pointer/call/storage boundary above, using the existing solver and conservative
unknowns. Do not add another target-specific shortcut. Export hydration/walk cost
and a reviewed version/migration policy remain separate work before a default
switch. The existing release verifier remains independent throughout.

### Earlier pointer-boundary checks and unrelated edits

A disposable Main session reopened the already admitted saved revision without
re-admission, saved and reread two annotations, then reset the call view while
preserving both annotations. The v2/v3 content fingerprints established this
rule, retained by the current component-bound context: a well-formed local
source label outside **both** producer and receiver ranges does not change that
interpretation. Nonlocal scope anchors, declarations, definitions, all type
policy and in-range labels remain conservative dependencies. Legacy v1 contexts
retain their original exact checks; they are not silently rebased. Interior
labels in either range, scope changes and unknown earlier calls still refuse.
The normal annotation path already composed correctly; no new edit command was
added. The independent local-label test used the existing snapshot import, which
still took 15.8 s; it is not an interactive label writer. Measured annotation
saves were 0.20–0.21 s, bounded readbacks 0.055–0.057 s, and call-view reset 3.36 s.
The full disposable exercise took 59.45 s including document extraction and
negative/import controls. See the compact
[session receipt](validation/definition-unrelated-dependencies-review.json).

The earlier instrument-pointer trace did **not** close A2. The accepted setter at source
$57AB0 stores A0 into the current A1 voice's +30 LONG under nominal input roles.
The later load at $57BB2 lacks a reaching definition for that physical cell and
its intervening aliases/load epoch. Track-selected and playing-instrument LONGs,
the mutable instrument map and full/partial bank transfers are separate producer
paths; a known setter and callee demand cannot turn them into a global pointee
contract. The receipt pins the exact known sites and missing dependencies. Keep
`Audio2.instrument_ptr` scalar and the source $57CCE read untyped until those
premises are admitted; do not add `pointer_struct` merely to restore a spelling.

The subsequent [A2 cell-lifetime check](validation/definition-a2-cell-lifetime-review.json)
closes only the setter's conditional post-store CPU footprint, through source
$57B3E RTE. It does not join that return to the later update entry. Widening the
source interval crosses thirteen independent incoming references; the native
solver also rejects the disconnected interval. Music-5's authenticated original
load covers all four physical cells with zeros, but this is a source overlap
check, not an observed load or proof that Main code executes in that bank epoch.

A discriminating local-cell control exposed and fixed an unsafe retained pointer
after a partial write through a copied alias. The ordinary destination transfer
now invalidates noncanonical local/field must-values across unproved bases;
canonical cells still use the shared physical footprint. Same-base disjoint and
adjacent writes retain their exact byte exclusion. Durable add/readback/reset
controls qualify this **synthetic closed flow**, not a Main entry-cell writer.
That seven-node Main load remained unknown under the recorded engine. Old Main
admission/export receipts keep their historical engine binding: no checkpoint
was resealed, no new full Main admission/export or release gate was performed.
A context-local entry cell and its intervening effects/load epoch still need
admission before A2 can be supplied at the real getter.

The [entry-context qualification](validation/definition-a2-entry-context-review.json)
separates the two remaining obstacles. In a fresh real-Main regional fixture,
supplying the exact voice-three physical root still leaves A2 unknown. Asking
for a known entry-memory domain is explicitly refused before any visits; the
current provider has no named must-cell/value import. This is a framework limit,
not a slow solver or missing decoder. The fixture premise is not an admitted
live-bank identity or a saved Main edit.

Separately, the hash-rechecked original startup receipt samples voice three's
instrument as `$590EC` at the setter RTE and the later callback, with the header
matching original Main. The actual RTE returns to `$10920`. There are 11,623
retired instructions before the later post-load stop; the retained bus profiles
start after that gap. The `$583A6` stop is before voice-three LEA and still has
voice two in A3. Thus those samples do not establish the must-reaching definition
at `$583B2`. That qualification left a bounded write/read requirement for
physical `$5827C..$58280`, with that getter's actual receiver, same-context source
and header identity, and all overlapping writes/load epochs accounted for. Even
that runtime result would remain run/stop scoped; a static global pointee would
need a broader proof. No positive Main A2 edit or its withdrawal is claimed.


The [new original 1.3.0 run](validation/definition-a2-observed-cell-context.json)
now qualifies one return-to-next-load cell interval, reproduced by the
[bounded scenario](../runtime/scenarios/foft-a2-return-cell-bus.json). The pointer
store is source-qualified; the RTE snapshot contains `$590EC`. Complete slot
files cover the following interval, including Chip RAM mirrors: no cell,
selector/getter-code or instrument-header writes, and the next physical LONG
read supplies `$590EC`. Source-matching selector/branch/code-word reads and
retired counters connect that read to the original getter. These bus records
are address accesses, not invented instruction-PC tags. The bank-prefix write
is the existing song-run BYTE, including a visible same-value write; no full
50,000-byte live-bank identity is claimed. A later direct getter changes A2 to
the same value in one retired instruction, outside the earlier continuous
profile. Its private unedited checkpoint was saved, not freshly restore-tested.

The game evidence gap is closed **for that observed context**, not for all
invocations. Runtime preparation took approximately 756 s and the runtime receipt
interval 74 s; these legacy runner costs are separate from ordinary browsing.
The original receipt stays private and is reused rather than replayed.

### Explicit observed entry cells (review only)

`definition_entry_cells.define` authors a portable accepted **point/context**
definition: entry source offset, one exact existing record root, exact scalar
LONG field cells, named owned pointee headers and explicit evidence identifiers.
Its evidence hashes identify the author's independently admitted observation;
the helper is **not** a runtime receipt validator and does not convert a hash
into a proof. It persists no capture, original payload, raw state or private
path. The input, engine, mapping, record fields and owned source rows remain
bound. Comments are not semantic dependencies.

Pass that definition as `entry_context` alongside `from_call` to the existing
`set_routine_source_inputs` writer/client. The provider imports those cells into
ordinary sparse memory with all other memory, stack and platform state unknown.
The ordinary LONG load derives the pointee register; no A2 seed or global
`pointer_struct` is added. The producer admits only an immutable root and
bounded BYTE/WORD writes through it before the selected direct call. Partial
overlap kills the cell; disjoint writes preserve it. Unproved explicit writes,
root changes, auto-update or unknown calls require the wider path. Ordinary
implicit stack writes discard sparse memory; they never prove preservation.
Only nominal roles enter the bounded callee, not its memory contents or return
effects. This is a source interpretation for the explicit context, not a proof
of every call, interrupt exclusion, whole-bank lifetime or audible behavior.

Use the same definition with `enabled=False` to withdraw its observed cells.
The next ordinary transfer then removes unsupported operand bindings. Reset is
different: it restores the legacy accepted source/precondition baseline. Relevant
changed owner/type/source/bank bindings refuse as stale; they are not silently
re-admitted. Unrelated annotations compose, and stale concurrent saves refuse
without losing them. Bounded views expose the context identity and whether it
is enabled, so a named operand cannot silently masquerade as a global proof.
See [the writer qualification](validation/definition-observed-entry-cell-writer-review.json)
for the real Main result and its limits; the earlier unknown-A2 receipts remain
historical results under their recorded inputs and engines.


The [save-preparation qualification](validation/definition-entry-cell-save-preparation-review.json)
profiles that same Main workflow without another admission or runtime replay.
Read-only fingerprint and owner checks borrow the existing authenticated JSON;
public `value()` still returns detached copies. An existing and replacement call
view share producer preparation/fingerprinting only within one request on one
immutable parent, for the same producer, callee and fingerprint version. Changed
entry cells still run the ordinary native transfer and source reconciliation.
Both full component-authentication passes and the locked HEAD/input/decoder
checks remain. A cheap producer-overlap refusal precedes the full fingerprint.
`lock_hold_seconds` ends at lock release; `successor_reopen_seconds` measures
opening the saved revision separately. The receipt compares normal-client
latency separately from profiler overhead and checks every saved definition
revision against the original sequence, including
comment composition, withdrawal and exact undo. Broader effects/alias limits
and the separate release-verification requirement are unchanged.


New call-source saves use the v4 component-bound subject. The existing immutable
identities cover the same selected policy tables, all accepted-definition tables
and declarations. Exact producer definitions and filtered labels remain explicit;
a coarse page exclusion never hides a new in-range label. Changed types, facts,
unknown call effects or global declarations still invalidate the context.
Unrelated annotations, disjoint source interpretations and qualified out-of-range
local labels preserve it. This is the existing conservative read set, not a new
claim of routine/call/alias closure.

Legacy contexts keep their original checks; the first replacement checks the
old subject before recording the new identity-based subject. No re-admission is
required. Ordinary saves read the authenticated manifest descriptors; full
portable-snapshot validation reconstructs those descriptors from current facts
using the **same** pure layout function as the component writer. That identity
reconstruction performs no I/O or analysis; snapshot import still authenticates
its original input and publishes its own objects. Component schema/packing changes remain a conservative
compatibility boundary. Original bytes and current definitions remain authority;
component identities are reproducible integrity checks, not an opaque cache.

The [component-subject qualification](validation/definition-component-call-subject-review.json)
records a real Main multi-edit session, the unrelated volume-phase routine and
comment, legacy transition, withdrawal, fresh reopen/portable copy, concurrent
stale-save refusal and exact reset. Its ordinary timings are separate from full
snapshot materialization/repacking, which remains off the edit path. Input,
decoder, all component files and the locked parent are still checked as before.

## Revision-owned reuse decision (test-first, December 2026)

This supersedes the proposed single duplicate-hash optimization. Production
code is unchanged at this checkpoint. The [resource contract](contracts/restore-session-reuse-v1.json)
and `tests/test_restore_session_reuse.py` define a foundation, not another fast
workbench. The 46-case workflow/159 compatibility controls and existing open
coverage, timing and copied-range gates remain prerequisites for replacement.

### Measured paths and lifetimes

At `dcb1d50a`, the unprofiled fixed-touch disk fixture exports in 0.799, 2.042
and 6.766 seconds with 0, 8 and 32 unrelated owners. Its save's consumed object
work stays at 16,379 hash bytes / 7,582 parsed bytes, while measured exclusive
lock hold is 32–49 ms and wait is under 0.05 ms. The measured export problem is
not evidence for removing publication locks. Ordinary rename durable samples
are 308–422 ms; comment samples 231–292 ms. These are samples, not qualified
budgets or cross-machine comparisons. Initial admission is 0.622–5.642 seconds;
cold state reopen 0.201–0.268 seconds in this fixture. CLI/handshake costs are
outside the server route and remain separately measured.

The instrumented sample attributes 60.46 of 74.11 cumulative export seconds
to 4,281 backend validations. It demonstrates repeated work, not a 60-second
latency estimate: profiling adds overhead and cumulative costs overlap. A
14 MiB Python `bytes` allocation/read/hash occurs on each successful native
identity check. The immutable decoder already exists, but callers repeatedly
revalidate its mutable source path. A two-to-one hash reduction alone would
leave the resource and lifetime mistake in place.

| Path | Current implementation and repeated work | Required boundary |
| --- | --- | --- |
| Open / inspect | `restoration_current.open_current` → `RevisionStore.open_current` → `CurrentDefinitions.open/__init__`: read/seal manifest, authenticate original/tool, create `_loaded={}`. Disk `_open` additionally rebuilds `ProjectDefinitions`/`DiskSet` mappings and resolves the canonical owner. | One authenticated operation snapshot; reuse immutable owner/page representations by identity, never a mutable latest-state object. |
| Bounded view | `ComponentView.__init__/query`: pin decoder, scan page descriptors, rebuild unit dicts, span dict/list/start arrays, sort, and create several empty maps; scope labels may be walked again. | Direct page/range lookup; immutable offset-sorted hot records and lazy indexes shared by the snapshot. Copy only response rows. |
| References | `restoration_current._source_references`: walks source selections for reference lookup; nominal symbols and physical targets have distinct semantics. | One sparse reverse/forward index over accepted expression/reference IDs, with those meanings preserved; page/index invalidation follows changed source decisions. |
| Annotation / save | Existing atomic component writers authenticate consumed/new objects, compose with live HEAD and publish one root. `_chunk` retains parsed JSON only within one `CurrentDefinitions`. | Retain writer/read-set rules; reuse read-only parsed pages without sharing mutable writer containers. Clone only changed pages. |
| Semantic worker | `restoration_current_semantics._save` first tries `definition_type_scopes.save`; fallback materializes `current.document()`, creates candidate copies and reconciles accepted CFG/source decisions. | Dependency-driven routine/region deltas using the same solver. Unknown boundaries remain visible wider work, never reported as a bounded save. |
| Frozen source export | Disk `_render` opens every owner; `open_source_artifact` creates an isolated full DTO/native artifact, and its text/package/freshness paths repeatedly authenticate the subject. Package attachment/composition validates/copies output again. | Freeze once; consume revision-owned accepted DTOs and the existing emitter. Reuse unchanged owner render products. Whole output traversal is legitimate, repeated whole-subject hydration is not. |
| Independent proof | `_verify` / `DiskSet.build_snapshot` assemble native and vasm, reconstruct media, re-decode and check all placements. | Keep independent, fresh and explicit. Never certify from cached analysis/render conclusions. |

Authority remains the portable current definition pages plus authenticated
originals. Native arenas, decoded rows, dependency indexes, rendered fragments
and package buffers are disposable. Reopen without them must be correct; an
ordinary edit must not need a journal or an earlier generated package.

The new same-revision normal-route witness makes the allocation/work problem
concrete. With 0/32 unrelated owners, a repeat export constructs 3/35 owner
snapshots and renders, parses 9,163/130,059 definition bytes, and reads/hashes
616,653,720 / 7,194,293,400 native-image bytes. A main-owner annotation renders
all 3/35 owners again. Python process peaks are about 14.6/15.6 MB; positive
retained snapshot deltas are 3,714/11,860 allocations (445 KB/1.36 MB). The peak
is not cumulative allocated bytes or native high-water. The multi-gigabyte
repeated byte buffers are measured work; cache misses are not inferred from it.
This prioritizes a shared owned program/snapshot lifetime over changing lock
policy or tuning one instruction/dictionary.

### Chosen model: resource leases over immutable snapshots

Use the existing server, component objects, writer protocol, solver and emitter.
Introduce one resource owner beneath the normal current-definition boundary,
not caches in individual routes. A request/job/frozen collector leases:

1. **Program/input capabilities.** A content-authenticated, owned immutable
   loaded tool image (extend the existing sealed decoder ownership), exact
   source/member bytes, schema/settings and renderer identities. Live mutable
   path bindings are checked at operation entry and before publication/completion;
   checks are not repeated for every nested helper or owner. A replaced source
   cannot change the code being executed. Watches may accelerate invalidation;
   unavailable/overflowed watches retain portable full content authentication.
   No timestamp-only acceptance. Original payloads remain private, outside the
   portable definition checkpoint. Cold process authentication is real work and
   reported separately; no hidden background admission.
2. **Canonical revision snapshots.** Key by project, canonical owner, immutable
   owner revision, original bytes and tool/settings identity. Linked views add
   bounds, not another mutable owner. An independent overlay at the same address
   has a different owner ID. HEAD is resolved through the writer protocol; a
   leased historical snapshot never claims to be the later HEAD.
3. **Immutable pages and shaped indexes.** Reuse authenticated parsed pages and
   accepted source decisions; register every consumed descriptor with the
   operation's existing `ObjectAccess`. Authentication of a consumed backing
   object still occurs once per operation/publication: a loaded parsed page is
   not permission to ignore corruption. An untouched object is not falsely
   declared consumed. Full snapshot verification still checks everything.
   Separate mutable scratch and result deltas from these read-only resources.
4. **Pinned collectors.** Export holds exact owner leases, consumes existing
   accepted definitions and calls the one emitter. Avoid inline-text plus package
   construction doing the same whole-tree work twice. Cache only derived owner
   products under complete keys; comments/labels/settings/assets are dependencies.
   Independent assembly/media proof always runs outside that reuse decision.

Resources have bounded memory ownership and explicit lease counts. Eviction
removes an unused lookup entry, not the backing resource of an active save.
Recovery for owner A cannot hold a global map lock while owner B browses.
Discarding all derived resources or restarting reconstructs only needed indexes
from current definitions. Persistent source pages are not an opaque native cache.

### Data layout and invalidation

Keep existing portable JSON pages initially. They are cold storage, not the
hot-loop shape. Build page-local, offset-sorted records once: stable owner,
section/offset and expression IDs; numeric start/end/kind/operand columns;
interned symbol IDs with strings outside the hot record. Use binary search or
existing page keys for address lookup; compact adjacency offset/ID arrays for
references and dependency edges. Do not allocate a Python dictionary per span
on every browse. Native solver scratch is per-job and reusable/bounded; it is
not stored as authoritative arena bytes. Copy-on-write changed pages and bounded
response serialization replace `deepcopy` of full owners.

The exact widths, page size and native/Python boundary need measured record
counts and working-set sizes before implementation; “contiguous” alone is not
proof. Existing counters measure actual consumed/hash/parse work, constructors,
owner rendering and lock wait/hold. The new red witness records Python peak
memory and positive retained allocation deltas. Those deltas are **not total
allocation counts**, and Python tracing misses native allocation high-water.
`perf` is unavailable in this environment: no cache-miss result is claimed.
Native allocation/copy instrumentation is a prerequisite before declaring a
native layout win. No language rewrite is proposed.

A changed fact invalidates its read-dependent slices, not every type/owner:
positive reads include exact cells, spans, callees, alias domains and modeled
shared effects. Negative lookups record the queried namespace/key/interval so an
insertion invalidates the miss. Unknown alias/call effects remain conservative.
A worker computes from a pinned read set, then compares it with current HEAD
under the short writer lock. Independent saves compose with the original delta
without a whole-job discard/retry; genuine overlap conflicts or recomputes
explicitly. Selective inverse owns only its saved changes and derived expressions.
No stale result is relabelled current. Keep old snapshots leased for in-flight
reads/export; expose result revision and pending propagation explicitly.

The current thin project/group root can still serialize an owner/type directory
linearly. Do not call that bounded merely because hot pages are retained. If the
fixed-touch counters expose it, use the existing component object mechanism for
a paged persistent owner/group index and path-copy only changed nodes. That is a
reviewed schema migration, not a required up-front rewrite or a whole-project
copy under another name.

### Alternatives and proof sequence

- Reject per-command result caches: duplicated invalidation rules and wrong
  lifetime; they do not solve cold/session restart or composed saves.
- Reject native arena persistence and cached accepted conclusions as authority.
- Reject an eager whole-project session warm-up: it hides admission and copies
  unrelated data before the first useful operation.
- Choose lazy revision-owned resources with operation-owned authentication,
  dependency deltas and one frozen collector. Start at the program/input and
  snapshot boundary; optimize data layout only where the measured loop needs it.

First run `tests/test_restore_session_reuse.py` against the unchanged core. It
uses real CLI/HTTP operations, the existing public disk fixture, 0/32 unrelated
owners, exact file-tree/annotation isolation/inverse/fresh-reopen controls, then
asserts work reuse. Its red result cannot be replaced by “dispatch succeeded”.
Reuse the unchanged scale, live-session, independent/overlapping edit, negative
lookup and frozen-proof controls rather than adding duplicate scenario families.
Record cold and warm separately, actual bytes/work, foreground vs durable time,
CLI/transport vs server, allocation evidence and lock contention. No wall-clock
sleep proves overlap; deterministic gates do.

Next implement the shared resource lease beneath the normal entry, including
immutable tool ownership, complete binding validation and active-lease eviction
safety. Prove source/view/output parity and changed/corrupt/stale input refusal
before extending parsed-page/index reuse and changed-owner export. Then re-run
all 46 scenarios and 159 compatibility controls with unchanged budgets. Only after
those and the remaining retained/native gates pass may the separately defined
real-media pilot or legacy retirement be considered. No default, main or target
publication changes belong to this checkpoint.

### Tested-stack audit and retirement register (revision-owned implementation)

This extends the existing review, not a second workflow. V1's frozen red receipt
is retained; `restore-session-reuse-v2.json` makes the stronger operation/save,
path-set and held-reader controls explicit. Definitions and external authenticated
originals remain portable authority. Parsed pages and native source programs are
disposable. No complete emitted file tree or package is retained as a cache.

| Path / entry | Evidence and disposition | Closure or remaining proof |
|---|---|---|
| `c_backend._require_loaded_native_identity`, `_load_dll`; normal entry/export | **Replace** repeated nested whole-image checks with operation-bound entry/completion validation and one owned sealed loaded image. Global lock is bookkeeping only. | Linux first/repeat/changed export and real save counters; mutable replacement/root guards retained. Unsupported platforms retain conservative direct checks; performance there unqualified. |
| `definition_components._read/_put`, `definition_resources.OperationFrame` | **Replace** repeated JSON parsing with authenticated content-addressed immutable pages; copy only writer-owned changes. Every consumed backing object remains freshly authenticated, including corruption after warm reuse. | Pool has byte/entry bounds; active native leases survive eviction. Per-operation consumed raw bytes remain live until completion and can be large for full exports. |
| `definition_projects.ProjectOwnerStore`, `definition_project_index.OwnerIndex` | **Replace** flat project owner directory under lock with bounded radix path-copy nodes and a small atomic root. | 0/8/32 owner normal-route save validation/serialization; exact selective inverse, wrong owner, stale input and interruption controls. Explicit v1 migration preserves owner identities. |
| `definition_input_index.IndexedInputPlan` | **Replace** eager member dictionary recreation for ordinary selected-owner lookup; **keep** canonical DiskSet recovery/build for admission and explicit whole-media proof. | Cold recovery still authenticates/extracts all media and can scale with unrelated media. No cold-media scalability claim. |
| `source_definition_records.source_resource`, `restoration_current_disk._render_owner` | **Replace** repeated native source-plan construction and duplicate inline emission. One existing emitter, per-program mutex, no result-tree cache. | Exact complete path/content parity, changed-owner isolation, held original output across 12 distinct mixed revisions and eviction. Native charge is an estimate; RSS/high-water and emitted arena statistics reported separately. |
| `restoration_current_semantics._jobs` | **Replace** unbounded completed records and per-job threads with bounded disposable results and eight workers. | Active jobs never evicted; explicit expired-poll refusal. Accepted definitions/action tokens remain durable. Broad fallback still performs whole-owner work; not credited as bounded. |
| `definition_components.CurrentDefinitions` owner/group directory and `ComponentView` | **Open / replace if measured**: flat group/type metadata and repeated Python dictionary/span construction remain. | Need fixed-touch owner-metadata/copy counters before changing layout. Project-root improvement does not close this item. |
| Native decoder, facts/dataflow, dependency reconciliation | **Keep** existing solver/provenance/negative lookups; no duplicated interpreter. Existing bounded saves and broad fallback remain distinct. | Full harness controls work counts and conflicts. Native copied-range defect remains open; no efficiency claim for unprofiled inner loops. |
| Native source planner/emitter arenas (`util_arena.h`, `platform_file_lib.c` allocation profile) | **Keep / inspect** contiguous arena ownership; expose existing source-plan allocation subset from the actual emission. | Process RSS/HWM includes native and Python; libc live allocation is not allocation count. Full allocator/copy and CPU cache-miss measurements unavailable; `perf` absent. No claim that test passage proves cache locality. |
| Assembler/disassembler and full DiskSet rebuild | **Keep** independent exact native/vasm/placement checks on frozen revision, off ordinary edits. | Synthetic full harness qualification; real-media pilot remains gated. Simulator/Copperline not exercised in this change, no audible/IRQ/runtime claim. |
| `open_source_artifact` owned compatibility entry, direct mutable decoder fallback, legacy v1 reader | **Keep temporarily**, callers still include migration/verification and compatibility tests. | Retire only after caller inventory and agreed migration/retirement gates; no deletion from live production/default workflow in this draft. |

Normal operation responses now carry only selected owner/revision scope. Explicit
project `state` without job polling returns the full owners/linked-view inventory;
ordinary inspect, job polls and saves no longer serialize it. This is a deliberate
review API shape change, not a stale inventory cache. A frozen collector still
pins the exact project root and visits all owners for complete export/proof.

The existing live-session exact-total hash scaling assertion remains visible:
indexed metadata paths add measured reads even though source-definition work is
fixed. Do not relabel this as green or hide it in asynchronous work. The native
copied-range and retained-command gates also remain mandatory. This implementation
is a coherent foundation for qualification, not approval to cut over or run the
real F.O.F.T. pilot.

Qualification of `5834d3ed` ran once on clean pinned inputs: 909.525 s,
44/46 scenarios, 159/159 compatibility tests, frozen source/media rebuild passed.
The unchanged live-session total-hash gate remains red. The other failure was a
regression in refusal context: wrong originals/components were still refused,
but the resource error hid the original/component identity. The follow-up keeps
the same check and restores its context; the exact normal-route durable-undo,
wrong-original and touched-corruption scenario passes separately. This is not a
new full-suite qualification of the follow-up revision.

| Open finding | Exact evidence and disposition | Required proof before closing |
|---|---|---|
| Completion authentication under the semantic writer lock: `ScopedComponentUpdate.commit` → `_publish` → `definition_resources.before_publish` | **Open / replace only with equivalent publication guard.** Pinned disk scale jobs each read the full 13,703,416-byte tool image under lock; holds 23.766–70.536 ms, waits 0.035–0.105 ms. Consumed object hashes under lock 18,570–23,926 bytes; project serialization 486–488 bytes. Media hash/extraction event counters were absent in these job rows, not positive measured zero samples. | Move bulk validation off-lock only after a revision-bound tool/input publication protocol proves an equivalent final guard. Same-size replacement during save, wrong media/owner, corruption, stale publication and interruption must still refuse or remain atomic. Do not substitute timestamps or a watch-only guard. The source path currently permits external replacement without a coordinated tool-head writer, so a pre-lock digest alone is not an equivalent guard. Target: no full tool-image bytes under this lock; report hold/wait and all object/media work. |
| Process memory beyond the idle pool: `source_resource`, bounded routine/query/FFI and server thread lifetimes | **Leak closed by listing-policy ownership fix below; process-budget accounting remains open.** Historical red evidence: Latest isolated server went from 42.24 MB to 133.82 MB libc live allocation over 12 distinct field+comment revisions. Idle pool then had zero entries/leases and eight 44,088-byte total job records. Explicit diagnostic collection reclaimed 1,974 Python objects but left 133.54 MB live and 233.73 MB RSS (234.93 MB high-water). This does not establish a native leak, allocator attribution or stable process bound. | Sample the existing sequence at browse/save/emission/release boundaries, then use native allocation ownership counters to identify live owners. Prove sustained plateau/reclamation and exact held-reader output without relying on forced collection in ordinary operation. Pool accounting alone cannot close this finding. |
| Live scoped-diff index work: `OwnerIndex` read paths / `working_session.evaluate` | **Read-work closure qualified at `da0f8a40`.** The exact total-work gate passes, with no omitted metadata and no original-job retry. New-node persistence remains open below. | Keep cold/warm and fixed-touch counters; current key paths trade more small I/O for fixed read scope and are not yet the final efficient representation. |

The final focused witness additionally drives v1-to-v2 migration through the real
CLI/HTTP entry point, and requires the actual save's own validation sample (an
inspect cannot lend it a passing sample). Missing project-validation counters
fail. Diagnostic collection is outside ordinary timing and supplies no budget
credit. The compact resource receipt records the whole-suite and focused runs
separately, including six remaining latency groups, five unproved operations and
the unchanged native copied-range defect. No cutover, real-media pilot, default
change, target export or retirement is authorized by these results.


### Listing-policy ownership closure

The existing mixed-session witness now samples browse, completed save, changed
export and held-program emission separately. On the old backend, only construction
of a changed exported source program added about 7.7 MB per iteration; saves and
emission from the held old program were flat, with one worker (three server threads
including the control/HTTP threads). The old backend fails the new live-allocation
plateau assertion. This is measured ownership evidence, not attribution from RSS.

`platform_file_facts_v2_listing_artifact_destroy` destroyed the render plan and
copied source analysis but omitted its independently owned `artifact->policy`.
`policy_add_custom_struct_local` allocates 256 custom-structure slots: the current
ABI's table is exactly 7,656,448 bytes, matching the measured slope. The stream
destructor already released its own policy. The artifact destructor now releases
its policy after the plan and copied analysis, before object destruction, on both
normal close and partial/error cleanup. No analysis or source decision changed.

The same normal CLI/HTTP witness now makes 24 distinct field-plus-note revisions,
checks the actual changed operands, holds the original program across eviction,
checks exact frozen output and exact inverse/reopen. Across twenty post-warm-up
exports, live allocation is 37.50–37.70 MB (200,752-byte span in the first isolated
fixed run); the asserted maximum span is 4 MiB. After held release, inverses and
idle eviction, live allocation returns near 11 MB. No forced collection is used
to pass the plateau. RSS/high-water and reserved arenas are reported independently;
this is not a guarantee that glibc immediately returns its reserved heap to the OS.
A focused source-emitter test also repeats successful close and native interior-label
refusal with an owned nonempty type policy. Old decoder-view test advice requiring
a duplicate image was removed: shared sealed ownership is checked, including seals,
closed-view refusal and a still-usable independent view; conservative fallback
ownership remains checked where the loaded image is not immutable.

| Remaining allocation finding | Disposition / next proof |
|---|---|
| `policy_add_custom_struct_local`: first type reserves all 256 slots; `PlatformFileListingArtifact` embeds large input/analysis policy records even for source-only use. | **Open / reduce only with shared storage-growth and owner-lifetime controls.** The leak is fixed, but one live metadata table still reserves 7.66 MB. Measure needed capacity and preserve the 256-record bound, copying/borrowed ownership, inheritance, failure atomicity and source equality before changing the common storage model. |
| `source_resource` native-program pool charge is an estimate, excluding some fixed/policy storage. | **Open / account accurately.** Pool byte counters are not a bound on total native heap. Expose the actual owned storage categories before changing retention policy; do not hide copies or regain speed by retaining all historical programs. |

Focused iteration used one native backend compilation (14.38 s), a 0.27 s C-test
relink, and one native C-suite execution (10.51 s): 906 pass, only the previously
open copied-range source failure remains. The plateau red run took 17.58 s; its
24-revision fixed run took 30.87 s. Source/lifecycle tests pass 33/33 in 7.44 s.
The old full qualification remains separately pinned. One full qualification
of this ownership candidate (`bb5460d0`) finished in 833.286 s on clean stable inputs:
45/46 scenarios, 159/159 compatibility checks and independent frozen source/media
rebuild passed. Only the preserved live-session index-work gate fails; rename,
disk-work foreground latency and local-scope planning remain over 250 ms. Native C
remains 906 pass / one known copied-range failure. No prior success is transferred
to a different backend or revision. No extra real-media admission,
F.O.F.T. pilot, target publication, merge or default change.


At the `bb5460d0` ownership checkpoint the publication guard was unchanged.
The following index/guard slice takes up its bounded next proof: factor the common authenticated-file binding already used by
`authenticated_media.MediaProof`, authenticate bytes only after establishing
continuous invalidation, bind the result to the owned sealed native image and
current tool/root revision, and validate that capability at publication. Lost,
overflowed or unavailable watches must fail closed or use full portable
re-authentication. A pre-lock hash alone, timestamp guard or watch alone is not
equivalent. Before using this for tools, prove same-size mutation/replacement
between hash and save, changed bindings, restart, ordinary unchanged save and
positive final-guard instrumentation through the normal route. At that checkpoint it was not yet
implemented; the complete native-image read remained under the lock. Preserve
all object/media counters and the scoped-diff total index-work failure.

### Fixed key-path definitions and publication boundary

The scoped-diff failure is now addressed in the shared definition/input store,
not by excluding metadata from work counters. The old index authenticated a
variable-size leaf bucket containing unrelated owners. `OwnerIndex` now stores a
prefix-free UTF-8 binary key path: every byte has a 1 introducer, followed by its
eight bits, and a 0 terminates the key. Each branch stores exactly two child
content IDs, and a leaf stores the full key and ordinary JSON value. No digest
truncation/collision assumption, padded counter floor, side database or alternate
source interpreter is introduced. Lookup/update work depends on that key's byte
length; immutable updates copy only its path. Inventory uses one mutable prefix
and enter/leave events, avoiding quadratic prefix copying. Tiny index nodes are
decoded once per operation into tuples rather than polluting the source-page LRU.

Variable cold input sections (media records, member order and recipes) are reached
through content IDs and authenticate on use. A hash binds content **and length**;
redundant varying child-size fields no longer enlarge the hot input root. Root
bindings still validate their declared sizes. The input-plan and authenticated-
media keys now include the exact input-definition identity: a self-declared old
semantic revision cannot make changed definitions reuse an old plan or proof.
A changed order with a falsely retained revision is rejected by the real path.

New projects use project schema v3 / indexed-input schema v2. V1/v2 checkpoints
remain readable only through their compatibility codecs and migrate explicitly,
without journal replay, original control discovery or rewritten owner definitions.
`migrate_project` replaces `migrate_flat`; the bucketed index writer is removed.
`definition_legacy_index` is a read-only migration dependency, not another authoring
path. Remove it only after the agreed saved-project migration/retirement gate.
Normal CLI migration tests preserve every owner revision and the exact original
input contract, reject a stale base, and restore the same deterministic v3 root.

The existing unchanged live-session assertion passes. In the focused paired
fixture the total disk diff object-hash work changed from 12,330 / 16,480 bytes
(0/8 unrelated owners) to 43,590 / 43,590 bytes, with 17,239 parse bytes in both.
This increases base work while eliminating unrelated growth. An additional
normal-route nominal-field-plus-comment witness measures 0/8/32 owners: warm and
cold-after-eviction hash work is exactly 40,556 bytes in each case; parse work is
17,239 warm and 20,278 cold. The actual dependent operand, affected routine,
comment, references, inverse and fresh readback are checked. Independent edits
still compose without discarded/retried work and true overlap still refuses.
No full render, full snapshot materialization or analysis is used for the diff.

The representation has a measured cost: compared with the retained same-input
32-owner sample, initial admission rose from about 0.95 s to 2.95 s, cold reopen
from 0.22 s to 0.43 s, and export from 0.64 s to 0.83 s. Durable save was 0.38 s.
These are observed single samples, not statistical speedups. Retain the design
provisionally for its bounded work and exactness; full latency gates remain real.
The extra small immutable files are an explicit allocation/I/O tradeoff, not a
claim that all layout/cache-locality work is complete. Packing is future work
only if it preserves the same portable definitions, sparse authentication and
measured total work without introducing another authority.

#### What the final publication check promises

The project writer serializes **definition HEAD** changes. It does not serialize
uncoordinated external writes to decoder files. A deterministic normal-route
baseline at 7e1c494c confirms the check-to-HEAD race: changing the decoder file
before the final check refuses and leaves HEAD unchanged; changing it after the
check, at the actual HEAD `os.replace`, can commit. The saved header still names
the admitted sealed image, and the next normal read refuses the changed path.
The old complete digest therefore never guaranteed atomic source-path currency
at HEAD replacement. That stronger guarantee would require a coordinated tool
publisher/immutable installation contract; it is not silently claimed here.

The new shared `FileChangeGuard` factors the existing media invalidation mechanism.
For a tool, it is installed **before** complete byte authentication, binds that
identity to the process-owned sealed executable and exact root/path binding, and
remains alive through the operation. Every operation, including first use in a
fresh process, authenticates bytes. The final guard revalidates root binding and
continuous invalidation. It is not a watch/pre-lock digest alone. Unavailable,
unqualified filesystem or unsupported ABI uses full authentication. Lost/closed/
overflowed/dirty tool guards perform complete authentication at the final boundary;
a watch event is not itself content identity. An identical replacement is accepted
only after that full check, preserving the prior content-boundary semantics.
Changed bytes or changed root bindings refuse before HEAD publication. Guards
close with their operation; pool eviction cannot invalidate a retained reader.

This optimization is qualified only for the selected Linux LP64 local-filesystem
capabilities (ext-family, tmpfs and overlay); other filesystems/ABIs use the full
path. Linux statfs layout and filesystem constants are taken from the host's
`bits/statfs.h` / `linux/magic.h`, not inferred from timestamps. Event draining is
bounded; an exhausted/lost proof requires reauthentication. Media retains its
existing stricter dirty-proof refusal and full canonical portable recovery.
The final check remains a finite boundary: a later external write may race with
HEAD exactly as before, but never relabels the result with another image digest.

Twelve deterministic CLI/HTTP guard controls prove both sides of that boundary,
fresh saved-project reopen, unavailable watches, identical replacement, persistent
same-size mutation, lost/overflowed watches and changed root binding. Clean guarded
save has a **positive** final binding-check sample and zero native-image bytes
under lock. The matching portable/invalidation controls read all 13,703,440 image
bytes under that same lock; changed content refuses. Both modes preserve actual
saved comment diffs, source digest provenance and next-read refusal after a late
change. No observer absence is treated as successful validation. Exact source,
concurrent saves and frozen rebuild remain separate gates.

| Finding / retirement item | Current disposition and closure proof |
|---|---|
| Variable unrelated-owner diff work | **Qualified read-work fix at `da0f8a40`**: full live-session gate passes. Total hash/parse counters remain enabled, with the increased base work and the newly measured write amplification below disclosed. |
| Tool image read under every semantic writer lock | **Guarded proposal rejected by mmap counterexample; full final digest retained.** `da0f8a40` deliberately keeps this gate red. The proposed zero-read observations above are historical, not current proof. |
| Bucketed index authoring, `migrate_flat` | Removed after current writers switched; one read-only legacy codec and explicit migration remain until saved-project retirement is approved. |
| Native source-program charge omits policy capacity | Confirmed and fixed by the typed-owner witness below: charge native requested ownership separately from the Python retention estimate; allocate custom tables to admitted count; remeasure lazy growth before idle retention. Old/unsupported meters disable idle retention. Held readers survive eviction/release. Base artifact footprint and Python estimate remain explicitly open limits; the pool is not an RSS bound. |
| Native copied-range source defect / five retained operations | Unchanged, unproved and still gates. No pilot, old-path cutover, default/main or target publication while red. |

#### Writable-mapping counterexample (supersedes guarded-tool proposal)

The final review of `53bfc482` disproved event/stat continuity as a byte proof.
A writable mmap dirtied before authentication changes bytes afterwards without
inotify events or a new mtime/ctime. Both the existing media reuse and the proposed
tool guard accepted this change. Two executable red controls fail in 2.61 s,
including an ordinary CLI save before its final check. The full candidate run was
interrupted rather than certifying a known-unsafe candidate. The focused index
results stand independently; the zero-image-read claim is withdrawn.

| Finding | Disposition / required proof |
|---|---|
| `FileChangeGuard.check` cannot authenticate mmap writes | **Keep** full final tool/media hashing for the mutable default; event checks remain early invalidation only. Explicit sealed-media/native revision authority is separately qualified below against actual kernel-sealed images, including independent hash, mutation, restart, refusal and exact-build controls. No watch-based shortcut or implicit mode change. |

The safe candidate removes the proposed tool-watch fast path and its duplicate
portable/guard test arms; final publication always hashes the source image. The
seven distinct normal-route controls cover unchanged content, same-size writes,
writable mmap, identical replacement, root rebinding and both write kinds at the
actual HEAD-replace gap. Current raw input reuse calls the same
`DiskSet._authenticated_media` reader as canonical extraction; it hashes each
original image but skips repeated codecs. The observer covers that reader's
actual image bytes/hash work, including lock-held work, so the performance cost
is visible rather than shifted out of accounting. Dirty event proofs still refuse
held writers, and unsupported watch paths keep canonical portable recovery.

Focused qualification: 47 tests pass in 53.02 s, including original mmap mutation
during normal raw/disk saves, fresh reopen/undo, migration, exact input binding,
wrong media/root, overflow/lost watches and actual HEAD-replacement races. No
native compile, private-media admission or disk replay was needed. A bounded final
proof now requires an enforceably immutable input/tool authority or coordinated
writer protocol; the existing mutable-path contract cannot be preserved by event
watching. The remaining image I/O is an explicit blocker, not a qualified speed win.

#### Pinned safe qualification and index persistence audit

`da0f8a40c00364213054f588227449ca084a8499` completed the one full safe-candidate
qualification in 866.784 s (including 43.988 s compatibility): 45/46 scenarios,
159/159 compatibility tests, stable source/tool identities and independent frozen
native/vasm/media rebuilds. The live mixed-session and exact scoped-diff work gate
passes: independent jobs are accepted with zero discarded/retried work, foreground
work completes before deterministic release, and the genuine-overlap control
reports a conflict. Useful foreground save overlap is 0.418–0.583 s; diff queries
are 0.155–0.212 s with zero full snapshot construction and a missing-change
negative control. These are the actual fixture observations, not a Main-size claim.

The sole failing correctness/work scenario is `disk_work_scale`'s unchanged
`whole_image_hash_under_writer_lock` requirement. The native image contributes
13,703,440 bytes per semantic publication; media contributes the complete
1,802,240 / 2,703,360 / 4,505,600 original bytes in the fixed-touch media variants,
without codec extraction. Save lock holds are 105–164 ms; waits are 0.036–0.074 ms.
These reads are not hidden behind a warm cache or asynchronous work. Keeping
mutable-path currency means they cannot be replaced by the disproved event/stat
capability. Next viable authority cut: enforceably immutable byte objects, or an
explicitly reviewed revision-pinned-input contract instead of mutable-path currency.
No such contract change is made here.

Six latency groups remain red: rename (maximum 301 ms), independent inverse
(291 ms), disk browse (306 ms), disk scaling foreground (267 ms), review-note save
(291 ms), and local-scope planning (324 ms). The same five retained operations and
the unchanged native copied-range failure remain open. Overall acceptance is red;
no F.O.F.T. pilot, old-path retirement, default switch or target publication follows.

The post-run focused index witness measures successful creation and syncs in the
existing normal writer, not a count inferred from puts. Both cases use the same
public linked/overlay/data-owner disk fixture, a unique comment, a process restart
and exact inverse. The inverse attempts the same path but finds existing objects
and performs **zero** index file/directory syncs.

| Owner key | New index objects / bytes | File + directory syncs | Index sync time | Save lock hold / wait | Normal durable save |
|---|---:|---:|---:|---:|---:|
| `main` (4 UTF-8 bytes) | 38 / 5,491 | 38 + 38 | 48.6 ms | 97.6 / 0.039 ms | 262 ms |
| `music_bank_instrument_voice_state_canonical_owner_0` (51 bytes) | 461 / 67,296 | 461 + 461 | 608.9 ms | 916.7 / 0.040 ms | 1,198 ms |

| Open index finding | Disposition / next discriminating proof |
|---|---|
| `ProjectOwnerStore._publish_component_head` → `OwnerIndex.with_value` → `definition_components._put` binary-path object/sync amplification. | **Binary writer replaced and qualified at `8b0152fb`** by fixed four-bit pages plus grouped directory durability below. New objects fall 38/461 → 11/116; one directory sync includes existing retry names. More page bytes and the final long-owner 400 ms save remain explicit. Full off-lock staging is not implemented or credited; no concurrency rule or authority is relaxed. |

Both focused persistence cases pass in 12.90 s. One initial fixture prefix
substitution was missing and failed before admission (0.52 s); it was corrected
and partial fixtures removed. The existing resource/held-reader witness then
passes 3/3 in 55.64 s: twenty post-warm exports span 240,064 live allocator bytes,
all use 13 descriptors, frozen output survives eviction, and exact inverse/fresh
reopen and post-release reclamation pass. This is still **one typed owner**; it
does not close the requested 1-vs-5/8 typed-owner native-capacity/charge finding.

Process accounting: zero native compilations or real-media admissions in this
slice; the unsafe first qualification was stopped after about a minute rather
than re-certified. Its two new safety controls fail in 2.61 s before the fix.
Final focused source/input controls take 53.02 s; the complete safe qualification
is the 866.784 s run above. Post-run work is additive observer/test/report only;
production source is unchanged from that pinned candidate. Export and rebuild
work is only the required harness cases/retention controls, not extra reports or
benchmarks. The compact receipt records the exact candidate and measurements;
a later documentation/test commit does not acquire a new full-run certification.

#### Compact index comparison contract (test-first)

Compare the measured binary path with grouped durability first, then fixed
four-bit key pages using the same source keys/leaf ownership and authenticated
content-addressed objects. No hashed-key shortcut, unrelated owner bucket scan,
analysis cache or new authoring route. Current normal writer must satisfy:

- new index objects <= ceil((9 * UTF-8 key bytes + 1) / 4) + one leaf;
- page bytes <= 1,050 per routing page plus 512 for the fixture leaf;
- one object-directory sync per completed path, including reuse after interruption;
- file sync per actually new object, zero new objects/file syncs on exact inverse;
- unchanged exact cold/warm/evicted lookup-work comparisons and original bytes;
- failed staging never advances HEAD; retry authenticates and durably publishes
  existing orphan names; disjoint saves and held readers keep their contracts.

Grouped durability alone is a comparison candidate, not the final writer: it
cannot reduce the binary-path object/file-sync count. Compact pages trade larger
constant routing records for fewer allocations, path lookups and durability calls.
Keep the full tool/media hashes and mmap negatives; no authority contract changes.
The multi-typed-owner policy-capacity/charge witness remains a separate open row.

#### Compact page selection and retirement

The test-first contract at `a1b536e8` is red in 14.40 s: no grouped constructor
and 38/461 objects exceed the new page bounds. The `34be24b6` grouped-binary
comparison reduces directory syncs to one but retains 38/461 separate file syncs.
Compact pages keep the original prefix-free key encoding, packing four bits
per fixed 1,035-byte record. Sixteen child hashes occupy one contiguous string;
lookup slices one hash, not sixteen separately allocated child objects. Page
count and bytes depend on the selected key, not unrelated owner population.
No unrelated definitions or subtrees are read, and no opaque cache is authority.

| Same new-save witness | Original binary | Grouped binary | Compact pages + grouping |
|---|---:|---:|---:|
| short / long new objects | 38 / 461 | 38 / 461 | 11 / 116 |
| short / long file + directory syncs | 76 / 922 | 39 / 462 | 12 / 117 |
| short / long written bytes | 5,491 / 67,296 | 5,491 / 67,296 | 10,439 / 119,161 |
| short / long lock hold | 98 / 917 ms | 82 / 736 ms | 43 / 207 ms |
| short / long completed save | 262 / 1,198 ms | 204 / 1,008 ms | 196 / 381 ms |

These are sequential instrumented fixture observations, not a hardware-wide
speed guarantee. More routing bytes are an explicit tradeoff for fewer records,
allocations, file operations and syncs. The long key still misses the ordinary
250 ms budget. The first grouped observer omitted the later directory flush;
its 18.72 s probe was not credited. The corrected observer surrounds the actual
constructor and confirms one successful directory sync.

Choose compact pages with grouped durability. Full off-lock staging is **not**
implemented or claimed: `ScopedComponentUpdate.commit` / `PreparedUpdate.commit`
construct the final owner revision after reconciling live unrelated edits under
the lock. Speculating another project root outside it requires a broader rebase
protocol; this representation improves every existing writer without changing
those concurrency rules. Directory grouping alone cannot solve the object count.

`durable_objects` syncs new file contents before rename, then groups the name
sync. Existing names are included too: a failed group can leave authentic but
not-yet-durable orphan names. Retry, including standalone construction, therefore
syncs the directory instead of assuming existence proves durability. Failure at
the group flush leaves HEAD unchanged; normal retry, fresh reopen and exact
inverse pass. Nested canonical scopes flush once. The durable root/HEAD order,
read-set authentication and full source/media proof stay unchanged.

Schema v4 requires compact owner/member/link indexes. V1 flat, v2 bucketed and
v3 binary checkpoints migrate once from current portable definitions with no
journal or control discovery, preserving owner revisions and the exact original
input contract. Binary **create/update writers are removed**; only the explicit
read-only codec remains until approved saved-project retirement. Tests exercise
the actual v2/v3 layouts through the CLI and assert the old codec has no writers.

Focused results: 29 unit/migration/corruption/atomicity controls in 17.18 s;
27 mmap/authentication and held-reader/eviction controls in 68.31 s; independent
semantic saves/selective undo and live-session total-work correctness pass. The
live session has a 260 ms diff outlier and stays latency-red, with zero independent
job discard/retry and an explicit true-overlap conflict. No native compile or
private-media admission occurred. Full tool/media authentication, its lock cost,
the known native copied-range failure, five retained operations, and the requested
1-vs-5/8 typed-owner capacity/charge witness remain open. Full candidate qualification
follows the freeze; old receipts never certify this changed storage implementation.

Fresh review found one additional format boundary before final qualification:
the operation node cache was keyed only by content ID. A wrong page descriptor
refused cold but could reuse a legacy binary parse after an old-format read
(the empty key is the discriminating case). The red normal-codec control fails
in 0.53 s; the first candidate full check was stopped after about two minutes,
not certified. Cache entries now bind `(format, content ID)` and still authenticate
backing bytes/size before reuse. Both codec directions, valid shared leaf bytes,
and explicit null/future formats are controlled. The migration/atomicity/tool
control set passes 37/37 in 37.79 s; final format controls pass 17/17 in 1.56 s.
This is a transient index correction, not another persisted cache or a relaxed
authentication rule. The final full check must pin the corrected candidate.

#### Corrected compact-page qualification

The complete frozen run pins `8b0152fb682f8060f764d9edcbddeda9c3a14c64`,
with a clean worktree and stable source/backend identities: **45/46 scenarios**,
**159/159 compatibility controls**, **813.623 s**. The sole work/correctness
failure is still `whole_image_hash_under_writer_lock`; immutable authority has
not been introduced, so each semantic save fully authenticates the 13,703,440-byte
tool and its 1.8–4.5 MB original media. Native C is unchanged (906 pass / known
copied-range failure retained, not rerun). Five retained operations remain
unproved. Rename (375 ms maximum) and local-scope planning (344 ms) miss their
250 ms budgets. Disk-scaling timings themselves fit, but cannot qualify a
scenario whose work assertion fails. Overall acceptance is red.

All tested disjoint-save/selective-undo, genuine conflict, migration, frozen
receipt, source/asset and independent native/vasm/media rebuild controls pass.
The live-session correctness **and latency** gates pass. Its disk scoped diff
authenticates exactly **77,036 bytes**, including **70,862 index bytes** and
6,174 source-definition bytes at both 0 and 8 unrelated owners; no omitted
metadata, full source render or discarded/retried independent job. These larger
bytes versus binary pages are recorded, not converted into a claimed reduction.
Maximum observed live browse is 195 ms and scoped diff is 167 ms.

The final corrected candidate's separate normal new-save witness passes 2/2 in
8.52 s, with fresh reopen and exact inverse. Short/51-byte owner saves are
**203/400 ms**, lock holds **42/180 ms**, new objects **11/116**, written bytes
**10,439/119,161**, and one directory sync. Exact inverse creates no new files
and performs one directory sync to include possible orphan names. The long save
remains latency-red; the earlier 196/381 ms prototype samples are not relabelled
as final-candidate timings.

Process accounting: final scenarios consume 768.670 s, compatibility 42.746 s,
static inventory 0.547 s and fixture/server/orchestration remainder 1.660 s. Outer
admissions total 19.613 s **inside** scenario time; nested scale admissions are
reported per sample and not added again. There were no native compiles or private
media admissions. The earlier candidate check was stopped after the codec-cache
counterexample, not rerun unchanged or reported as a pass. Observer repair and
all focused run timings are retained in the compact receipt. Post-run changes
are audit/receipt only; they do not acquire a new code qualification.

Next allocation checkpoint remains the requested **1 versus 5/8 simultaneously
idle typed owners**, including actual native owned capacities versus the pool
charge and held-reader/eviction correctness. Read-only review located the meter
boundary: input-policy ownership/capacity, copied policy, artifact storage and
owned arena **capacity** must be distinguished from arena used bytes. Current
profiles omit the input custom-type table and the pool's charge remains an
estimate; neither the one-typed-owner plateau nor untyped extra owners closes it.
No new native meter, table-capacity change, pilot, default/main switch or target
publication is made in this checkpoint.

#### Typed-owner capacity witness (test-first)

The 1/5/8-owner normal-route witness makes every requested code owner typed,
exports through normal Restore, holds a real source reader across idle eviction,
checks identical output and exact close/reclamation, and records isolated memory
separately from source-program charge. Initial red: all three cases fail because
owned native capacity is unavailable (7.08 s), not because a missing field is zero.
The native meter must count requested owned storage, including policy capacities,
artifact allocation, object/plan/index arenas and the expression index, excluding
borrowed memory and allocator/RSS overhead. Unsupported artifact shapes must say
unavailable. Check charge >= measured native ownership and safe idle eviction;
active readers may exceed the idle budget and must remain valid.

The native baseline meter confirms the under-charge (3 red cases, 7.04 s):
1/5/8 typed owners retain 15,930,624 / 54,862,376 / 86,132,768 requested native
bytes across all source programs, but program charges are only 46,828 / 112,712 /
176,480 bytes. The input policy has count 1, capacity 256 and owns 7,656,448 bytes
per typed table; artifact/names alone request about 2.70 MB even without types.
These are measured owner allocations, not RSS. The baseline still preserves held
output and frees idle programs; the pool's charge is what fails. Prior native
image `af964009...` is retained privately for matching old saved checkpoints.
Meter compilation hit an incorrect JSON-builder API name; other built objects
were retained and the corrected platform rebuild took 14.93 s. No original media
or source/asset payload is part of the receipt or capacity API.


#### Typed-owner allocation correction and focused review

The same 1/5/8-owner normal-entry witness now retains 8,304,084 / 16,729,676 /
25,120,448 requested native bytes, with pool charges of 8,405,872 / 16,905,382 /
25,368,108 bytes. All requested typed owners are actually present. Custom tables
have count = capacity (one record here: 29,908 bytes instead of 7,656,448), without
moving records while fields are populated. The parser locates its bounded entries
once, allocates the required table once, then uses the existing field parser and
inheritance/tag checks. Native source output is unchanged.

`source_resource` adds native ownership to its separately labelled Python estimate
and remeasures before a lease becomes idle, covering lazily allocated indexes.
`ResourcePool.reweight` evicts idle resources outside its bookkeeping lock; active
leases remain usable even above the managed budget. Old matching native images
without the meter still emit exactly but cannot leave idle source programs behind.
The former charge formula is retired as a complete source-program charge, retained
only as a Python estimate. The former unconditional 256-record parser allocation
is removed. No persisted definitions or migration format changes.

Focused controls: 9 allocation/growth/0–256-type/overflow cases pass in 7.57 s;
71 component/source/resource controls pass in 15.25 s; two old-backend compatibility
controls pass in 0.63 s. Empty policy-container preservation was a real import
regression exposed by that compatibility fixture; root markers now preserve empty
containers while ignored child lanes retain their independent checks. The native
suite remains 906 pass / one pre-existing copied-range failure (8.03 s); relink
17.93 s. The proportional-allocation platform rebuild took 12.19 s, separate from
the earlier corrected meter rebuild (14.93 s). No full media run was used during
these iterations. See [capacity receipt](validation/restore-typed-owner-capacity.json).

Open allocation limits: the source artifact/names allocation is still about
2.70 MB, even untyped; the meter excludes allocator rounding/overhead and the
Python estimate is not a measured process bound. These limits must not disappear
behind the pool's 32 MiB label. The native meter deliberately refuses ownership
shapes outside the source-only constructor rather than reporting false zeroes.

#### Long shared-prefix index evaluation

The existing normal save now includes 0/8/32 long shared-prefix peers, not just
unrelated short names. Fresh-process reopen and exact inverse pass. For the
51-byte owner, completed saves are 336 / 413 / 349 ms, with 116 newly durable
objects and 119,161 written bytes in each case. Total index authentication stays
723,380 bytes (480,851 under lock), independent of peer count; each save still
performs 116 file syncs and one directory sync. These timings are new samples,
not an apples-to-apples speedup against the prior 400 ms run.

The actual 115-page route has 114 unary pages without peers, 112 with 8/32 peers;
two maximal unary runs in all cases. A run-plus-branch representation could reduce
this route to 4/6 objects including its leaf. This is a structural census, **not**
a measured compressed-writer result. No new format or fan-out tuning is selected
on that basis. The next discriminating comparison is a private temporary
compressed-run writer through this same normal-save witness, including a sibling
splitting a run, inverse merging, stale/corrupt bindings and interrupted durable
staging, before adopting a format. Full authentication under lock remains the
larger explicit contract cost; neither compression nor a watch can silently
change its final binding semantics.

#### Pinned allocation qualification and next index boundary

Candidate `ea16f36bb6d4e15f8d98d67e8868331a1065d266` completed one full normal-entry
qualification in **742.67 s**, including **159/159 compatibility** tests (41.13 s).
Inputs and native identity stayed stable; **45/46** scenarios pass. Independent
frozen native/vasm/media rebuilds and concurrency/undo controls pass. The sole
correctness/work failure remains `whole_image_hash_under_writer_lock`: the new
15,061,840-byte tool image and 1,802,240–4,505,600 original-media bytes are still
fully authenticated at publication. The authority contract has not been weakened.

Seven measured budget misses remain: rename durable saves (max 273 ms), scaled
raw foreground/browse (254/271 ms), member-only browse (292 ms), live foreground
browse/scoped diff (305/326 ms), and local-scope planning (280 ms). Keep these red;
this is not a controlled latency comparison with the previous native image. The
live-session semantics still compose without discard/retry; the real overlap
refuses. Disk scoped diff stays exactly **77,036** authenticated object bytes
(70,862 index + 6,174 definitions), with 0/8 unrelated owners, no full snapshot.
Five retained operations remain unproved: allocation_plan, behaviour, history,
probe, regenerate. The known native copied-range failure also remains open.

The disposable index-only run probe, outside the qualified writer, measured
116 → 4/6 new files, 119,108 → 1,402/3,470 written bytes and 124–232 → 3–7 ms for
paired existing-key changes. Three samples per codec at 0/8/32 shared-prefix peers
preserve all mappings and inverse roots. The first current-code sample was
177 ms. These are diagnostic samples while qualification ran, not end-to-end
save budgets; absent-key splitting/merging, final HEAD publication and interruption
are unqualified. Shared-prefix peers add real branches (4 → 6 objects), so the
exact-total-work gate must still be met, not silently replaced by a render count.
The measured benefit warrants that next candidate; it does not select a format.
The throwaway writer is not retained as a second operational path.

Fresh ownership review also isolates the remaining base footprint: the policy is
1,350,840 bytes; the embedded source-analysis structure is 1,351,056 bytes (mostly
another policy). Its source-only shape check currently scans that empty structure
on each capacity measurement. Keep optional analysis ownership / compact policy
layout as one auditable follow-up with fail-closed shape detection; don't call the
meter or the base artifact allocation-free. The arena capacity helpers themselves
use maintained capacity counters. No pilot, cutover, default/main or target change.

#### Byte-pressure and compressed-path normal-route contract

At `95f97222`, the held-reader pressure witness passes (4.73 s): 15 distinct
new programs demand 42,206,372 charged idle bytes / 41,901,992 requested native
bytes. Automatic byte eviction begins at 33,875,382 charged bytes with 44 entries,
below the 256-entry cap. Active and idle ownership are reported separately;
actual retained idle charge does not exceed the working limit. The old reader
renders exactly, only the new main comment changes, and both revisions export
exactly after release and fresh reconstruction. No manual eviction occurs in
the pressure phase; setup alone clears previous idle resources.

The compressed-path acceptance baseline is frozen before implementation:
normal short save passes the <=12-new-index-objects guard; all three long-owner
cases (0/8/32 shared-prefix peers) fail at 116 objects; the insert/withdraw/merge
case fails because no run codec exists. **4 red, 1 green in 16.27 s**. Reuse the
same normal save/lookup/export, durability, migration and exact-work controls.
Record sync, other lock-held, and outside-lock costs separately; reducing syncs
cannot certify a 250 ms end-to-end result. Keep full authentication, copied-range,
latency, coverage and cutover gates unchanged.


#### Compressed-path candidate and byte-pressure closure

The stronger pressure witness now records actual native eviction: 2,796,924
requested source-program bytes in the first byte-triggered event. Unique idle
program demand is 42,206,372 charged bytes, with the older revision active;
active/idle capacity are separate and native handles are unique. The entry cap
is not reached. Actual retention remains below the working byte cap. Both frozen
source trees reopen exactly and only the authored main comment differs. This
closes the missing byte-limit-driven eviction proof from the 1/5/8-owner rows.

`OwnerIndex` now uses a three-nibble fixed directory followed by compressed unary
runs and real branch pages. The initial all-compressed root failed the existing
cold/warm fixed-work assertion (0.48 s); that assertion was kept unchanged. The
fixed directory covers the rounded first encoded UTF-8 character, so unrelated
initial buckets cannot reshape the path. Shared-prefix collisions still add real
branches and remain visible. No output cache, second analyzer or per-command map.
Run routes are compact contiguous bytes (148-byte container for 115 nibbles versus
968 for the old tuple container); this is object-size accounting, not an RSS or
allocator-count claim. One-time creation uses sorted routes and an iterative range
stack, avoiding the old per-nibble dictionary trie.

The **normal** 51-byte-owner save drops 116 → 6/8 new files and 119,161 →
4,471/6,539 written index bytes. With 8/32 shared-prefix peers, exact measured
index work is equal: 47,648 authenticated bytes; only one canonical owner opens.
The short-key fixed-work cold/warm/eviction assertion also remains green.
Absent insertion splits runs, removal merges them, and re-add/remove returns the
exact original root, including deep 4,096-byte keys, UTF-8, NUL and empty keys.
The latest focused run is **14 pass / 36.74 s**, including pressure, normal saves,
encoding and before-check/at-replace publication controls. Index/migration safety
is **38 pass / 27.94 s**, including interrupted v4 migration and durable retry.

Keep the latency evidence honest: initial focused long saves were 147–188 ms;
the strengthened comparison measured 135–168 ms; the final compact-route run
measured **173 / 286 / 228 ms** for 0/8/32 peers. The 286 ms sample is still over
250 ms: 13 ms sync, 46 ms other exclusive work, **227 ms outside the exclusive
lock**. It is not rerun away or qualified by earlier faster samples. Full tool
and media authentication is unchanged. See the
[normal-route receipt](validation/restore-compressed-path-normal-route.json) for
all phase/work samples and the expected red baseline.

**Retirement:** v4 page authoring is removed from production code. The read-only
`definition_page_index.PageOwnerIndex` retains only authenticated lookup/iteration
for explicit migration; its old fixture encoder lives only in tests. Project v5
pins run indexes for owners, member bindings and linked views. Existing v1–v4
projects require the same explicit, stale-checked, authenticated one-time migration;
no journal, native analysis or source generation runs during it. Matching/wrong
codec cache controls, corruption, interrupted directory flush, frozen owner/input
scope and exact inverse remain tested. Retain all old readers until the agreed
saved-project retirement gate; no production project is migrated in this pass.

No native rebuild or private-media admission was needed (backend identity
`087dd953...` unchanged). Focused fixture repairs cost 14.96 s; the compact-route
helper re-export repair cost an 11.03 s failed run, with 20 unaffected controls
passing. One coherent full qualification remains pending. The copied-range,
coverage, authentication and remaining foreground gates are unchanged; no pilot,
default/main/target change or cutover follows a focused pass.

#### Pinned compressed-path qualification

Frozen candidate `0821ab4be17f4f541518f9bced6eb5a1ba1221a3` completed **one** full
normal-entry qualification in **775.17 s**, including **159/159 compatibility**
tests (45.36 s). Inputs, implementation tree and native identity stayed stable;
**45/46** correctness/work scenarios pass. Independent frozen native/vasm/media
checks, linked/overlay ownership, opaque tail, stale proof refusal, conflict,
selective undo and fresh reopen controls pass. Only `disk_work_scale` remains red
for `whole_image_hash_under_writer_lock`; full authentication was kept.

Disk scoped diff authenticates **34,112 bytes** (27,938 index + 6,174 definitions),
identical for 0/8 unrelated owners, down from the previous 77,036 bytes. No full
snapshot calls, whole-job discard or retry in independent live cases; genuine
overlap still conflicts. These are measured total bytes, not only leaf bytes.

Four full-harness metrics miss 250 ms: rename durable save (max 276 ms), disk
browse (265 ms), scaled disk foreground (334 ms; work gate also red), local-scope
planning (310 ms). The separate 286 ms focused long-save miss remains alongside
them. Do not certify the goal from earlier fast samples. `allocation_plan`,
`behaviour`, `history`, `probe`, `regenerate` remain unproved (113 replacement
entries proved; 30 explicitly out of scope); none is excluded to get green.
Native source/binary are unchanged, so the existing 906-pass / one copied-range
failure remains the native gate without another compile or unit rerun.

This qualifies the compressed storage change within the review workflow, not a
production cutover. The full authentication/authority boundary and foreground
cost outside the lock remain substantive next work; do not return to fan-out
micro-tuning or revive watch-only proof. The read-only old-page codec is needed
for actual saved-project migration and pinned old revisions; remove it only at
the reviewed retirement gate. No private-media pilot, target export, main or
default change was made. All measured samples and iteration/setup costs are in
[the normal-route receipt](validation/restore-compressed-path-normal-route.json).

#### Foreground / sealed-media authority contract (test first)

At `b3c748a5`, retained route timings separate about 90–110 ms of CLI/startup,
handshake/transport/JSON from typical 30–50 ms domain work. Rename completion
also pays a second CLI startup to poll its async result. Import profiling shows
unused proxy/HTTPS transport machinery in the HTTP-only loopback client. Use
normal-entry before/after samples; profiled requests are diagnostic, not budgets.

The authority alternative is explicitly **media only** initially. An opt-in state
transition must publish a new immutable project revision naming independently
authenticated kernel-sealed original images. Ordinary operations use those images,
not current source aliases; every response identifies that authority. Checkpoints
contain only hashes/configuration, never image bytes. Restart authenticates the
originals again; wrong/missing originals refuse rather than reanalyse. Unpinning
requires full mutable-source authentication and preserves facts. Tool-source
currency remains fully checked, including under lock; no sealed-media result
claims a tool authority. Portable/unavailable sealing refuses pinning, leaving
mutable fallback intact. Preserve stale, interruption, exact-build, owner/view,
concurrent change and snapshot-lifetime controls.

Frozen normal-entry baseline: **2 red / 1 green, 3.39 s**. The pin request currently
gets ignored (revision unchanged), and the plain local client eagerly loads the
unused proxy transport. Actual CLI/HTTP Unicode, refusal and redirect controls
already pass. No production code is changed in this test-first checkpoint.

#### Explicit media authority and foreground transport

The shared HTTP-only loopback client now uses the standard `HTTPConnection`
parser directly, retiring its unused proxy/HTTPS/redirect opener. CLI and MCP
still use the same client and domain routes. Real HTTP/CLI tests cover Unicode,
contract headers, error status/body and redirect refusal. No asynchronous
completion or poll is omitted from save timing. Typical retained CLI remainder
was 90–110 ms versus 30–50 ms in the server; a measured cold import attributed
24.2 ms to `urllib.request` within 36.8 ms client import. Editable-install/site
startup and the additional CLI completion poll remain. The profiled local-scope
probe stopped at a fixture `commands` lookup; its timings are diagnostic only.

Unprofiled normal rename saves are 240/229/230 ms; the same focused run still
has a 323 ms comment and 297/325 ms scope-planning misses. The existing normal
new-save/fresh-reopen/inverse witness passes unchanged: long owner saves are
136/166/151 ms at 0/8/32 shared-prefix peers, including 104/129/114 ms outside
lock. Work stays equal at 8/32 peers; this is no new index design or a universal
latency qualification. Keep the earlier 286 ms outlier and frozen full baseline.

**Authority decision:** the review workflow offers an explicit **media-only**
opt-in through normal `state` JSON: `input_authority: "sealed_media_v1"` plus
`expected_revision`. Unpin with `input_authority: "mutable"`. This publishes a
new v6 project root binding exact original input definitions; default v5 stays
mutable. Existing indexed definitions, canonical owners, decoder, renderer and
full-media builder are reused. No source/global tool authority is implied.

On admission, authenticate the supplied originals, copy to kernel-sealed memfds,
then independently hash the actual sealed images. The kernel refuses writes,
writable mappings, truncation and seal removal. Final publication checks the
held immutable capabilities, closing the check-to-HEAD byte mutation race for
this subject. Subsequent source-alias replacement does not change its declared
revision identity: it deliberately does **not** promise alias-path currency.
Every response and build receipt names the authority. Explicit unpin authenticates
mutable aliases again. Restart/eviction reconstructs from authenticated originals;
changed originals refuse. Unavailable sealing refuses opt-in; portable mutable
fallback is unchanged, not silently upgraded or weakened. Checkpoint objects
contain only definitions, hashes and the authority descriptor, never image bytes.

Snapshots allow at most 16 images and 32 MiB requested image/decoded/local metadata
ownership per proof. The existing registry retains at most eight idle proofs and
64 MiB charged sealed ownership; held callbacks own their lease across eviction.
Active held capacity is separate from that idle cap. Idle source plans no longer
retain a project/input lease: a pooled emitter needs an active read lease, nested
readers restore the outer lease, and idle release allows snapshot reclamation.
This is requested/owned capacity accounting, not RSS or allocator-count evidence.

Normal-route controls cover mutation **during** a gated save, pin/unpin/migration,
interrupted publication, wrong input identity, unavailable sealing, restart,
stale and matching exact-build reviews, native field save/readback, and authority
movement during propagation (explicit refusal; accepted field survives reopen).
Independent native/vasm/media build retains opaque tail and all original bytes.
Eviction preserves held proof then closes its descriptors after release. Existing
mutable media and final native-tool guards remain: **62 pass / 41.82 s** focused;
final authority/lifetime probe **6 pass / 11.01 s**. A semantic observer initially
watched only the broad solver and missed the local solver (31.62 s failed wait);
it now gates the actual shared local native stage, **1 pass / 3.78 s**. This was
observer repair, not hidden analysis work or a production retry.

**Open authority finding:** native tool-source authentication still reads
15,061,840 bytes under the writer lock in the pinned-media save. Mutable originals
also retain their full read. No watcher/pre-lock digest substitutes for either.
The next authority cut needs an independently authenticated immutable tool image
and explicit tool revision semantics, or a coordinated publisher covering every
writer; the current mutable-source promise cannot simply be removed. Keep the
copied-range native defect and five unproved operations open. No native source
changed, no native compilation, private-media admission, pilot or target export.
The following pinned full qualification must retain all existing red gates.

##### Frozen foreground / authority qualification

Candidate `e07500a7290ae3d03383c607d619222d680c76cd` completed **one full run,
717.59 s**, with stable source/input/native identities and a clean worktree.
**45/46** scenarios and **159/159** compatibility tests (43.49 s) pass.
Only `disk_work_scale` fails its work requirement: whole-image authentication
under the writer lock. The mutable scaled save still reads **15,061,840 tool
bytes** plus **1,802,240 / 2,703,360 / 4,505,600 media bytes** under lock.
Measured held time is 33–39 ms, with ~0.04–0.05 ms wait, not an unmeasured zero.
This old gate stays red; the separate sealed-media proof does not replace it.

Rename durable saves are **236/227/238 ms**, comments 114/117 ms, disk browse
117–146 ms and verification-overlap foreground 127 ms in this run. Two latency
metrics remain red: scoped diff **346 ms**, scope planning **273/324 ms**.
Retain the focused and prior full-run misses; no guaranteed 250 ms claim.
Independent live raw/disk cases accept original work with **zero discard/retry**;
the overlap control conflicts with one discarded job and no lost accepted edit.
Frozen native/vasm/media, exact undo, owner isolation and stale proof controls
pass. Retained coverage stays 113 proved / five unproved / 30 explicitly outside
scope, and the unchanged backend retains its copied-range native failure.

[Compact authority/foreground receipt](validation/restore-foreground-media-authority.json)
records actual lock/work and scenario samples, candidate/full-result identities,
focused controls and observer/setup overhead. Native compilation and private-media
admission cost were zero. Focused shared controls cost 41.82 s; the retained
normal-save probe cost 14.01 s; final authority controls 10.95 s. The only full
qualification cost 717.59 s including compatibility. No unchanged native or disk
proof was replayed to obtain a faster sample. PR remains draft; no pilot,
production/default/main/target change or cutover is qualified.

#### Native execution-image authority (review only)

Test-first `f6e851a5` records the normal-route refusal of a combined pin (one red,
1.93 s). The same `state` transition now accepts explicit
`input_authority: "sealed_media_tool_v1"` with `expected_revision`. Project v7
retains v6's exact media descriptor and adds `tool_authority` containing only
`sealed_native_v1`, the native image SHA and size. Original binaries, generated
text, native arenas and caches are not checkpoint fields. Default v5 and v6
media-only contracts do not change. v5→v6→v7→v6→v5 exact-root transitions and
stale publication are tested; this is an explicit authority change, not an
analysis migration or a new authoring path.

`sealed_native.SealedNative` authenticates the **actual fd passed to CDLL** by
reading/hashing its sealed bytes independently, rather than trusting the original
path digest or a Boolean flag. Every later boundary checks fd identity, size,
all four kernel seals and expected image SHA, preserving live root-binding
refusal. First admission is outside the writer lock; the existing immutable DLL
owns the image, with one small reusable capability and ≤1 MiB hash chunks, not
another image copy or solver state. This qualifies the current single native backend image; a distinct component
image refuses rather than inheriting its SHA. Python source, vasm/system tools
and their existing authentication are not redefined.
Unsupported sealing or a different image refuses. Mutable fallback still hashes
source bytes. Explicit downgrade is available with matching originals/tool bytes,
including a simulated loader without an immutable-image capability.

The same `OperationFrame`/`ToolBinding` serves normal views, saves and frozen
exports. Background semantic workers bind the frozen project's authority before
solver work. Detached full-media frames carry that explicit authority while
admitting their own complete read sets; they do not inherit an analysis conclusion.
This fixed a real first integration refusal in independent rebuild. Both native
and vasm assembly, re-decode, physical placements and opaque-tail byte comparison
remain canonical. A source-diff request crossing authority revisions now refuses
rather than presenting old mutable and new sealed subjects under one envelope.
Tool-only authority movement during gated propagation refuses the stale save;
accepted semantics survive fresh reopen.

Normal-route controls cover same-size writable-mmap mutation at the actual
check-to-HEAD gap, live tool-root switch refusal, wrong-image restart refusal,
matching-image restart from another path, exact saved assembly, native/vasm/media
rebuild, matching/stale review receipts, pin interruption, unavailable sealing,
actual native-fd write refusal, and an actual-sealed-bytes negative control.
The focused shared safety run is **44 pass / 46.26 s**; strengthened lifecycle
and tool-only dependency controls pass (six controls alongside the later scale
observer refusal). Explicit fallback passes separately in **2.20 s**.

The existing **normal fixed-touch work gate**, with only an opt-in authority
parameter, passes at 0/8/32 unrelated owners and 1.8/2.7/4.5 MB of original media.
The final focused run is **1 pass / 24.21 s**. Cold reopen independently reads
15,061,840 sealed native bytes, plus actual source-loader and media bytes; none
is hidden in background startup. Completed semantic saves are **179–228 ms**,
foreground dispatch ≤125 ms, browse ≤133 ms, cold reopen ≤344 ms and whole-disk
export ≤896 ms in this sample. Under lock: one positive native seal check,
**zero bulk native-source/admission/sealed-image/media reads**, and exactly
**33,056 object hash bytes** at every scale. Held time is **16–22 ms**. Clean
source/fact agreement, fresh inverse and unrelated-owner preservation pass.
These counts qualify the explicit authority; they do not make the different
mutable path contract or all latency budgets green.

| Finding / retirement | Disposition |
|---|---|
| Independent build discarded explicit native authority in `detached_operation` | **Fixed:** carry only the immutable tool descriptor; independent files/proofs remain separate. Exact rebuild and stale receipt controls pass. |
| Optional per-request cProfile instances conflicted on monitoring tool 2 | **Fixed in the existing test observer:** a nonblocking profiler lease records skipped samples; requests run unprofiled instead of refusing/waiting. The overlapped-request unit passes in 0.11 s. Remove the unconditional profiler enable; no normal runtime profiler is added. |
| Whole native source hash under mutable publication lock | **Keep** while mutable-path authority is requested. Opt-in native authority removes that bulk read with an explicitly different subject contract; no default flip or watch-only replacement. |
| Copied-range native defect, five unproved retained operations, full-stack efficiency audit | **Open:** unchanged native binary/solver; no unit-result laundering or pilot/cutover credit. |

Matched focused profiling retained the earlier refusal, then completed both live
session/local-scope scenarios after the observer fix, with **six skipped requests
reported**. Before: six diff profiles total 340 ms instrumented call time, native
authentication 205 ms cumulative versus 18.9 ms in `compare`; three completed
local plans total 207 ms, native auth 90.6 ms versus 28.5 ms in `plan`. After:
six diff profiles total 263 ms (166 ms native auth / 17.6 ms compare), twelve
local plans total 1,130 ms (474 ms native auth / 78.2 ms plan). Cumulative costs
can overlap; profile sets differ after fixing the observer. These are **not**
additive wall partitions or an equivalent-work stopwatch win. The mutable route
still does the same authentication; earlier scoped-diff/scope-planning misses
stand. One unprofiled full qualification on the frozen candidate follows.

##### Frozen native-authority qualification

Candidate `444d4bbe22aa5559385aa1b3a41903cff66aa1d4` completed exactly **one full
unprofiled run: 688.42 s**, clean worktree, stable input/tool/native identities.
**45/46** scenarios and **159/159** compatibility tests (37.15 s) pass. The only
scenario work failure is still the mutable default's complete image hashing
under the writer lock. The separate native+media fixed-touch proof remains a
separate explicit-authority result; no default gate was changed to credit it.

Current latency misses: first rename durable save **364 ms** (then 230/222 ms),
local-scope plan **303 ms**. Scoped diff is within budget in this sample; retain
the earlier **346 ms** miss and all focused outliers. No rerun to select a fast
sample. Independent live cases accept the original job with zero discard/retry;
the true-overlap control conflicts without losing accepted foreground state.
Frozen native/vasm/media, linked/overlay ownership, exact inverse and receipt
binding pass. Retained coverage remains 113 proved / five unproved / 30 explicitly
outside scope; the native copied-range failure is unchanged. No native compiler
run, private media admission, FoFT pilot, main/default/target change or cutover.

[Native authority receipt](validation/restore-native-image-authority.json) retains
candidate and complete-result identities, every default scale sample's measured
under-lock work, the separate combined authority samples, profile scope/skips,
and focused setup/observer repair timings. Focused safety: 46.26 s; existing
current-disk/scale/observer set: 38.67 s; final strengthened scale: 24.21 s;
explicit fallback: 2.20 s. Failed fixture/observer boundaries are retained,
including 4.72 s unscoped-oracle refusal, 5.47 s detached-build refusal and a
37.91 s observer assertion that wrongly included the contract handshake. The
full proof was run only after these focused boundaries were corrected.

| Additional audit limit | Required next proof / disposition |
|---|---|
| Cold competing image loads: `c_backend._load_dll` admits a candidate into the operation frame before `_OWNED_NATIVE_IMAGES.setdefault`, then closes a losing duplicate | **Verify availability/ownership before claiming concurrent cold-load qualification.** Gate two genuine first loads and prove both retain the canonical returned image without a closed-fd refusal; inspect frame-held bindings during losing-candidate disposal. This is a source-grounded conditional finding, not a measured wrong-image acceptance. Sequential cold reopen and warm overlap do not close it. |

The authority byte/identity controls above are qualified within their tested
scope. Simultaneous cold first-use, distinct multi-image tool sets and the wider
full-stack audit remain unqualified. Current mutable fallback and conservative
refusals remain available; do not infer production readiness from this slice.

#### Cold native ownership and authority acceptance plan

The conditional first-load finding is now reproduced through **two real normal
HTTP requests** in a fresh server. Both actual CDLL constructors are gated before
return; distinct threads/fds/handles own two 15,061,840-byte candidate images.
Test-only checkpoint `79973918` is red: one request refuses with `sealed native
binding unavailable` (**2.92 s**). The loader had admitted a losing candidate into
its operation frame before canonical selection, then closed that frame's image.

**Fixed:** select the canonical image and dispose the duplicate **before**
`_require_loaded_native_identity` lends the actual returned DLL to the frame.
No extra loader, cache, retry, authentication shortcut or wide lock. The basic
witness passes in **2.94 s**. The extended witness passes in **3.71 s** and measures
actual kernel fds, loader close calls and native handles, not media-pool charge:
30,123,680 transient candidate bytes → **15,061,840 unique owned bytes**, one
canonical fd/handle and exactly one closed duplicate. Registry ownership agrees
with an independent `/proc/self/fd` scan.

An old frozen source/tool lease remains held while a real comment save creates a
new revision and its independent native/vasm/media build uses a detached frame.
Both frames borrow the same canonical execution image. Exact old output survives
new output, idle-program eviction and rebuild; releasing the old lease retires
its native source-program handle. The execution image remains once under its
existing **process owner**, deliberately available for later requests. Reopening
the old frozen export is exact. This proves old/new **revision** leases sharing
one matching tool image; it is not distinct-engine hot-swap support.

| Finding | Disposition / proof |
|---|---|
| Cold candidate entered a frame before canonical image selection | **Fixed**, normal concurrent red/green witness; duplicate close, held old/new frames, detached rebuild and exact bytes verified. |
| Execution-image bytes were previously visible only as a registry count | **Measured separately** by unique fd device/inode/size and unique handles, with independent kernel-fd observation. Media and source-program capacity retain their own accounting. |

**Migration / normal-route acceptance (no cutover):**

1. Preserve the verified project revision, originals and matching native image.
   Old v1–v4 projects first use the existing explicit, expected-parent current
   definition migration. v5 mutable and v6 media-only projects may explicitly
   select `sealed_media_tool_v1` through normal `state` at an expected revision.
   That global authority transition authenticates originals/tool and checks all
   canonical owner backend identities once; ordinary reads/saves do not repeat
   this project-wide admission. No journal replay or analysis is justified merely
   by an authority change.
2. Native SHA changes are **not** an authority-only migration. Existing facts must
   remain bound to their original engine until explicit reference reanalysis and
   exact-source/media qualification establish the new checkpoint. Never rewrite
   a stored backend SHA or carry old receipts forward as a substitute. Keep the
   old image available to reopen the preserved checkpoint.
3. Qualify the existing normal-route families, owner/view isolation, scoped edits,
   stale/competing publication, frozen review and export on the declared authority.
   Use the same fixed-touch scale witness for the explicit arm; measure cold
   admission, normal foreground/durable work and frozen verification separately.
   The current frozen contract's **mutable** work gate remains unchanged/red.
   Its safety controls remain mandatory. The explicit positive arm does not
   relabel that result or silently select a new default.
4. Without sealing, explicit opt-in refuses. Matching originals/tool allow the
   tested full-authentication downgrade; unavailable or wrong inputs never
   silently switch authority or trigger analysis. Live root switches refuse;
   another path with identical tool bytes may be admitted on restart. Mixed
   authority diffs and stale verification receipts refuse rather than certifying
   a new subject from an old proof.
5. A reviewed future replacement-contract checkpoint must pin both the normal
   declared-authority qualification and portable mutable fallback safety, retain
   historical red baselines, then close native correctness, retained-operation,
   latency and full-stack audit gates before any pilot/default retirement. This
   plan does not change the existing gate or authorize a production migration.

First rename (364 ms), plan (303 ms), earlier scoped diff (346 ms) and all prior
outliers remain open. Focused profiles already separate authentication from
semantic work; do not retune these samples while substantive correctness and
retained capabilities remain. Next work is the copied-range native correctness
case and the retained operation surface. Reserve the next full qualification for
one candidate combining those substantive closures.

#### Copied-view native correctness closure

The existing `facts_v2_copied_range_base_keeps_data_before_internal_entry` failure
was reproduced with its unchanged 44-byte fixture. Analysis proved the maximal
copy `[source $20,$2C)→[runtime $40,$4C)` and its suffix
`[$24,$2C)→[$44,$4C)`. The renderer treated the redundant suffix as a competing
nested view, suppressed both origins and emitted unresolved runtime equates.
The prefix already remained data; this was a **runtime-view materialization**
defect, not evidence for promoting that prefix to instructions.

Test-first `b4064886` adds five direct boundary controls to the existing native
suite. Red: **906 pass / two failures** (original case plus the new positive).
`runtime_range_contains_nested_runtime_range` now uses its existing canonical
source→runtime mapping helper to ignore only a nonempty, wholly contained suffix
with the same known affine mapping. Different, unknown and extending mappings
retain suppression; absent control-entry evidence still does not materialize.
No new code root, resolver, opcode rule or range guess. Green: **908/908 native
tests**, with the original assertion unchanged.

The fixture now materializes one `$40` origin, suppresses its redundant suffix,
keeps eight prefix bytes as data and retains the actual `$48` RTS entry. Both
the native assembler and independent vasm (`-Fbin -no-opt`, canonical flags)
rebuild all 44 original bytes exactly. A first diagnostic vasm invocation omitted
`-no-opt` and optimized four bytes away; it is not an engine mismatch or a proof.
The native/Hunk section payload was also inspected; no whole-container parity is
claimed from a section-only input fixture.

One incremental test-object build took roughly **16 s**, then one changed renderer
compile/relink **9 s**, and each full native unit execution **8 s** (log timestamp
resolution). No repeated unchanged native build. The new backend SHA is
`69f96810503ef818e8ec5e30a4cde4a5dae75a8bfb584316c62e68543fbfd0cb`;
the matching old `087dd953…` image was preserved privately before replacement,
so existing verified saved definitions can still use their bound tool. No old
checkpoint/header was rewritten to the new identity. The copied-view gate is
closed **on the new engine**; old receipts keep their historical engine/failure.
Independent final workflow qualification remains reserved for the combined
candidate after the next retained-operation work.

##### Retained allocation planner: portable nominal-pointer capture

The normal-route fixture uncovered a source-definition capture loss before its
missing route could be tested. `m68k_render_global_definitions_json_alloc` gated
nominal symbols and logical values on `has_target`; a runtime-only EQU deliberately
has no source-byte target. The accepted source emitter then refused its missing
symbol; the planner also lost the pointer's numeric obligation. Capture now
preserves those existing semantic fields independently, without inventing a
source pointee or re-running inference. Exact and addend pointers plus unresolved
in-owner/outside-owner controls compare complete source/asset packages and native
plans with clean analysis: **45/45 focused tests, 5.57 s**. The new capture changes
the native identity; old admitted checkpoints still require their original engine
or explicit reviewed re-admission, never silent relabelling. The original
allocation route remains unqualified until its normal-entry witness passes.

##### Normal retained allocation planning

Contract v21 adds one shared normal-entry family (raw, canonical disk owner,
unknown-pointer control); the other 46 scenarios and all old receipts remain.
The genuine route baseline refuses `allocation_plan`. Before reaching it, fixture
repair exposed two real transport gaps, now fixed: portable nominal-pointer
capture above, and `TargetMetadata` silently discarding authored layouts/bootstrap
contracts. The normal codec now retains those values using existing validators,
bounded unique identities and the existing manual/seeded precedence. Empty
fields remain absent, preserving ordinary metadata wire identity. A corrected
wire-level roundtrip test (normalizing Python tuples to JSON arrays) reproduces
the missing layout before the fix and passes after it.

`allocation_plan` now consumes the existing native planner through the same
revision-leased source emitter. It authenticates source, definitions and tools,
requires the exact revision, refuses a moved subject and rejects partial linked
views. It neither saves facts nor claims runtime allocation/initialization or
all-path alias closure. This explicit optional analysis can render the accepted
owner; it is not a bounded foreground edit or a full diagnostics query. No legacy
artifact constructor or solver is reintroduced. Raw/disk proposals match clean
native analysis, valid/overlapping claimed bases stay distinct, unresolved sites
refuse, overlays retain independent policy, malformed/hidden options and stale
revisions refuse, fresh process output is exact and source/HEAD are unchanged.
**One family passes, 7.82 s / 41 normal requests**; all other cases remain
unexercised/red in that focused receipt. **47 focused Python controls / 9.33 s**
and **908 native tests / zero failures** pass with the changed native engine.
See [the compact receipt](validation/restore-allocation-plan-normal-route.json).

Remaining retained operations: `behaviour`, `history`, `probe`, `regenerate`.
History still requires a reviewed legacy-audit versus current/Git contract;
regenerate's file-backed consumers remain unqualified, not aliased to export.
Mutable-source authentication and earlier rename/local-scope/scoped-diff misses
remain open. Distinct-engine hot swapping remains refused/not qualified; held
old/new source revisions and detached builds were proved to share one identical
owned execution image, not two versions pretending to be the same tool.

##### Coherent authority / native / retained qualification

Frozen code `40def96eb1f52c8972fa000273c7afe4ba5c7ab8` completed **one full
normal-entry run in 728.85 s**, including **159/159 compatibility tests, 40.41 s**.
Inputs, native engine and the clean implementation tree stayed pinned. **46/47**
scenarios pass; `disk_work_scale` remains red solely for the unchanged mutable
whole-image authentication under the writer lock. Retained coverage is now
**114 entries proved / four unproved / 30 explicitly outside scope** (71 shared
behavior groups pass). The four unproved operations remain `behaviour`, `history`,
`probe`, `regenerate`; no exclusion or legacy-only pass was added to hide them.

The changed engine is `3eb3095f9e4b11b797e8c8c5ccc08ed8d4b8a4f72d591e82204e398740d6c709`.
**908/908 native tests pass**, closing the copied-range defect under this identity;
its 44-byte native/vasm `-no-opt` comparison remains distinct from runtime proof.
Native/vasm/full-media frozen builds, opaque tail, linked/overlay isolation,
matching/stale receipts, source effects, reopen and exact undo pass normally.
Independent semantic work is accepted with **zero whole-job discard/retry**;
the genuine overlap control explicitly conflicts and discards one job. Useful
controlled overlap is 0.97 s in the independent-semantic case and 0.45 s in the
unrelated-comment case. The frozen-build case records 0.86 s overlap and a
407.8 ms combined foreground-save-plus-state sequence; that combined sequence is
not claimed as a sub-250 ms single request.

The one current budget miss is local-scope planning **257.8 ms** against 250 ms.
Rename durable saves are 217/213/242 ms and live scoped diff is 170 ms here; retain
the earlier 364 ms first rename, 303 ms plan and 346 ms diff misses rather than
claiming a guaranteed win from this different run. Mutable saves still read
**15,062,208 native bytes** plus **1.8/2.7/4.5 MB media** under lock; the explicit
sealed-authority positive arm does not relabel this different contract. Full
mutable authentication stays until a reviewed authority transition, never a
watch-only shortcut. The migration/acceptance plan above remains the cutover gate.

Focused implementation/fixture work and the single full qualification are
separated in [the compact pinned receipt](validation/restore-authority-native-retained-qualification.json).
No unchanged full run, private-media admission, F.O.F.T. export or pilot was
performed. Review-only source, documentation and tests are published to draft #1;
production defaults, main and target repositories are unchanged. Source-only
exports still intentionally lack full optional analysis diagnostics, and no
runtime-only EQU is treated as a source-byte edge or global pointee.

##### Native evidence operations — supported profile and open compatibility

Test-first `c7a9d067` reaches the genuine normal `behaviour` refusal after actual
legacy authoring, independent native/vasm byte verification and contract review
(**one red / 2.93 s**). `72ce0df7` freezes the probe assertions while the predicate implementation is
still pending. The reproducible integrated probe red is **`57da891d`**, after
the predicate foundation is committed: **one red / 2.96 s**, actual exact current
verification followed by the missing normal probe entry. The earlier uncommitted
integration probe took 3.99 s; it is not presented as a clean commit baseline.
No mocked dispatch, saved snapshot equality or legacy runner result supplies the
native execution positive control.

The shared verification service now accepts an explicit **`native_cpu_v1` raw
current-owner profile**. Existing `MappedExecution` and the generated native
68000 simulator execute authenticated original bytes; probe executes the actual
verified rebuilt payload. Accepted instruction definitions bound executable
fetches. The isolated return stack and register defaults/overrides are modeled
inputs, never captured machine state or globally inferred pointees. Unknown
memory, unaccepted fetches, forbidden effects and bounded timeouts refuse or
remain nonpass. No analyser, emitter, source package or history is an execution
input. Receipts retain predicate/profile/backend/source identity and do not
accept facts, prove machine/DMA/IRQ behavior or all-input equivalence.

A **one-time legacy migration** can preserve an already reviewed function-summary
predicate as a compact current header definition: exact summary/predicate digest,
producer and accepted decision IDs. It requires matching independent original-byte
proof. Neither journals nor their projections remain normal authority. A changed
summary/predicate loses this review; unrelated comments preserve it, and exact
undo restores it. Newly authored current predicates can be evaluated but **cannot
self-grant semantic acceptance**. The existing current review route remains
comment/exact-source-only; a semantic contract-review writer needs a separate
reviewed acceptance contract. Same-size changed input does not inherit the old
review: existing source-bound manual migration first withdraws the old summary.

The normal CLI's nonpass behaviour receipt is printed on stdout with exit 2.
The existing harness incorrectly read stderr for every nonzero exit, losing the
very outcome under test. It now preserves that structured receipt while still
failing the request; argparse/transport failures retain their actual stderr.
The same normal request accepts MCP's optional null manifest/capture fields,
while native CPU execution refuses external manifests/captures. No new command,
interpreter, permanent log, cache or production default is introduced.

| Capability / actual consumer | Disposition and smallest remaining contract |
|---|---|
| `behaviour`: `restoration_verification.run_behaviour`; `behaviour_validation.canonical_contract`; CLI/MCP | **Supported profile:** current raw native CPU predicate and exact migrated review. **Specialist-only (reviewed v26):** preserve Pandora CPU/DMA tools and their real legacy callers, including existing derived manifest, native binding/capture and contract requirements. Current Restore refuses these profiles; no integration or retirement is planned. General semantic-review qualification remains separate. |
| `probe`: `restoration_verification.run_probe`; `copperline_session.compile_scenario` / `resolve_breakpoint_stable_key` | **Supported profile:** native CPU observation of a frozen, exactly verified raw owner. **Not a Copperline substitute.** Legacy machine scenario resolution still calls `build_project_listing_artifact_profile` and direct-payload contract handling. Current mode refuses that fallback. Qualification needs a revision-pinned accepted-source resolver and exact current payload contract before a genuine isolated machine witness; ROM, media/session and hardware bounds remain separate. |
| `history`: `web/restoration.js` history button and paged search; `restoration_mcp.restoration_history`; raw `_history` and disk `disk_set_state.history` | **Needs Richard's compatibility/retirement review.** Consumers expect action IDs, active/superseded interpretation and decision records, not revision hashes. A current revision list or Git log cannot pretend to provide those semantics. Smallest honest compatibility is explicitly labelled read-only **legacy audit** bound to its original checkpoint and owner, optional journals required, never current facts/undo authority. Keep pre-admission legacy behavior until its callers migrate; do not add a permanent current edit log. Current history remains an explicit refusal. |
| `regenerate`: MCP `restoration_regenerate`; `disk_set_state.regenerate_member`; `DiskSet.regenerate/_regenerate_values`, `DiskSet.build/_assemble_members` | **Needs Richard's file-publication/retirement review.** Important distinction: `DiskSet.regenerate` reprojects and **compares** owned source/asset files; it does not itself refresh them. `regenerate_member` stages a source bundle, replays legacy state, recomposes and publishes it; legacy build then materializes that bundle for native/vasm consumers. Current frozen build consumes current emitted files directly. JSON revision export is not proof of refreshed on-disk consumers. Smallest replacement contract must explicitly choose a frozen source-directory publication/verification boundary with exact paths/assets and interruption/stale checks, or retire the old refresh operation only after its MCP/legacy bundle consumers migrate. No alias or exclusion is claimed. |

**All four broader retained groups stay red.** Contract v22 adds the useful native
profile session without changing those coverage verdicts, latency budgets,
mutable work gate, pilot or retirement gates. Disk current evidence, current
semantic review and legacy-specific profiles are not silently qualified from the
raw synthetic fixture. Original disk/ROMs, raw captures and published targets are
not used or changed. The native engine remains the already qualified `3eb3095f…`;
there is no engine relabelling or F.O.F.T. re-admission.

Focused normal entry: **one native-profile family passes, 10.89 s / 79 requests**;
three successful predicate requests and two successful probes have real timing
samples (explicit optional evaluation, not a sub-250 ms browse claim). The final
focused safety set is **52/52, 13.39 s**. It includes accepted-fetch versus merely
known-byte controls and allowed/forbidden actual native stores. Model receipts
record initial registers/SR, source mapping, stack range, return PC and instruction
budget; profile identity includes this actual model and loaded adapter/service
identities. A one-step negative cannot pass merely because D1 already matches.

Fixture/observer repairs remain separate from runtime work: an initial migration
negative expected full admission refusal, but existing source-bound manual replay
correctly withdraws the old summary before admitting new original bytes; the
correct control asserts no inherited acceptance. Registering the shared case also
exposed a test import cycle (0.93 s collection failure), repaired without changing
runtime assertions. No native compile, private-media admission or profiling-only
run occurred. [Focused red/green receipt](validation/restore-current-native-evidence.json).

##### Pinned native-profile qualification and fresh review

Code `131bf1df881a1fc0ae936ddde4f21fbc976d98dc` completed **one full run,
720.80 s**, with clean/pinned source and stable native identity: **47/48**
scenarios and **159/159 compatibility tests, 41.28 s**. Only mutable
`disk_work_scale` fails its work requirement. **All four broader retained effect
groups remain red.** The dispatch checklist sees two new operation routes (116
route rows); that is not 116 complete profile qualifications. The primary
retained-effect verdict still blocks acceptance, correctly.

Current timing misses are rename **288 ms**, live foreground browse **256 ms**,
and local-scope planning **346/266 ms**, all against 250 ms. Prior misses remain.
The native-profile case passes in **10.20 s** and has real successful native
predicate/probe samples. CPU observations, current exact-source/media proof,
semantic acceptance and machine observation remain separate identities. No native
compile or private-media/ROM admission occurred; the previous unchanged 908-test
native result remains bound to the unchanged `3eb3095f…` engine.

Fresh review then found and reproduced one correctness issue on actual normal
requests: `MappedExecution` chose its default disk DLL while the receipt named
the admitted decoder DLL. A different valid ELF with the same code/ABI returned
the expected word, but two actual loaded-image hashes exposed the mismatch.
Test-first **`acd9198b` / one red, 4.10 s** catches the identity failure rather
than accepting equal results. Current evidence now **borrows the existing admitted
library** through the shared mapped executor and independently checks its actual
sealed bytes with existing `SealedNative`. The unrelated simulator image is not
loaded; a changed admitted decoder still refuses after restart. Default mapped
disk execution remains for its real loader callers. No alternate interpreter or
per-route cache is introduced. Mutable project/source authority and full fallback
checks are unchanged; the local image proof does not silently select pin mode.

The reviewed refinement passes **53 focused controls / 16.98 s**, including the
actual normal route, relocated matching image, unused different image, wrong
admitted image, fresh reopen, predicate/observation negatives and exact undo.
The full result above pins the **pre-review** implementation; the refinement has
its separate focused proof, not a claimed newer full run. The renderer, original
bytes, native binary and exported source/asset tree did not change, so no repeated
export/disk gate was commissioned. [Combined scoped receipt](validation/restore-current-native-evidence.json).

| Fresh audit / retirement finding | Disposition and closing proof |
|---|---|
| Current CPU adapter implicitly opened a separately selectable simulator library | **Fixed / removed from the current adapter:** reuse the admitted image and shared executor ownership, verify actual immutable bytes. Real two-image normal-route red and matching/restarted wrong-image controls above. Generic loader default remains because its callers still need it. |
| `restoration_current_evidence.migrate` stores reviewed contracts inline in the immutable header; `_import_current` / `_seal` then include them in root serialization | **Replace before broad admission/semantic authoring.** Code-inspected scale risk, not yet timed: capacity can grow across 192 summaries × up to eight predicates, while this fixture has one review. Move the cold current definitions to the existing component store, not a journal/cache/database. Prove fixed-touch serialization/hash/lock work while unrelated reviewed contracts grow, held-reader preservation, exact reopen/undo and dependency invalidation. Keep old-header read migration until that proof, then retire its writer. |

No legacy capability has been excluded to obtain green. Current semantic contract
review, broader legacy/profile migration, history/regenerate compatibility,
mutable work, timings, this cold-data scale finding and the wider efficiency
review remain open. No private pilot, default/main change, cutover or target
publication is qualified.

### Frozen caller compatibility after 81e9337c (contract v23)

The existing normal-entry harness now also runs
`legacy_publication_consumers`; focused pytest wrappers call the same witness,
not a second client or engine. The raw-history red is frozen at `f4ac83f2` and
file-backed regenerate red at `35b97748`. These scoped contracts deliberately
leave the four broader retained groups red. The previous full result remains
pinned to `131bf1df`; it does not certify this candidate.

| Actual consumer / audit finding | Disposition, evidence and remaining retirement gate |
|---|---|
| `restoration.js` history/paging and `restoration_mcp.restoration_history` need old action/decision records | **Scoped compatibility implemented:** explicit `mode=legacy_audit`, captured once at admission in an immutable cold component. Records expose `audit_action_id`, migration-time state and `reviewable=false`, never current action authority. No ordinary journal reads. Fresh raw/disk reopen, accepted historical decision, revision/view-bound pagination, linked canonical owner versus same-address overlay, current review/rollback refusal and exact annotation inverse are exercised. Existing admissions without the component refuse; there is no hidden recapture. Git owns subsequent edits. The UI requests explicit audit mode and never offers its records for review. Broader history retirement still needs review of legacy users expecting ongoing MAL history. |
| Optional audit accidentally participates in source authentication and hot identity | **Fixed for this component:** its descriptor is constant-size, outside the hot header, emitter DTO identity and input. A 1/256-row fixed-touch witness forbids any archive read during normal source export, comment save and inverse. Corrupt audit refuses its own read and explicit full-snapshot authentication; unrelated source remains usable. Do not generalize this exception to accepted definitions. Existing inline `migrated_behaviour_contract_reviews` risk above remains **open**, not expanded or declared fixed. |
| MCP regenerate and `DiskSet._assemble_members` require actual file-backed sources | **Scoped compatibility implemented:** current `regenerate` requires explicit fresh private `output`; uses the existing renderer/package publisher, stages and reads back a complete source/asset tree, then publishes the directory. It never rewrites the live legacy bundle or facts. Normal `build(source_directory=...)` authenticates the directory and its exact frozen project/owners/package before the existing native/vasm and media re-decode gate consumes those files. The public fixture includes an authored opaque INCBIN, linked view, overlay, data-only owner and opaque media tail. Tests compare exact path sets/bytes, interrupted staging, stale/invalid output, tampered file refusal and a deterministic foreground save during publication. An old directory cannot certify the new revision. This is not an in-place refresh contract or a power-loss durability claim. Legacy refresh callers remain until reviewed migration; old journals are not reopened by this path. |
| Behaviour profiles in `restoration_verification.run_behaviour` | **Partly supported, broader group red.** `native_cpu_v1` remains the qualified raw CPU profile. Actual Pandora CPU caller is `pandora_volume_local_compare.compare`, including original/derived memory/store comparisons and `verify_native_binding`; its absent-artifact branch still invokes legacy analysis. Scratch/renderer DMA callers use `pandora_scratch_behaviour.evaluate/read_capture`, validating real capture, job/window association and original-source binding. They cannot be replaced with native register predicates or invented donor captures. The v26 reviewed decision keeps these adapters specialist-only and intact; accepted-current integration is no longer a planned Restore boundary. Current mode explicitly refuses legacy fallback. |
| Probe profiles in `restoration_verification.run_probe` | **Partly supported, broader group red.** `native_cpu_v1` observes exactly verified raw bytes. Machine scenarios still use `copperline_session.compile_scenario`, `_resolve_breakpoint_stable_key_from_artifact` and call sites that construct legacy listing artifacts. Needed: a revision-pinned accepted-source/context resolver and direct-payload binding, then the actual isolated machine profile. No private runtime replay or machine equivalence was substituted. |

Full mutable input/tool authentication, its under-lock cost, timing outliers,
the native copied-range defect and remaining retirement/efficiency findings
remain open. No private pilot, cutover, default/main or target change is enabled.

Focused probe ordering review: `77af68ca` freezes the real normal-route red
where the scenario changes after a successful receipt was already persisted.
The current native probe now consistently returns that success against the
immutable captured definition bytes and their reported SHA, rather than refusing
after publication. Both success and non-observation receipts explicitly name
`scenario_authority=captured_exact_definition_bytes`. This does not assert
currency of the mutable scenario pathname. The deterministic test compares the
returned and stored result/hash with the captured bytes and the now-different
file; legacy machine compilation behavior is unchanged. This was a static
ordering finding reproduced with the public fixture, not a reported incident.

Focused review also caught an optional-audit migration regression on a fresh,
same-size changed original: a blocked old source projection must not prevent
otherwise supported fresh source admission. That admission now carries **no**
old audit, and both old contract execution and audit read refuse. This preserves
the existing non-inheritance control rather than rebinding old evidence.

Pinned scoped acceptance: clean candidate `7c7efd39`, stable inputs and unchanged
native SHA, both selected cases pass in **25.20 s**. The harness correctly exits
red with **47 required cases not rerun** and no full qualification claim. Parallel
candidate controls: **71/71, 47.83 s**. Pre-freeze component/emitter/publisher and
interface controls: **160/160, 39.58 s**, explicitly before the final small audit
provenance and probe refinements. Fresh caption review found and fixed the audit
page's inherited “current accepted analysis” scope; its normal-route/UI checks
pass **2/2, 6.70 s**. This changes no emitted source or asset bytes; the pinned
file-backed build above is retained without another media gate.

[Compact red/green, scope, timing and process receipt](validation/restore-current-legacy-callers.json).
No native compile or private media/ROM admission was performed. Fixture/observer
repairs cost roughly 25 seconds across six focused invocations; timings include
their useful controls. No full qualification or game export was repeated.
The two timed sets overlapped; these are not matched performance comparisons.
The UI renderer function and actual MCP stdio transport were tested; a full
browser session and power-loss filesystem recovery were not qualified here.

### Actual caller disposition and migration preview (contract v24)

The reviewed current contracts now have **both** replacement effect witnesses
and real pre-admission callers. Legacy requests use `phase=migration_legacy` and
cannot count as replacement dispatch. v24/v20 preserve their predecessors and
change only the two previously placeholder retained groups; there are no new
exclusions. The remaining profiles are not assumed unused because tracked
fixtures do not exercise private owners or captures.

| Group | Supported normal contract / actual caller | Remaining disposition and exact exit |
|---|---|---|
| `history` | UI/MCP frozen audit; raw `_history` and disk `history_member` are actually called before admission, including inactive action state and linked/overlay isolation. Their identities/state/decisions are compared after migration and journal removal. | **Legacy caller is required migration-only.** Keep it for unadmitted saved owners. Richard already chose Git for durable new edit history; do not create another log or ask for that choice again. Retire replay history only after saved-owner migration/parity and caller migration to Git/current undo plus the optional archive. The synthetic current group qualifies; real-project retirement does not. |
| `regenerate` | One frozen emitter produces explicit fresh source directories; existing file-backed native/vasm/media consumers verify the actual files and INCBIN. The real old `regenerate_member` caller is also exercised and must preserve its journal, owned files and exact media. | **Old in-place caller is required migration-only.** Keep it for old bundles. Exit requires saved-owner migration and moving actual in-place file consumers to explicit publication/build with exact tree/media proof. Never silently redirect an old call or put regeneration back on ordinary save. Synthetic current qualification is not a default/cutover decision. |
| `behaviour` | Reviewed raw `native_cpu_v1`, original/model identity, actual execution, fresh reads and negatives. All three named legacy profiles now have a normal-current no-fallback control. | **Reviewed scope (v26):** (B1/B2) keep CPU comparison and DMA capture specialist-only, preserving tools and callers without integration or retirement; (B3) newly authored semantic review remains a Restore requirement with broader scope unqualified. Actual callers are `run_behaviour`, `pandora_volume_local_compare.compare/main`, `pandora_scratch_behaviour.evaluate/read_capture`, and current `_review`/contract admission. Native register predicates cannot replace memory comparison/DMA evidence, and new predicates cannot self-accept. Group stays red. |
| `probe` | Raw verified-payload `native_cpu_v1` and immutable captured-scenario authority. | **User-review decision P1:** recommended: retain machine observation for the eventual original-image workflow and qualify an accepted-current source resolver plus canonical disk owner/payload receipts. Actual caller `run_probe` reaches `copperline_session.compile_scenario` and its artifact-based locator resolver on legacy owners. Alternative wrapper retirement needs explicit review and real caller migration to the specialist runner. Raw CPU proof does not qualify machine/disk scope. Group stays red. |

Executable dispositions live in the existing v24 contract, with source-function
bindings checked against the repository. `migration_preview` in the existing
harness is a **read-only diagnostic**, not another service, authoring path,
acceptance override or default selector. Negative controls show that unrelated
green cases, migration-only dispatch, or an all-green synthetic status cannot
supply missing current proof or user authorization. The original retained
verdict and all work/timing gates still determine fixture acceptance.

The normal-entry two-owner witness verifies explicit admission of one disposable
saved owner leaves the other legacy owner and its revision untouched. Fresh
current reopen/browse uses no journal replay or discovery; repeated admission
refuses without moving HEAD. This evaluates the proposed per-owner migration
route without switching a global default. Actual saved F.O.F.T. migration,
private pilot, full retirement and default authorization remain unqualified.
The mutable authentication guard, latency outliers, native copied-range issue
and cold review-header finding remain visible. No unused legacy adapter was
ported, no production path removed, and the archive remains outside hot work.

Pinned full run at **b5a56387**: clean candidate, stable inputs/native identity,
**47/49 scenarios**, **159/159 compatibility** (38.85 s), **750.12 s** total.
`history` and `regenerate` retained effects pass. Broader `behaviour` and `probe`
stay red. The mutable work failure remains full image authentication under the
writer lock: observed media bytes grow from 1,802,240 to 4,505,600; each measured
semantic save also validates 15,062,208 native-tool bytes under lock. No guard or
budget was weakened. Current misses: durable rename **321/317/351 ms** and one
local-scope plan **353 ms**, against 250 ms. Earlier outliers remain retained.

| Fresh finding / retirement item | Disposition and proof |
|---|---|
| `tests/restore_workflow/publication.frozen_build` ended by requiring regenerate to be unimplemented | **Stale assertion replaced.** Every actual frozen build, file/media comparison, overlap and stale/matching review check passed before that last assertion. The new negative requires the reviewed explicit-output refusal and unchanged owner files/HEAD. This exact existing normal-route witness passes in a separate **8.30 s** run (case 6.89 s). Its working-tree hash/test hash are recorded; production code is unchanged. The pinned full result stays 47/49 and is not relabelled. No second full run was commissioned. |
| Actual Pandora variant inventory | CPU callers admit distinct local and captured warm-start contracts. DMA callers check second-word, second-buffer and H30/S13 original self-replay; they explicitly do **not** claim candidate equivalence. This sharpens the pending decisions without manufacturing profile proof or porting a private fixture. |

[Compact caller/full-run/fixture-correction receipt](validation/restore-caller-dispositions.json).
The full run's outer fixture admission totals 17.83 s, of which recorded explicit
one-time admission is 11.71 s. No native backend compile or private media/ROM
admission occurred. The asset/pointer case made 671 real requests in 109.67 s;
short-lived live requests showed progress, so it was not restarted. Only the
obsolete assertion repair required a focused repeat. This is qualification and
caller evidence, not a performance comparison or a cutover approval.

### Authored bounded review and current-source machine observation

The B3/P1 work approved after `6edce4f9` now has normal-entry witnesses in
contract v25 (`authored_predicate_review`, `machine_probe_raw`,
`machine_probe_disk`). Test-first checkpoints are `78fb471d` and `fe2a86e1`.

* **B3: supported, raw `native_cpu_v1` only.** `review` with
  `review_scope=bounded_predicate`, `action_id=predicate:<contract_id>`, an explicit
  reason, `evaluation_id` and `verification_id` selects one conditional current
  fact. Passing execution alone remains unassessed. Review checks the persisted
  positive result, exact predicate, accepted executable extents, original/backend,
  runner/model and exact build bindings. `defer`/`reject` withdraw acceptance;
  changing the predicate or executable context makes it inapplicable. Unrelated
  comments survive. The fact lives in a cold per-contract component; it is not
  an append log, does not expand the legacy inline archive and is not an emitter
  input. Disk semantic-review scope is not qualified.
* **P1: supported direct-payload subset, raw and canonical disk code owners.**
  `restoration_probe_source.FrozenProbeSource` supplies accepted rows to the
  existing scenario compiler, identity-window checks and Copperline runner,
  without constructing an analyser or replaying history. Disk probes require an
  exact project/owner-bound `verify_member` receipt and its authenticated child
  payload proof. Linked slices, data-only owners, receipt substitution from a
  same-address overlay, stale revisions, data anchors, changed payload bytes and
  noncanonical mappings refuse before runtime. A changed direct-payload contract
  refuses before a success receipt is published. Scenario authority is the exact
  captured definition, rather than its subsequently mutable path.
* The real synthetic case observes D0=7 and then D0=8 in Copperline 1.3.0, plus
  the whole-payload handoff hash. A deterministic gate after actual process entry
  permits a foreground comment save; fresh reopen retains that save, the old
  observation remains explicitly frozen/noncurrent, and its proof cannot certify
  the new revision. Separate private state directories prevent mutable guest
  sharing. ROM/runtime inputs are owner-supplied and never committed.

These are finite-context proofs, not original-media cold boot, all-input CPU
semantics, audible output, IRQ/DMA timing, or a private F.O.F.T. pilot. The Pandora
CPU/DMA callers and wrappers are unchanged pending the existing B1/B2 placement
review. Original-media prefixes, injected-function and loaded-overlay scenarios
remain outside this newly qualified current-source subset. Broader retained
behaviour/probe groups remain unqualified; no retirement or cutover follows.

Audit limits remain visible: accepted-executable extent fingerprinting and the
machine compiler's identity-window adapter currently traverse accepted selection
rows. Neither is claimed as bounded Main-scale latency. The older inline migrated
review header scale risk remains open. Full mutable media/tool authentication,
latency outliers and native copied-range qualification are unchanged. No new
full candidate run was commissioned for these focused profile additions.

### Mutable publication boundary: published readers and final authentication

`a2b27c14` pins a test-first normal-route baseline at `7db87029`: two failing
raw/disk foreground-read witnesses and four passing mutation/interruption
controls. The actual final authentication is gated **inside the exclusive
writer**, after staging but before HEAD replacement. A competing stale save must
refuse and work after explicit refresh; this is not credited as independent
semantic reconciliation. Fixed-touch `disk_work_scale` also remains red.

| Phase / exact owner | Evidence and disposition |
| --- | --- |
| Raw `_source` / `definition_components._authenticate`; disk `ProjectDefinitions.open_owner`, `authenticated_media.recover`; tool `c_backend._require_loaded_native_identity` / `ToolBinding.check` | **Keep exact-byte mutable authentication.** Admitted decoded bytes/tool image and disposable indexes do not certify current mutable aliases. Media recovery guards retain proofs through publication; watches are invalidation hints only. Same-size original mutations and the existing pre-dirtied writable-mmap tool control still refuse before their final checks. |
| `ScopedComponentUpdate.commit` / `ProjectOwnerStore._publish_component_head` | **One shared publication protocol:** raw/disk lexical writes and wider preparation now reach the same scoped atomic publisher. The separate `PreparedUpdate` writer is removed. Wider callers keep conservative full dependency/negative-group checks; comments reconcile only their owned cells. Project owner/input and overlay boundaries remain. Staging is not durable completion. |
| `definition_components._publish` | **Keep durability ordering:** referenced objects, immutable manifest, pending head, final checks, atomic HEAD replacement and directory sync. Interruption leaves the prior complete revision available; orphan staging is not a published revision. Shared locks used for final review/proof currency checks are not removed. |
| `RevisionStore.resolve_head` | **Replace the redundant reader shared lock with an atomic published-HEAD read.** All normal writers already publish complete immutable dependencies before replacing HEAD. A foreground reader can pin the old complete revision while a writer authenticates; reopening later sees the new one. The revision still undergoes schema/object/input/tool validation. Writers still compare HEAD/dependencies under their exclusive lock. No second read route, cached latest head, new authority, timestamp trust or watch shortcut is introduced. The old shared-lock branch is removed. |
| `CurrentDefinitions.add/replace/remove_comment` / `_edit_comment_membership` | **Adapters retained, separate writer removed in the shared-comment slice below.** Real normal Restore, inverse, and JSON-lines callers delegate to the common scoped publisher. `_edit_comment_membership` no longer exists. Consumed/new objects authenticate; untouched corruption remains inherited and full export/validation refuses it. No blanket component authentication or fabricated full-proof credit. |

The narrow reader change fixes real lock convoying, not the mutable work gate.
The same touched field edit with 0/8/32 unrelated owners and growing unrelated
media still authenticates 1,802,240–4,505,600 media bytes plus 15,062,208 native-tool
bytes under the writer lock. Counts before/after agree; the failing
`whole_image_hash_under_writer_lock` assertion stays red. Focused runs overlapped
other tests; their stopwatch differences are **not** an equivalent-work speedup
claim. No bulk work moved to a hidden async prerequisite.

**Authority limit, not a cache miss:** an already writable mmap can change any
byte without useful timestamp/watch invalidation. Reusing a pre-lock digest
cannot provide the existing final content check. Conversely, an external writer
can mutate after that last check and before HEAD replacement: the existing
`test_restore_publication_guard` at-replace write/mmap controls accept the
admitted image and the next ordinary read refuses the changed alias. Mutable
source-path currency is not atomic with project HEAD. The first draft of the new
disk-mutation fixture gated after the media check and exposed precisely this
interval; the corrected control gates the actual media check, not a stronger
invented contract.

The smallest alternatives remain explicit: retain full mutable authentication;
or require all input writers to use an enforceable coordinated publisher; or use
the already opt-in sealed-media/tool revision authority (restart re-authentication
and explicit migration required). Unmanaged pre-existing writable mappings defeat
advisory coordination. Neither latter option silently preserves mutable pathname
currency, so neither is made a default here. A sublinear final mutable-content
proof is not claimed.

A separate matched normal-route sample attributes, rather than waives, the
250 ms issue: durable renames 253/245/262 ms, server dispatch 32–39 ms, background
jobs 57–75 ms (overlapping dispatch/poll), and CLI/handshake/transport remainder
85–110 ms per dispatch/completion request. Local-scope requests were 107–135 ms
here; prior 353 ms remains an outlier, not disproved. The separately instrumented
profile spends ~17 ms in initial tool authentication and ~18 ms in frame checks
for interpret; plan body ~5 ms versus ~25 ms in frame checks. Cumulative profile
costs overlap and are not additive. Repeated CLI completion launches and mutable
validation are visible; no per-command bypass or changed budget is introduced.

The focused receipt records admission/fixture work and prior failures separately.
Pandora specialist wrappers, the native correctness gap, full qualification,
private pilot, default/cutover/main and target publication remain unchanged.

Additional compatibility check: 66/68 focused component/route/media tests pass.
The two failures reproduce unchanged on a detached exact `7db87029` worktree
(4.17 s): `test_current_binding_change_and_unsupported_mutation_do_not_fall_back`
still expected the now-supported code seed to be unimplemented; its stale
assertion is replaced by the actual mandatory-source-evidence refusal, keeping
no-fallback and subsequent source-binding mutation checks (1 pass / 1.56 s).
`test_normal_reference_symbol_pages_and_stale_cursor[False]` still fails in the
legacy raw fixture with **ambiguous canonical source identity** before the
symbol-page assertion. **Open native/fixture qualification finding:** inspect
that identity before assigning a native fix; do not award current-route credit
or conflate it with the separate copied-range defect. No native engine change
or extra full run is made here.

### Persistent client: exact completion token, not a second write path

Test-first `300b5863` pins five genuine normal-entry failures and one existing
positive (16.49 s). Raw single-job MCP completion already worked, but the state
tool omitted `job_id`: with a later independent job, a poll silently returned
that latest job. Disk state also omitted `member_id`, so it could not obtain the
canonical owner's job. This is a thin-adapter correctness gap, not slow native
propagation or a reason for another client/daemon.

**Fixed in the existing `restoration_mcp.create_server.restoration_state`:** expose
optional `job_id`, `member_id`, `media_paths` through the existing shared HTTP
client and state endpoint. Plain state calls keep their old shape. There are
still 18 MCP tools, one writer and one dependency engine. No wait endpoint,
transport flag, cache, mutation retry or source-authority shortcut is added.
The existing client caches its app contract for the session; the working-session
witness checks one handshake instead of a fresh handshake/process per CLI call.

The installed SDK/actual stdio process, real project server and native solver
pass ten focused scenarios (45.45 s): raw and disk independent edits while one
native propagation is gated, actual overlapping dependency refusal, later-head
versus completed-result distinction, fresh source/comment readback, exact
inverse, adapter disconnect/reconnect and server restart. Independent work is
accepted without discarding/replaying the original job; the overlapping job
explicitly fails with discarded work and no hidden retry. Publication
interruption leaves prior HEAD and source intact. Server restart loses job
records, not accepted definitions; an unknown old token refuses, rather than
triggering analysis. All ordinary replay/discovery counters remain zero.
Thirty-four existing transport/interface/adapter controls also pass (14.66 s).
No private game or runtime observation was used.

| Audit finding / path | Disposition and remaining proof |
| --- | --- |
| `restoration_mcp.restoration_state` drops job/owner selectors | **Fixed:** real two-job and same-address-overlay/unknown-job controls, durable result and fresh reopen, not catalog or mocked-dispatch credit. The superseded project-only forwarding statement is removed. |
| Worker usage spawning `tools.restoration` for every completion poll | **Replace for sustained sessions:** use the existing long-lived stdio MCP/HTTP client. **Keep CLI** for one-off scripting, compatibility and its frozen benchmarks; do not substitute MCP samples into CLI gates or add a permanent fast-client branch. |
| `RestorationClient.call` app-contract handshake | **Keep existing session reuse:** one observed handshake through the MCP session versus 10–11 across the matched CLI requests. No new connection/cache implementation. |
| `state(job_id)` opens/authenticates the current-view envelope | **Kept for current evidence; pure completion replaced below:** exact `state_scope="job"` reads the dispatch/publication record only. Default/current state retains all source checks. |

Matched source/field-edit/inverse samples use the same public caller/helper and
accepted type inputs, with real wall time, foreground and durable observations
separate. CLI and MCP use the same 20 ms pending-poll interval; SDK startup and
first state are separately measured. No unconditional wall-time assertion drives
concurrency: the native entry/release events prove useful overlap. First-save
outliers remain in the receipt, and the older 253/245/262 ms rename and 353 ms
local-plan observations are not erased. Mutable locked-byte, native copied-range,
legacy raw-reference ambiguity and remaining qualification gates stay open.

#### Smallest explicit authority decision (not changed here)

The decision is whether work follows **the current byte contents at the original
paths** or **a chosen authenticated content revision**. Existing evidence is in
`restore-mutable-publication.json`, `restore-foreground-media-authority.json` and
`restore-native-image-authority.json`; no unchanged media/runtime run is repeated.

| Choice | User-visible consequences and tested boundary |
| --- | --- |
| Current mutable paths (unchanged default) | Each read/save validates the required original/tool bytes. Same-size corruption before the final check refuses, including the pre-dirtied writable-mmap counterexample. Watching timestamps/events or remembering a pre-lock digest cannot detect all such writes. Mutation after the last check can precede HEAD replacement; the admitted image may publish, and the next read refuses the changed alias. This is not atomic external pathname currency. Full input hashing therefore remains visible under lock. |
| Explicit pinned originals/tool revision | Work continues on the chosen sealed bytes if mutable aliases later change; those path edits do **not** silently become the project's input. Users must see/retain that input identity and explicitly choose a new authority/input revision to change it. On process restart, missing/mismatched originals refuse until matching bytes are supplied; no opaque cache or payload in the checkpoint is portable truth. Tool/engine changes require reviewed re-admission. The existing qualified opt-in transition is disk-project scoped, not a new general raw-source default. |

Pinned authority is not an equivalent faster implementation of mutable-path
currency. An enforceable coordinated publisher is the other option, but advisory
locks cannot control existing unmanaged writable mappings. No authority choice,
default switch, Pandora wrapper placement, target publication, pilot or cutover
is made by this client work.

Clean implementation pin `6933fbfd` passes the same ten cases with the final
20 ms polling/counter witness (48.70 s). Matched persistent foreground samples
are 36–60 ms, durable 114–197 ms; matched CLI durable 280–352 ms. The two matched
SDK starts cost 757/774 ms and are outside ordinary timings. App-contract calls
are 1 per persistent session versus 10 CLI calls. The earlier 491/445 ms CLI
first-save outliers remain in `restore-persistent-session.json`, not filtered.
Across two edits plus their inverses, native tool authentication under lock is
60,248,832 bytes in **both** transports; disk image bytes under lock are
7,208,960 in both. Persistent totals include its first state and extra progress
polls, so total authentication work can be higher even though completion is
sooner. This is a measured transport/workflow gain only; no native-work or full
replacement qualification is claimed.


### Exact job completion and current-source evidence

Test-first `8b5763e1` freezes seven raw/disk failures against `d6fc112d`
(12.63 s): the old poll reconstructs current snapshots, authenticates tool/media,
and mixes historical completion with a current-view envelope. Caller audit finds
`Session.complete` and the persistent MCP completion helper only need their exact
job; readiness, next-action contexts and result-versus-HEAD comparisons really
need current evidence and retain the stronger route.

The existing state operation now takes explicit `state_scope="job"`. Dispatch
captures project/canonical owner, base owner/project revisions and existing input,
tool and decoder identities once from authenticated current definitions. Active
reads copy fixed status scalars only; the sole worker freezes its finished result
once off the registry lock. The existing count/byte-limited disposable registry
retains no current-definition object/native arena. Polls neither reopen inputs
nor resolve current aliases/HEAD. Their envelope and result explicitly deny
current-evidence authority. Unknown/expired/restarted tokens fail rather than
replaying or falling back. Current state, authoring and export are unchanged.

| Audit finding / path | Disposition and closure proof |
| --- | --- |
| `restoration_current_semantics.job` copies mutable pending profiles on each poll | **Replaced:** fixed active snapshot and immutable terminal record shared by current and historical readers. No duplicate completion writer or output cache. |
| Pure completion enters `get_project`/current open, even for damaged HEAD | **Removed from explicit job scope:** early normal dispatcher handles exact process-owned token; no admission, alias lookup or current-source claim. Current/default path remains. |
| Failed/interrupted job is mistaken for proof of no publication | **Fixed contract:** a controlled post-publication acknowledgement loss leaves real changed source while job fails. `publication=unreported` requires fresh current read. Pre-HEAD failure controls still preserve old HEAD. |
| Reuse observer requires positive authentication from protocol/job-only reads | **Repaired with discriminating controls:** explicit request claims and instrumentation coverage; source-free reads must consume zero snapshot/owner/object/media/tool work. Missing/mixed samples fail; save authentication remains mandatory. |
| 32-owner source pool reconstructs DTOs on repeat/changed export | **Open, pre-existing:** reproduced at `d6fc112d`, separate from historical read change. Source-work gate remains red; do not relabel bounded polling as complete resource qualification. |

The red/green and matched normal-route work receipt is
[`restore-job-scope.json`](validation/restore-job-scope.json). No whole qualification,
media rebuild or native compile is required for this Python-only boundary. The
mutable locked-byte, CLI latency, raw-reference ambiguity, copied-range and raw
comment/shared-writer retirement gates remain open. Pandora wrappers, input
authority, defaults and targets are unchanged.


Clean implementation `10979284` passes **91 focused checks in 74.52 s**:
9 scope/interruption, 10 actual MCP session cases, 38 contract/observer and 34
interface/transport/adapter controls. Raw and disk polls take 0.94–3.24 ms here;
0/8/32 unrelated owners and +64 independent routines/+16 types consume **zero**
current snapshot, owner-open, object hash/parse, media or native-tool bytes.
The same observer's current-read positive controls still authenticate. At the
old pin a raw poll reads 30,124,416 native bytes; disk adds 1,802,240 image bytes.
No source or tool validity is inferred from a job record.

Matched actual MCP durable samples are 63/92 ms raw, 113/119 ms disk, versus
CLI 220/222 and 320/207 ms. SDK starts 938/881 ms and first state about 63 ms
remain separate; protocol/HTTP serialization is included in request wall time.
These are public-fixture observations, not real-Main bounded-work qualification.
Across each pair of edits/inverses, tool bytes under lock remain 60,248,832;
disk media bytes under lock remain 7,208,960 in both transports. The 320 ms CLI
sample remains a miss. There is no authority or publication guard change.

The corrected observer's focused 8/32-owner run is **1 pass / 1 fail, 15.83 s**.
Eight owners retain 0 repeat/1 changed DTO reconstruction. Thirty-two reconstruct
35 on both, the same pre-existing failure reproduced at `d6fc112d`; keep the
resource gate red. Two old current-semantics assertions also reproduce at that
pin (obsolete interior-root refusal and a broad-only gate missing the existing
local solver). Neither is silently repaired or credited in this slice.

Iteration accounting is retained in the receipt: no native compile, private
media admission, full qualification or extra disk gate. One exploratory combined
owner/reuse run cost 125.86 s including the 20-export retention fixture; it was
not repeated. Final qualification uses only necessary focused controls. This
checkpoint does not close the remaining acceptance or cutover gates.


### Frozen export capacity cliff (qualified review slice)

Red `51ae7f3f` extends the existing normal export witness with owner-specific
build and byte/entry-pressure eviction counts. Eight owners pass; at 32,
first/repeat/one-owner-changed exports build 35/35/35 native programs. Repeat
has 35 byte-pressure source evictions and **zero entry-pressure evictions**.
Evicted program base ownership is 2,703,728 bytes each; object and plan together
are roughly 54 KiB. This is same-order streaming churn, not an alias/owner reuse
failure. Policy size is 1,350,840 bytes, of which 743,424 is the fixed 192-entry
function-summary table. The artifact embeds a second unused policy via empty
source analysis. No cache size, count limit, work gate or traversal order changes.

| Finding / exact path | Disposition and proof |
| --- | --- |
| `PlatformFileListingArtifact` in `src/platform_file_lib.c` embeds full unused source analysis in source-only programs | **Fixed at `1dffc757`:** optional owned analysis, allocated only by full-analysis constructors. Read consumers use a const empty view where they previously saw zero sections. Destruction and partial construction free the distinct owner exactly once. The policy remains: ordinary allocation planning actually consumes it. |
| `M68kAnalysisPolicy.function_summaries` fixed 192 records | **Fixed at `1dffc757`:** existing inline/overflow policy-storage pattern, four inline summaries and geometric bounded growth. Metadata append, deep copy, invalid capacity/overflow refusal and destruction share the ownership contract. Public summary limit stays 192. Native capacity meter includes owned overflow. No instruction or semantic solver changes. |
| Source-only capacity/held-reader tests rely on oversized empty policies to cross 32 MiB | **Preserve the guard:** keep 12 extra owners and fixed 32 MiB/256-entry limits, add 64 real unused type definitions per code owner to create measured native ownership pressure. Existing exact old/new output, unique ownership, byte-not-entry eviction and post-release assertions remain. |
| `restoration_verification.py:427–446,479–518` creates unique frozen `machine-probe-*` scratch and rebuilt ADF without cleanup | **Open runtime follow-up, source-confirmed only:** trace actual consumers; test repeated, overlapping and failed probe cleanup preserving durable receipts and excluding user/legacy paths. No runtime run, deletion or cleanup implementation in this export pass. |

A broader first scratch-layout attempt was dropped after compiler/caller review:
relocation helpers borrow full artifact views by value. That ownership change
would cross unrelated analysis paths. The smaller candidate keeps those policy
contracts and the single renderer. No source text/package output is cached;
portable definitions and authenticated originals remain authority.


#### Reviewed specialist placement (2026-12-10)

Richard selected **“Keep both in specialist tools.”** Contract v26 freezes v25
and records Pandora original/derived CPU comparison and graphics DMA capture as
`specialist_only`, not pending integration or retirement. Preserve
`pandora_volume_local_compare.compare/main`,
`pandora_scratch_behaviour.evaluate/read_capture` and their existing
`restoration_verification.run_behaviour` legacy callers. No implementation,
wrapper, legacy call or capture semantics is removed. Native register predicates
are not substitutes for those specialist observations. Caller AST checks still
pin all entry points.

Authored semantic review and general Copperline probes are explicit
`required_unqualified` Restore scope: existing bounded raw conditional review
and canonical raw/disk direct-payload machine receipts remain scoped proof.
Broader profiles, original-media boot/overlays, real migration and the private
pilot remain unqualified. Migration preview records the decision without
replacement credit or cutover authorization. Required cases, budgets and
concurrency/verification gates are unchanged; no full replay for this record.


#### Pinned outcome and limits

At source implementation `1dffc757`, normal 0/8/32-owner exports build
**3/11/35** programs on first use, **0/0/0** on repeat and **1/1/1** after changing
Main alone. Each canonical owner has exactly one initial build; same-address
overlay and linked-view isolation remain. Complete path sets and every unchanged
file remain exact; inverse and fresh-process reopen restore the full original
package. Retained bytes after the 32-owner change are **24,778,593**, including
**23,927,532** measured uniquely owned native bytes across 35 programs, under the
unchanged 33,554,432-byte pool limit. Artifact/name base falls from 2,703,728 to
624,760 bytes; policy size falls from 1,350,840 to 622,920. Full byte/tool
validation is preserved. This fixes the measured empty-capacity cliff, not the
need to evict when real retained definitions exceed capacity.

One pinned ownership run passes **94 checks / 71.64 s**, with one pressure
fixture failing *before admission*: its tuple-backed metadata was extended as
a list. Test-only `1e21dc35` converts that private fixture copy to a list; the
unchanged pressure assertions then pass alone in **7.82 s**. No repeated
20-steady-export case or full qualification follows the fixture repair.
Pressure demand is **38,974,868** bytes, with 15 unique idle programs and no
entry-pressure event; real byte eviction retains **30,992,246** bytes, preserves
exact active old output and closes/reclaims its handle after release.

The single sustained run spans 24 distinct saved/exported revisions, with 20
steady export samples: live libc allocation **14,069,296–14,308,256 bytes**, 13
file descriptors throughout and process high-water about **95.5 MB**. Exact held
old output survives emission, revision changes and eviction. Pool reclamation
is asserted before diagnostic GC; RSS/live allocation are not allocator counts.
All **909 native tests** pass, including new summary growth/copy/invalid-capacity/
overflow/destruction coverage. Source-only summary metadata at 4/5/192 and its
193rd-record refusal retain exact source/package parity and actual allocation
planning remains supported without retained full analysis.

The existing normal `retained_frozen_build` case passes in **6.59 s** from clean
`1e21dc35`: actual persisted media, canonical/linked inputs, opaque tail,
independent native/vasm bytes, stale/wrong-scope proof refusal and matching proof
acceptance. A foreground save/state takes 345.5 ms during the gated old-revision
build (573.7 ms overlap). That combined timing is retained, not relabelled as a
250 ms single-operation success. The focused runner correctly stays **red**:
51 other scenarios were not executed. Final contract and false-exact receipt
controls pass **40 / 3.93 s**, with all v25 gates frozen under v26.

Compact measurements, exact commands, engine identities and iteration overhead
are in [`restore-export-capacity.json`](validation/restore-export-capacity.json).
The first broad scratch-layout compile was abandoned (about 2 s); adopted full
and incremental native builds cost about 43/14 s, with one 8 s native test run.
Two allocation-fixture refusals and a missing mandatory summary-effects fixture
were repaired cheaply, without changing production guards. No repeated Main
admission, original-media run or private pilot was performed. New engine identity
requires genuine re-admission; old private subjects were not relabelled.

Mutable publication/authentication and latency, copied-range/retained-operation,
full-stack, real-media migration and cutover gates remain open. The Copperline
scratch-cleanup follow-up is recorded only; no capture, deletion or runtime
probe was used. Defaults, main, target exports and source authority stay intact.


### Shared raw/disk annotation publication and retirement

Test-first `651d8bf8` pins 11 failures at `7820103b`; `5068e0bf` pins wider
preparation's second writer. `1fd7297b` corrects two normal-route fixture
assumptions (explicit binary package; deletion via rollback) and makes untouched
versus consumed corruption explicit. `c22bdfe3` adds authored-order and obsolete
flat-writer controls. The mixed-save control pins six failures before the row
reducer change: bounded/wider raw/disk producers sorted comments and dropped
existing row provenance. These red results are not counted as green by dispatch.

| Actual caller / former path | Disposition and ownership boundary |
| --- | --- |
| CLI/HTTP/MCP `comment.edit` → `restoration_current._save_comment`; normal rollback | `CurrentDefinitions.add/replace/remove_comment` are thin adapters to `definition_comment_edit.edit` → `ScopedComponentUpdate.commit` → existing `_publish`. No new endpoint, writer or replay. Exact comment text/source cell and input/owner bindings are checked; disjoint edits compose and actual overlap refuses. |
| Canonical disk owner and linked-view normal routes | Same reducer/publisher; `ProjectOwnerStore._publish_component_head` atomically moves the existing project root. The linked view is not a second state, and same-address overlay remains untouched. |
| `definition_edit_session` annotation adapter | Same retained component methods, hence the shared publisher. Its former flat transform is not a parallel normal authoring path. |
| `definition_type_scopes._save` and wider `restoration_current_semantics._save` | Existing solver and source planner remain. Both use one pure comment-row reducer, retaining authored order/provenance. Wider preparation now returns `ScopedComponentUpdate` with the existing conservative full/negative group read set. It is not called bounded merely because publication is shared. |
| `PreparedUpdate`, `_edit_comment_membership`, old `replace_comment` implementation | **Removed after caller tests.** No separate exact-parent publisher remains for these current-definition paths. Existing fault stages are forwarded through the shared publisher. |
| `RevisionStore.write` | **Removed:** repository caller scan finds test setup only. Legacy saved inputs are constructed as read fixtures; stale-write proof runs on current components. `open_view`/checkpoint readers and `import_current` remain for real legacy inputs. Migration test deletes the old flat file, reopens current components, saves and restores exactly. |
| `definition_storage_edit` pure prototype transforms | No production caller. Moved to test-only `restore_workflow.legacy_definition_oracle`, preserving independent source/reference controls without shipping a second authoring stack. |

Replacement reads one admitted source boundary and the relevant comment page;
membership add/remove still regroups the comment table because this schema's
global ordinals are authoritative. That cost grows with comment membership and
is not claimed constant. Three-way merge keeps the live authored order rather
than sorting addresses. Generic owner-manifest serialization/successor metadata
still exists and is measured explicitly; scoped object savings do not erase it.
Mutable original and native image authentication stay intact. Extracted comment
code retains its loaded-source guard, including final frame validation.

**Migration reader exit condition:** retain flat immutable/checkpoint readers
and explicit migration/export inputs until existing saved projects and their
real read callers have moved to current components with identity/source parity.
Do not delete required readers based only on the new synthetic tests. No new
flat writes, journal authority or silent engine migration is allowed. Other
legacy audit/regenerate readers keep their own caller-qualified exit conditions.

### User authority decision — current verified scope

This is a decision record, **not a selection or default change**. Raw current
projects remain mutable; the qualified opt-in transition is for the reviewed
current Amiga disk-input path. `sealed_media_v1` pins media only;
`sealed_media_tool_v1` also binds the actual executed sealed native image.
Inspect both authority descriptors: a successful historical job lookup, frozen
reader or raw state request is not an authority transition.

| User consequence | Mutable paths (default) | Explicit pinned media / media+tool |
| --- | --- | --- |
| Files at the original aliases change | Current reads/saves authenticate required original/tool bytes and refuse a mismatch. A historical held view/job is not current evidence. | An active qualified lease continues on the chosen immutable bytes even if aliases change; path edits do not become new game/tool inputs. Media-only pinning still authenticates the mutable tool. |
| Process restart / resource release | Reopen must authenticate matching originals and the compatible native tool; missing/wrong bytes refuse. | Sealed handles and decoded values are disposable, not checkpoint contents. Cold reopen re-authenticates matching originals/tool and reconstructs seals/indexes. Changed aliases that worked during a held lease cannot supply missing old bytes after restart. No hidden payload cache resurrects them. |
| Transfer to another host/directory | Copy the current root and reachable definition/owner objects, preserve identities, provide legal exact originals and compatible schema/tooling, and rebind runtime input paths. | Same requirements; pins store identity descriptors, not binaries/ROMs/media. Kernel sealing, executable/ABI compatibility and exact tool identity must be available. Cross-host transfer is **not qualified by same-host restart**; unsupported sealing fails closed or needs an explicit reviewed mutable transition. |
| Native upgrade, even an allocation-only rebuild | Different native SHA refuses old owner bindings. Reviewed re-admission/migration must bind canonical code **and data-only** owners and their source/type/routine/effect provenance to the new engine. Linked views reuse their owner; no hash relabelling. | Continuing an already owned old sealed image does not upgrade a project. A new tool image needs the same reviewed owner re-admission; combined authority checks all owner decoder identities. There is no qualified automatic engine-upgrade migration. |
| Verification/evidence after a change | Receipts remain bound to their exact prior revision/input/tool. They cannot certify newer definitions. Independent native/vasm/media proof is required for the changed publication subject. | Identical rule. Pinning is not a verification shortcut. Original observations remain scoped to their original identities; any new-source binding/review must use supported migration, not inferred equivalence. |
| Work still paid on ordinary saves | Full mutable bytes plus consumed/written objects, dependency/conflict checks, codec/solver work, immutable staging and durable atomic publication. Bulk checks remain visible under lock. | After qualified cold admission, sealed binding checks replace repeated mutable media/tool reads only for the selected authority. Source code/schema checks, consumed/written object hashes, stale/negative dependencies, necessary native solving, owner metadata, locking and fsync still run. Broad semantic changes can still require broad analysis. |
| Render/export and release | Ordinary save does not render or rebuild. Frozen export uses the existing emitter; independent full exact proof is a separate publication gate. | Same renderer/proof and real capacity limits. Warm parsed/native plans are disposable reuse, not portable truth; cold render may reconstruct a plan. No near-zero whole-export or arbitrary-project budget is implied. |

The mutable guard still cannot promise atomic external pathname currency across
the final check-to-HEAD interval: unmanaged writers can change an alias just
after that check; publication may finish and the next current read refuses.
Pre-existing writable mmap defeats stat/watch-only or cached pre-lock digests.
Pinned authority changes that user promise to a chosen immutable byte revision;
it is not an equivalent faster mutable-path implementation. A coordinated
publisher would need enforceable exclusion of external writers, not advisory
locks. No such publisher or authority change is implemented here.

Source anchors: `restoration_current_disk._open/_set_input_authority`,
`definition_projects.ProjectDefinitions` and `ProjectOwnerStore`,
`sealed_media.SealedImage`, `sealed_native.SealedNative`,
`definition_resources.ToolBinding/OperationFrame`, and the existing receipts
`restore-native-image-authority.json`, `restore-foreground-media-authority.json`
and `restore-mutable-publication.json`. Current raw pinning, cross-host/engine
migration, other input-codec scope and real-media pilot remain unqualified.
Pandora stays specialist-only; the probe scratch lifecycle follow-up remains open.


#### Fresh-review correction: preflight before scope selection

An actual `target.custom_struct.add` plus a 192-byte comment exposed an existing
wider-path gap: scope selection refused early, bypassing the codec check inside
the bounded implementation. The wider result could persist invalid text; a
later render would refuse it. First evidence reached this on disk, while the raw
fixture stopped on optional `target_context`; the documented target fallback
fix was replayed against clean `a74f3854` in an isolated worktree. **Both** then
show refused=false, changed HEAD and one actual wider native preparation
(2 failures / 4.52 s). No game payload or private state was involved.

The existing one-batch native text validation now runs at the public scoped-save
facade **before** selecting a bounded or wider family; the duplicate late check
is removed. No codec or capacity is invented in Python, and valid source output
is unchanged. Positive wide tests use real type addition and observe the shared
prepared publisher, not a forced solver substitute. Invalid text must keep HEAD
and make zero wider native calls. Earlier byte/proof checks remain intact.

#### Shared-save qualification and remaining work

Pinned `a74f3854` passed 102 focused tests in 79.50 s (eight existing fork/thread
warnings); the actual JSON-lines blank-comment lifecycle passed in 1.30 s.
Fresh review found the wider mixed-text preflight defect above. Corrected
`fc0f2549` passed 18 focused tests in 21.02 s, including real raw/disk wider
addition and zero-wider-work invalid text refusal. The selected independent
frozen-build scenario passed in 7.12 s at `a74f3854`, with exact native/vasm/media
and file-backed regeneration controls. That focused runner leaves 51 other
required cases unexecuted/red, and is not full qualification. The later preflight
fix changes refusal ordering, not valid accepted source or the native engine;
the older build receipt retains its original subject identity.

Five matched fixed-touch samples authenticate **766 component bytes** each on the
shared replacement path (two consumed objects, one newly written), versus
32,204→478,115 raw bytes as unrelated code grows in the former writer. Disk
samples with 0/8/32 unrelated owners formerly authenticated 31,902 bytes each.
Shared raw samples took 114/137 ms; disk samples 147/141/163 ms. These are individual
measurements, not general latency qualification. Under-lock object hashing is
1,675 bytes, while the full **14,341,664-byte native image** and disk
**1,802,240-byte media** authentication remain. The frozen-build overlap's combined
foreground save/state sample was 395 ms; that is still a budget miss.

**Finding — selected-owner manifest work (scoped publication closed below; wider paths remain open):** `ScopedComponentUpdate.commit`
copies the group map and `_publish` serializes successor owner metadata.
`tests.restore_workflow.scope.measured_canonical` now records actual canonical
owner-manifest bytes: raw under-lock serialization grows **36,726→237,837** with
64 unrelated code blocks; disk 0/8/32-owner samples remain 36,543. This metric was
absent from the baseline, so it has no comparable prior byte total. Scoped object
authentication is improved; the whole save is **not** bounded in selected-owner
metadata. Closure requires a shared representation/publication change with the
same corruption, stale, interruption, inverse and exact-source controls—not a
comment-specific shortcut. Wider complete authentication and comment membership
regrouping remain explicit separate costs.

[Compact receipt](validation/restore-shared-comment.json) records exact pins,
commands, log digests, samples and fixture/observer repairs. No native compile,
private admission or full-suite run was needed. The independent selected rebuild
and JSON-lines checks used isolated processes; no stopwatch speed comparison is
inferred from their parallel execution. Full mutable authority, remaining timing,
native/retained-operation and real migration gates remain open. The existing
probe scratch lifecycle finding is carried forward unchanged; Pandora specialist
wrappers remain preserved.

#### Indexed owner metadata publication — red contract

At `9dea0dd7`, the normal raw **and** disk fixed-touch replacement control
`test_replacement_publication_does_not_reencode_unrelated_owner_metadata`
fails (2 failures / 14.00 s). It first proves saved reopen, exact rollback and
complete package equality at 0/64 unrelated code blocks, then compares actual
under-lock canonical metadata work. Existing shared-comment concurrency,
referenced corruption, interruption, mutable-input and flat read-migration
controls remain required; metadata shape is not an excuse to bypass them.

Proposed representation: reuse the canonical immutable key index for group
metadata and group chunk descriptors. A small owner root binds those roots;
lookup authenticates the selected paths and leaves. Local publication path-copies
changed definitions only. Full source/export still traverses and authenticates
the complete selected snapshot. This is current state, not a delta chain/cache.
Legacy full manifests remain read-only migration inputs; no ordinary second
writer or authority change. Exact inverse must reproduce the indexed revision.
Measure metadata/index I/O, copies and lock hold separately from elapsed time.

The implemented candidate uses `definition_group_index.MetadataMap` over the
existing compressed `OwnerIndex` for both group headers and chunk descriptors.
The owner root's schema is v2; v1 full manifests are read-only. Ordinary current
saves use the same `ScopedComponentUpdate`/`_publish` and project HEAD. The old
inline writer is refused. Explicit `state migrate_current_definitions` converts
v1 current values with the same authenticated bytes/engine, not journals or
analysis; raw binds one root, disk stages all canonical code/data owners and
moves one project HEAD. Failed/stale migration leaves staged objects unreachable.
The v1 reader remains until real saved-project migration is qualified; synthetic
read/reopen is not that gate. No default or source/tool authority changes.

Indexing also made a formerly in-memory browse scan visible as index I/O. The
first candidate's root was small but index hashing still grew. The gate now
counts **all** immutable metadata/index hashes and actual canonical group/index
serialization. `OwnerIndex.floor` supplies predecessor lookup for disjoint
source spans and nearest scope labels; admission refuses cross-page overlapping
source extents rather than hiding an ambiguous earlier owner. Full traversal is
still explicit for export/wider analysis. `_successor` no longer scans both
whole metadata inventories just to copy its small parsed-page dictionary;
existing bounded request resources own shared parsed values.

The representation is a bounded-work correction, not yet a speed qualification:
path-copying adds durable index writes. Existing mutable authentication and
250 ms misses remain visible. No cache limit increase, cached output, second
writer, prior-revision replay or unverified semantic inference is introduced.


#### Indexed publication qualification (`1ba6829d`)

The pinned subsystem run completed **137 passes / one fixture failure in 197.23 s**
(eight existing fork/thread warnings). Expanding migration to every canonical
code/data owner wrote an identical old read-only fixture twice; it stopped
before the migration assertion. Test-only `5471dc95` checks existing historical
bytes instead of rewriting them. The four affected migration/interruption/direct
checks pass **16.05 s**; the explicit no-request-frame metadata mutation guard
also passes **1.65 s** on that test pin. No production code changed after the
pinned run. This is not a green full replacement suite or real-project migration.

| Fixed touch; unrelated code blocks | Raw 0 / 64 | Disk 0 / 64 |
| --- | --- | --- |
| Prior inline owner-root canonical bytes under lock | 36,726 / 237,837 | 36,543 / 237,651 |
| Indexed owner-root canonical bytes under lock | **2,100 / 2,103** | **2,385 / 2,388** |
| New group-header canonical bytes under lock | 247 / 247 | 247 / 247 |
| Actual index canonical bytes under lock | 11,130 / 11,130 | 14,415 / 14,415 |
| All immutable object hash bytes under lock, including metadata/index | 55,441 / 60,611 | 72,679 / 77,850 |
| New index objects / index file syncs | 17 / 17 at both sizes | 22 / 22 at both sizes |
| Completed request wall time (ms) | 172 / 167 | 215 / 207 |
| Exclusive lock held (ms) | 45 / 46 | 100 / 65 |

Canonical counters count actual serialization work, including sealing, not unique
file lengths. The new group/index serialization fields were not present in the
baseline; they are not reported as old zeroes. All metadata hashing is counted:
search depth adds about 5.17 KiB at 64 blocks, within the fixed key-path bound;
there is no inventory walk hidden behind the root reduction. The small fixture
is **slower than the prior samples**, despite bounded movement at scale. Index
path-copy writes/fsyncs are an explicit remaining fixed cost. These samples do
not waive prior 250 ms/outlier gates or establish arbitrary semantic boundedness.

The selected frozen build passes **9.93 s** at the unchanged production pin:
native/vasm, persisted media and opaque tail exact, linked-owner and stale/wrong
receipt controls, and foreground progress during frozen verification. Its
foreground save/state is **411 ms** with **750 ms** useful overlap—still a miss.
The focused runner remains red with 51 required cases not run. Full mutable
**14,341,664-byte tool** and **1,802,240-byte disk** checks remain under lock.

[Machine-readable receipt](validation/restore-indexed-owner-publication.json)
contains reproduction commands, exact source/test/engine pins, both sample sets,
log digests and iteration accounting. There was one broad subsystem qualification
and one independent selected rebuild, no native compile, private admission or
full-suite loop. Earlier focused checks and observer/fixture repairs are recorded
separately. Native copied-range/retained-operation, full-stack, real migration,
pilot/cutover and latency gates remain open. Ordered headers and membership
regrouping still cost their actual changed/consumed size; wider conservative
analysis is not reclassified as bounded. The probe scratch lifecycle follow-up
and Pandora specialist-only disposition are unchanged.

#### Immutable staging and publication durability (test-first)

At `98d32687` the owner change already groups **directory** barriers via
`durable_objects`; every newly created child file still fsyncs before rename.
Comment payload staging is off-lock. The writer then authenticates live state,
reconciles, writes 17 owner index files under lock, syncs their directory,
persists the owner root, and (disk) writes five project-index files before the
one project HEAD. The previous raw file-sync counter was absent/null; **only
disk 5→22** is a measured historical count regression. This pass does not infer
an old raw zero. Current raw 17/disk 22 are measured.

Six normal-route red cases (41.68 s) pin lock-held file writes/syncs and foreground
staging blockage, plus exact inverse/reopen and true-conflict controls. Two
baseline loss-simulator controls (11.73 s) prove the oracle: omitted child-file
fsync followed by simulated content loss at HEAD makes normal fresh reopen
fail, whereas intact barriers reopen a complete new state after the same
injected crash. This is not only an exception between owners. The test observer
now separately counts all actual immutable writes, file/directory barriers,
index work, total request time and lock hold.

Candidate protocol: reuse the existing immutable constructors/barriers outside
the exclusive lock, persist one staged owner root, then authenticate and compare
the exact observed parent under the existing writer lock before the same HEAD
publisher runs. A changed parent requires bounded container reconciliation and
restaging outside the lock (not a semantic-job rerun); genuine dependency
conflicts refuse. Mutable input/tool checks remain inside the final guard.
No grouped file-sync substitution, second writer or new storage format is planned.

The implementation factors `_persist_manifest` out of the existing `_publish`,
not a second publisher. The shared scoped writer stages owner index/header/root
files before locking. It then checks the same exact parent and dependencies,
reauthenticates original/tool and consumed/new metadata, and calls `_publish`.
Changed parents retry only container merge/staging, with eight attempts and
explicit superseded-stage counts; actual conflicts refuse. Existing directory
and individual file barriers are unchanged. Disk still constructs its five-node
project owner-index path against the latest project root under lock, preserving
other owners. Mutable authority and the final byte guard remain unchanged.

The new `metadata_staged` crash point is after durable owner/root staging but
before any HEAD. Existing actual process-crash tests include it. The loss model
also checks a deliberately omitted child-file sync: no barrier or filesystem
promise is inferred from mere exception recovery. Supported behavior retains
the same successful file fsync, directory fsync and atomic rename assumptions;
no watcher, timestamp, syncfs substitute or unqualified grouped-file flush.

#### Staging qualification and remaining cost

`693a1525` completed the scoped run with **110 passes / three failures in
227.43 s**. One was a real ownership regression: using the held base facade for
staging shared its mutable header with the returned revision. `55428300` detaches
only the small root metadata; immutable group trees remain shared. Two old
observer assertions demanded serialization under lock; they now require measured
total work and cap both total and locked work. The affected checks pass
**27 / 69.35 s**, including exact source/inverse, header mismatch, staging overlap,
reuse, process crashes and simulated child-content loss. No broad run repeated.

| Actual fixed-touch work (64 unrelated code blocks) | Raw before → after | Disk before → after |
| --- | --- | --- |
| New index files under lock | 17 → **0** | 22 → **5** |
| All new object files under lock | 18 → **0** | 23 → **5** |
| All file syncs under lock | 20 → **1** | 26 → **7** |
| Directory syncs under lock | 3 → **1** | 5 → **3** |
| Total new object files | 19 → 19 | 24 → 24 |
| Total file / directory syncs | 21 / 4 → 21 / 4 | 27 / 6 → 27 / 6 |
| Lock held, ms | 48.5 → **18.1** | 62.0 → **30.0** |
| Complete request, ms | 150.5 → 143.1 | 199.9 → 183.6 |

These are matched individual samples, not an overall speedup claim. Earlier
samples were roughly unchanged. Total immutable I/O is **not** reduced; extra
11,377-byte stage authentication remains for a direct-call-safe final check.
The improvement is moving already durable owner work out of contention, proven
by a foreground save completing before a deterministic staging gate releases.
Independent saves show exactly one container restage, no semantic rerun; true
conflicts refuse. Held old export stays exact. Existing-object inverse creates
no new index files and needs no new index-file syncs.

The independent selected frozen build passes **9.26 s** at `693a1525` with exact
native/vasm/persisted media/opaque tail and receipt scope controls. The later
ownership fix changes object sharing, not canonical roots or source/package
bytes; final affected tests verify that and no identical media run was repeated.
Foreground save/state during its frozen-build gate is **425 ms**, with **749 ms**
overlap: still a budget miss. Full runner remains red (51 cases not exercised).
Full mutable tool/media bytes stay under lock; no authority/default switch.

[Receipt](validation/restore-offlock-immutable-staging.json) pins counts, logs,
commands and iteration overhead. Existing native/retained-operation, broader
semantic, migration and latency gates stay open. Additional lifetime finding:
the failed `693a1525` run emitted two shutdown-only `CListingArtifact.close`
TypeErrors at `c_backend.py:2886` / `source_definition_records.py:904`, absent in
the final affected run. Keep native teardown lifetime **open** for a discriminating
owner-release/interpreter-exit test; do not count successful steady-state release
as that proof. Probe scratch cleanup remains pending; Pandora stays specialist-only.

#### Invocation and native teardown ownership — red controls

Actual consumers: current `run_probe` creates a unique `machine-probe-*` under a
legacy question bucket, compiles `scenario.json`, builds `rebuilt.adf` from the
separate authenticated verification payload, then synchronously invokes the
normal owned `CopperlineProcess`. `observe` reads scenario JSON before launch;
the emulator mounts the ADF, and bounded traces write beneath `state_directory`.
Process config/token state belongs to `CopperlineProcess`'s separate temporary
directory, already closed/joined on exit. Completed captures are copied into the
content-addressed receipt outside invocation scratch. The compiled scenario,
ADF and invocation state have no post-return reader on the current normal route.
There is no explicit artifact-export option on that route. Standalone CLI state
folders/checkpoint destinations and legacy probe buckets are caller-owned and
must not be swept. Trace request paths in summaries are historical parameters,
not promised exported files; retention state must be explicit.

The new normal raw/disk tests initially report eight failures in 52.22 s:
six stop **before runtime** because `FrozenProbeSource.binding` feeds indexed
metadata to plain JSON serialization; two genuine compile-error paths reach the
scratch-retention assertion. Do not count those six as live cleanup proof.
Correct the frozen portable binding first, then replay the same real synthetic
payload route for repeated, simultaneous and failed sessions, exact receipt
reopen, process exit and caller-owned/legacy/symlink isolation. ROM remains
owner-supplied; no private game-media run is involved.

After the portable binding correction (`ed59345a`), all eight normal-route
controls reach their intended scratch-retention failure in 49.58 s, including
real repeated/concurrent sessions and a canonical capture-expectation failure.
The observed runtime is the reviewed 1.3.0 pin with the existing legal local ROM
and public synthetic payload only. No original game/media route is used.

The native close failure is independently reproduced with real old/new native
programs retained by active pool leases: clearing the module-global pointer
constructor before releasing the final old lease raises the same TypeError
(0.90 s). This is a deterministic teardown-condition reproduction, not a claimed
repeat of the historical interpreter scheduling. Ownership now retains the
configured destructor callable on the artifact, clears its existing pointer
before calling that destructor, and does not allocate NULL through a module
global during close. Repeat close is idempotent. Other wrappers' similar
`c_void_p()` close patterns remain a separate unqualified audit lead.

Current machine invocation uses `TemporaryDirectory` only for the fresh owned
child. Compiler, ADF build, emulator, freshness and receipt preparation all run
inside that lifetime; receipt publication follows **successful cleanup**. No
legacy parent, verification payload, original/ROM or external state is swept.
The normal route still has no raw-artifact export option; the receipt explicitly
marks transient artifacts unretained, while inline observations stay durable.
Caller-owned standalone CLI exports/checkpoints retain their existing lifetime.

#### Qualified runtime ownership (`e62fa82c`)

Focused pin: **59 passed / 65.14 s**. Strengthened actual handoff and failure-cause
checks: **4 passed / 31.85 s** (six other cases not rerun). Existing normal live
raw/disk acceptance: **2 passed / 14.93 s**, including original scope negatives,
foreground save during the raw emulator session and fresh readback. No broad
suite, native rebuild, private game admission/run or changed source export.

| Resource / boundary | Disposition and proof |
| --- | --- |
| Current invocation scenario, generated ADF and transient state | **Fixed:** owned child lifetime, cleanup before receipt publication. Raw/disk repeat and simultaneous real sessions have distinct paths/processes and no child remains. Real capture mismatch, compiler failure and publication failure also release it. |
| Legacy parents, caller states, original/ROM and verification payload | **Keep borrowed:** not swept. Legacy sentinel and external state/symlink target survive; existing standalone explicit CLI exports/checkpoints remain caller-owned. Normal Restore has no raw-artifact export option. |
| Receipt after cleanup | **Keep durable:** exact content-addressed readback in the same and a fresh interpreter. Captures/source/engine/runtime identities remain, transient artifact retention is explicitly false. |
| `CListingArtifact.close` | **Fixed for reproduced cause:** owns destructor callable and clears existing pointer before destruction; no late global NULL constructor. Real distinct old/new native handles survive active pool retirement and release exactly once. Actual interpreter-exit hook with the deterministic cleared-global condition succeeds without stderr. This does not assert a repeat of historical uncontrolled scheduling. |
| `CListingStream.close`, corpus reducer close patterns | **Open static leads:** same late-global constructor pattern; callers still exist. Do not remove or claim these qualified without their own native lifetime witness. |
| Abrupt process kill / power-loss orphan recovery | **Unqualified:** scoped cleanup covers normal/handled exits, not a startup sweeper or crash recovery. No old directory is deleted to hide this boundary. |

The main lifetime matrix executes 12 real synthetic sessions (two repeats and two
simultaneous sessions, one canonical capture failure and one publication-fault
session per raw/disk owner); compile-failure cases launch none. Normal positive
outcomes verify the whole 512-byte payload handoff and D0 7→8. Failure is checked
at the actual capture-expectation mismatch, rather than accepting any failure.
The runtime is reviewed 1.3.0 with owner-supplied legal ROM, never private game
media or a natural gameplay claim. [Receipt](validation/restore-runtime-resource-ownership.json)
records pins, inputs, scope, commands and fixture/iteration overhead. The runtime
skill now distinguishes current probe scratch from caller-owned CLI retention.
All other required correctness/performance/migration gates and Pandora specialist
dispositions remain unchanged.

#### Core workflow evidence reconciliation and caller composition

Current evidence index: [receipt](validation/restore-caller-session.json), pinned
to v26 and engine `fa8514b6`. Frozen contracts/receipts stay unchanged. A focused
runner marks unexecuted scenarios red; those are not evidence of missing code.
Historical blanket “copied-range defect” wording above is superseded **only** for
the narrow internal-entry transport defect: its unchanged assertion and negative
controls passed at the fix, and the current engine's retained run has 909 native
passes. Broader alias/lifetime questions remain open.

| Boundary | Current disposition / next proof |
| --- | --- |
| Seeds, direct call summaries, absolute storage slots | Current-engine normal-route baseline passes actual add/change/remove effects, clean/reopen/inverse and the declared-role-versus-physical-pointee controls. Not bounded-solver proof. |
| Wider caller-effect edit plus atomic comment | **Fixed:** existing shared publisher composes exact lexical cells; semantic/source groups and absent lookups remain strict. Six raw/disk live-session cases prove actual caller operand propagation, concurrent browse/disjoint comment without retry, same-comment and genuine competing call-effect conflicts, reopen and selective inverse. No second writer/resolver or forced full render. |
| Interior source label | **Fixed safety defect:** stale unsupported-message assertion hid an accepted save whose later emitter refused. Shared intent reducer now refuses instruction-splitting labels before persistence; a real instruction-boundary label still passes clean source, exact bytes, reopen/inverse and the existing normal label lifecycle. Native control re-admission also refused this case; no invented withdrawal proof. |
| Old field-concurrency observer | **Corrected stale instrumentation:** gate both existing native routine and wider reconciliation producers. Unchanged baseline reproduced the missed gate; original durable semantic/annotation assertions remain. |
| Scoped caller diff | Exact changed operand/reference and comment, no whole render/document. **Open:** source 18 has no unique admitted routine boundary, so remains explicitly unassigned. Do not turn its label into a routine proof. |
| Authored review / machine probes | Partial retained scope: raw conditional review; real canonical raw/disk direct-payload Copperline with exact receipts. Disk semantic review, broader profiles, original-media boot/overlays and injection remain unqualified. Keep general requirements; Pandora CPU/DMA remain specialist-only. |
| History/regenerate | Existing frozen audit and file-backed publication caller proofs retained. Legacy readers stay migration-only with their recorded exit conditions; no journal replay in ordinary work. |
| Ordinary work / cutover | Mutable locked authentication, whole-owner wider reconciliation, latency outliers, full-stack review and real-media migration/pilot gates remain. No count implies full coverage. |

The six-module focused regression returned **76 pass / 2 fail in 111.95 s**.
Both failures reproduce on untouched `998fbfd3` (**34.24 s**); they received the
distinct dispositions above, not blanket expected-error changes. The corrected
two cases plus three semantic-compose guard negatives pass **5 / 11.81 s**.
The retained normal label lifecycle separately passes (51 other scenarios not
executed). No full-suite loop or native rebuild. The receipt records fixture/
observer repairs separately from qualification and actual request work/timing.
Wider caller propagation still reconciles all nine accepted fixture instructions;
missing native visit/copy counters remain unavailable. No real-scale speed claim.

#### Admitted caller extent, actual dependency cone, and remaining whole-owner work

[Receipt](validation/restore-admitted-caller.json) extends the same caller case;
it does not grant a new semantic fast lane. The public caller has an explicit
entry-owned nominal input, a direct callee contract and a named storage-cell
read. Independent conditional routines read separate WORD cells. Adding 32 such
routine/storage pairs leaves the changed operation fixed. No global pointee,
runtime execution, audible output or shared-storage lifetime is asserted.

The existing native routine solver now admits **control-only** extents through
one admission wrapper. It checks accepted instruction geometry, outgoing edges,
fallthrough, declared call contracts and known/absent interior entries. The
proposal boundary is not itself evidence. A point register seed is not admitted
as a complete caller entry. The scalar semantic editor explicitly refuses this
record kind. Beyond the exact header-bound raw load view, runtime/copied/
observed mappings remain unsupported here.

Normal `query source_diff` now identifies caller **[0,24)** and returns its actual
accepted names in `routine_details`, separately before/after. Both generated
runtime names and explicit storage names are preserved; names never establish
ownership. The actual changed operand and observed dependency consumer are at
**18**. Complete source selections, symbolic operands/references and nonempty
observed address inputs agree with clean analysis, with no unrelated branch or
storage changes. Removing the call contract or introducing an interior entry or
callable contract withdraws the proof and role claims; a later note remains
unassigned despite its surviving label. Changed unsupported states also receive
the existing clean-source/reopen comparison, not merely a check after undo.

| Audit boundary | Disposition and measured limit |
| --- | --- |
| Control extent vs semantic ownership | **Implemented distinction:** source geometry and explicit call contracts use the existing decoder/solver. `semantic_closed=false` prevents this proof from authorizing an arbitrary call/shared-memory edit. Missing/moved definitions refuse portable reuse. Git retains old proof history; current withdrawn records do not retain a stale positive proof. |
| Atomic source result / independent foreground work | **Qualified public scope:** actual ABI-result replacement plus note, foreground conditional-branch browse/comment during native propagation, no original-job discard/retry; genuine call-effect/comment conflict controls retained. Fresh source, exact selective inverse and independent native/vasm rebuild remain off the save/diff path. |
| Extent reuse at 0/32 extra pairs | Seven native solver nodes/visits and seven packed definitions in both cases; one native revalidation, 1/33 unchanged records reused. **Not constant total work:** 2/34 records checked, explicit Python source copies 58/442 bytes. C allocation/copy totals and failed-constructor work are unmeasured. |
| Wider semantic save | **Keep conservative async fallback, still open:** 13/141 accepted instructions and 82/882 materialized definition rows. The coherent run measured baseline materialization about 56/293 ms versus native construction about 8/31 ms. Do not label the extra seven-node extent check the whole edit. A dependency/source-ownership proof is still needed for local call-result retraction and declaration updates. |
| Scoped diff total work | **Open:** no whole document, source DTO or render, but metadata authentication grows roughly 239/566 kB at fixed changed cone; final samples are about 197/325 ms, retaining the 250 ms miss. `compare` scans routine descriptors and component keys; `_changed_rows` scans chunk entries. A future immutable-index delta/interval lookup must preserve overlap ambiguity and measure all metadata work. No cache/threshold change here. |
| Existing differently identified call summary | **Open interface/ambiguity contract:** adding another ID at the same entry did not replace the admitted summary or produce the intended operand. The real fixture uses an explicit atomic remove/add. Do not count that as implicit-upsert or duplicate-contract qualification. |
| Test callbacks after shared-writer retirement | **Corrected:** two old race hooks recursively intercepted their own foreground annotation on untouched `03b67d51`. Gate only the original semantic publisher; preserve the real conflicting definition, annotation, fresh reopen and no-retry assertions. |

The initial frozen fixture red is explicitly superseded: it did not establish
the intended operand change. Corrected old-route/current-engine controls assert
that effect before grading attribution. The receipt preserves every disposition,
including canonical-load-view, portable-guard and storage-name observer repairs,
compile/setup cost and focused qualification. No 52-scenario/full compatibility
loop, private F.O.F.T. admission, emulator replay, authority/default switch or
target publication. Mutable authentication, broader effect/alias ownership,
retained operations, migration, latency and cutover gates remain red; Pandora
specialist callers are unchanged.

Final normal caller family: **12/12, 78.77 s** on the final source pin, including
the original six raw/disk conflict cases. The coherent preceding focused set
passed **37/37, 111.77 s**; named output and withdrawal refinements then used
their focused cases, not another full workflow loop. **909/909 native tests**
pass on engine `afbe0e92`. This engine change requires real re-admission; no
private saved state was relabelled. The last unsupported-state clean oracle
passes **3/3, 19.43 s**. Optional negative diagnostic completeness stays
unclaimed; positive changed-cone observations are mandatory and exact.

#### Call/storage edit frontier and paired immutable row deltas

The next audit separates *control extent* from the missing semantic frontier.
The normal caller test now varies unrelated code and declared storage separately,
with one fixed caller/callee/cell edit. Extra branch routines read one shared
unrelated WORD; storage-only rows add no code roots/readers. Its clean oracle
still checks complete accepted source, exact inverse and nonempty observed
address dependencies. A second normal session replaces identity with clobber,
removes the contract, then removes the named storage declaration, comparing each
saved state after reopen with clean analysis. Removing an authored summary need
not erase a result independently inferred from the actual direct callee; the
oracle, not a guessed absence assertion, decides this.

| Existing boundary (code path) | Finding / disposition |
| --- | --- |
| `restoration_current_semantics._save` → `definition_type_scopes._save` | Only closed scalar type/nominal edits use the scoped writer. Call/storage commands explicitly fall back, then `current.document()` materializes the owner and `definition_checkpoint.reconcile_artifact` constructs the accepted CFG. **Still open; no local-save speed claim.** |
| `m68k_analysis_render_lookup_solve_source_region` | Call dependencies record target and configured contract identity; control admission validates input/effect contracts. This is not a transitive call-effect or cell/alias dependency graph. Unknown memory/escape components remain unknown. Preserve control-only ownership. |
| `typed_flow_process_node` / `M68kRoutineDependency` | `MEMORY_ACCESS` records operand site/width, explicitly **not a complete cell/alias read set**. Observed address inputs and type hits/misses do not establish the set of shared-memory writers, absent cell lookups or unknown escapes. Do not use the seven-node extent proof to authorize retraction across these domains. |
| `typed_region_recompute` | First scans all retained graph nodes for source reads/misses and seeds, expands connected predecessor/successor/call/loop dependencies, then refuses unclosed calls, writes and shared storage/summary/source domains. Retained packets require the wider prepared CFG; they do not provide a portable cold scoped-save boundary. Keep this diagnostic/fallback instead of bypassing its guards. |
| `m68k_render_routine_source_definitions` | The source projection refuses calls and unowned memory, and requires complete field ownership. Simply enabling calls would miss withdrawal/ownership of dependent expressions, declarations, source selections and exported results. |
| `definition_call_boundaries.Boundaries` | Review oracle transport binds whole semantic policy/facts/source subject; it is not the ordinary revision store nor a scoped publication read set. `require_closed` refuses unknown effects. Do not introduce it as a second writer or make whole admission a per-edit prerequisite. |

The smallest safe *semantic* cut is an extension of the existing converged
transfer/recorder and source planner: per-routine input and exported-result
identities, exact call-summary reads including absence, physical shared-cell
reads/writes and alias/unknown-domain dependencies, plus ownership of all emitted
source decisions. Index those positive and negative dependencies in the current
revision store. On replacement/removal, withdraw the old owned decisions,
re-solve affected routines from complete inputs, and propagate only changed
exports; preserve unknown domains or take the wider async path when closure
cannot be demonstrated. This is a core dependency-contract change, not safe
reuse of the present control record. No new semantic lane was added here.

Separately, `OwnerIndex.changed_keys` now compares authenticated immutable tries
and skips equal subtrees. Virtual branches align compressed runs across split/
merge; additions and removals enumerate only actual differing subtrees. The
same operation serves owner-group and chunk metadata in `source_diff`; it does
not cache outputs or change saved authority/encoding. Historical index formats
remain explicit full-iteration migration readers. Tests reject mapping-wide
iteration for a changed source row and preserve changed-path corruption refusal.
Unchanged subtrees are not consumed, so this is not full snapshot verification.
Routine attribution still enumerates boundary descriptors and changed group
metadata can still contain whole `order` vectors: **total diff work remains an
open gate**, separately from the eliminated chunk/key scans. No interval index,
new authority, native engine or emitter was introduced.

[Frontier/index receipt](validation/restore-caller-frontier-index.json) pins the
source hashes, unchanged native engine, commands and repair costs. Independent
axes on the revised fixture give:

| Extra code routines / storage WORDs | Materialized rows | Accepted CFG instructions | Replanned selections |
| --- | ---: | ---: | ---: |
| 0 / 0 | 82 | 13 | 17 |
| 32 / 0 | 818 | 141 | 145 |
| 0 / 32 | 146 | 13 | 49 |

These remain actual whole-owner saves, not scoped successes. Final diff metadata
authentication is **217,786 / 297,888 / 217,792 bytes**, with **28,712,688 mutable
native-tool authentication bytes** per normal query. The paired-index witness
opens **20 nodes at both 0 and 128 unrelated keys**, with no unrelated leaf opened;
it rejects a map-wide scan in the source-row route. That is a structural subset
win, not a total request timing claim: final diff samples are **284 / 188 / 183
ms**, keeping the first 250 ms miss visible. The earlier coherent run's samples
are retained separately, not used as a matched speed benchmark.

Qualification: **48/48, 158.46 s**, existing caller/index/mixed/live-session
families, then **7/7, 26.38 s** for the final duplicate-delta removal and measured
index/source-row controls. No full v26 loop or native compile; the unchanged
engine's existing proof remains separate. Test-first index red: **3 failures,
1.60 s** (operation absent); focused green **3/2.04 s**, then integration
**4/2.58 s**. Fixture/observer repair cost **33.49 + 8.46 s** is explicitly not
implementation progress: reducer-generated assertion identity and invalid
assumption about inferred callee preservation. The wider async save, complete
cell/alias/exported-result boundary, routine interval attribution, mutable
publication authentication and overall latency gates remain open. No private
admission, target publication, authority/default switch, merge or cutover.

#### Observed storage identities and selected call effects (no fast save)

[Focused receipt](validation/restore-storage-effect-observations.json) extends
the same normal caller/storage witness, not the save implementation. Two new
optional dependency rows reuse the existing source-capture callback/index:
`STORAGE_ACCESS` (12) and `CALL_EFFECT` (13), with explicitly structured
`semantic_inputs_json`. All carry `complete_for_retraction=false`.

* `typed_storage_key_for_lookup_memory_operand` and
  `typed_value_for_memory_read_operand` resolve the ordinary cell/read identity,
  hits/misses and useful stored interpretation. `typed_storage_write_footprint`
  supplies the same normalized 24-bit physical spans used by
  `typed_state_apply_write_footprint`; nominal structure roles do not assert
  physical disjointness. The observer calls these existing functions on
  converged inputs, without promoting a miss or a global type summary to a
  concrete reaching pointer.
* `typed_flow_process_node_impl` selects the configured, inferred or generated
  contract; the new observer runs at the actual ordinary transfer boundary,
  after selection. It records target/contract identity, native register/memory/
  escape states, result/effect counts and invalidity. It does not re-resolve the
  call. Native recording can visit it more than once; the clean comparator
  preserves multiplicity. This is not an immutable call-input/output summary.
* The public storage writer at source **58** writes physical bus cell
  **[$102A,$102E)**. The load at **62** resolves that same cell and reports
  producer **58**, with a named field at **66**. The unproved A4 write at **70**
  records `unknown_alias`, no fabricated span, and an all-potentially-aliased-cell
  dependency. Load **72** retains the same physical identity but misses after
  the write; source **76** stays numeric. Clean source and the new observations
  agree after fresh reopen. No cross-routine reaching lifetime is inferred.
* The normal four-step contract transaction is identity replacement, clobber
  replacement, removal, then clobber addition. Each changes the controlled
  expression/selection at source **18** only; accepted opcode facts remain
  unchanged. Removal selects the genuinely inferred callee contract rather
  than interpreting absence as an empty effect. Three separate code/storage
  scale points (0/8, 32/0, 0/32) compare each saved state against full clean
  analysis, including the new rows, and undo exactly. Whole-owner materialized
  rows remain **98/818/146**: this is not scoped semantic work.

**Precise remaining decision/implementation boundary:** source selections and
expressions identify their output *site*, but not every producer/input that
justified them. The controlled intervention demonstrates a delta; it cannot
serve as a general causal ownership ledger. Missing pieces are an epoch-bound
physical cell/alias/escape dependency set (including absence and implicit/unknown
memory), full selected-call input/export provenance, and a native source-plan
ownership interface that can withdraw expressions, declarations and selections
without dropping independently justified outputs. Use the existing recorder,
solver and revision store to represent those products; keep wider asynchronous
reconciliation until the contract closes. No inferred authority, second
analyzer, persisted native arena or cache was added.

Test-first red **2/7.04 s**; first focused green **5/45.84 s**, then the widened
lifecycle/alias proof **4/76.96 s**. One required native build (log span ~24.5 s),
no repeated compile or broad qualification loop. Existing call-boundary controls
are **13 pass / 1 red, 2.72 s**: the unchanged
`test_typed_identity_results_keep_origin_and_aliases` still expects an exact-parent
refusal for a disjoint old-base annotation now composed by the shared writer.
The writer was not modified here; the assertion remains red, not weakened or
counted as qualified. Review its retirement/migration contract separately.
Engine identity changed for observation ABI; all focused clean controls were
fresh on that exact engine. Older private/native receipts were not relabelled.
Input authority, mutable authentication, full-work/latency, remaining retained
operations and cutover gates remain open; no private/target/default/main changes.

Fresh integration review also closes a directly introduced lifetime hazard:
`definition_type_scopes._diagnostic_withdrawal` and independent owner composition
must treat kinds **11/12/13** as optional model snapshots together. A nominal
routine-input edit now withdraws changed-site observations and preserves exact
unrelated observations; composed source without converged input recomputation
withdraws the snapshots. The former kind-11-only guard fails the corrected
normal-writer witness (**1/2.14 s**); the complete mixed family then passes
**8/12.70 s**. The first observer mistakenly demanded withdrawal on scalar field
rename, where unchanged inputs are intentionally preserved (**2.06 + 10.97 s**,
including seven passing controls). That observer repair is recorded separately,
not presented as a semantic fix. No extra native compilation or whole analysis
round was needed for the withdrawal correction. Existing comments and source
results remain separate from optional diagnostics; absence means unavailable,
not a negative memory fact.

#### Shared-output retraction: concrete lost-support counterexample

[Receipt](validation/restore-shared-output-support.json) pins a real native
fixed-point/source trace on the public caller/storage fixture, separately scaled
by unrelated code and storage. At the base point the branch stores are **64/72**,
the explicit memory gate calls at **76** (callee **90**), the cell loads at **80**,
and its derived `Pair_second` access/operand/selection is **84**. Both branches
write the same canonical bus cell **[$102A,$102E)**. The native derived access has
`type_provenance_kind=unknown` and
`record_projection_input.provenance_conflicted=1`, while its type remains `Pair`
and its emitted expression remains legitimately symbolic. The receipt links
this native fact, persisted kind-11 type result, kind-12 cell observation, source
selection/expression objects and exact immutable revision. Native analysis JSON
is an oracle/derived report, not additional portable truth.

The concrete loss occurs in `typed_provenance_merge`: equal-rank differing
origins/transfer chains are cleared and marked conflicted; differing ranks can
select one hint without retaining the other support. The existing eight-transfer
limit also truncates hints. These fields were engineered for advisory value
origins, **not sufficient justification sets**. The ordinary fixed point can
therefore retain a correct joined type after losing the support needed to
retract it. Source coordinates or one chosen producer cannot recover that set.

The existing optional cell observation now preserves the actual merge/truncation
flags, origin coordinate and transfer count, explicitly with
`single_producer=null` and `support_complete=false`. No transfer history, native
arena, forensic log, guessed owner, cache or second solver is persisted. Misses
record null provenance. This is a refusal witness, **not a completed retraction
contract or a newly enabled fast path**. Only one C translation unit was rebuilt.

The normal-entry counterfactuals are discriminating: removing **either**
predecessor's type input leaves the other but withdraws the shared must-result;
re-adding via exact undo restores it. Replacing one input with incompatible
`Other`, or replacing the gate's explicit no-escape contract with unknown escape,
withdraws both the derived fact and emitted operand. Clean analysis and the saved
source/model rows agree after every state, with fresh reopen and exact inverse.
A guessed single owner or “one producer remains” reference count is unsound here:
the branch join needs *all* predecessor obligations, unlike independently
sufficient justifications. The current semantic boundary refuses; edits retain
whole-owner asynchronous reconciliation.

**Earlier proposal (superseded by the region-first decision below):** extend the same solver's value/support product at
transfer/join/call/loop boundaries, retaining predecessor AND obligations and
independent alternatives where justified, positive/absent queries and canonical
cell/alias/escape kill epochs. Bind emitted decisions to those stable,
revision-owned support identities and independently shared output ownership.
Do not reinterpret the existing ranked hint or output-site index as that model.
No complete support graph can be reconstructed soundly from the erased packet
in this counterexample; renderer labeling or a global cache cannot close it.

Measured initial storage observations: **9 rows / 2,680 JSON bytes** at the base,
**41 / 10,743** with 32 unrelated code routines, **9 / 2,684** with 32 unrelated
storage WORDs. The provenance-field increment is **1,077 / 501 bytes** at the two
scaled points; base increment was not separately captured. This measures
optional current snapshot payload, not allocation counts or bounded-save work.
Lexical saves do not invoke this native observer; existing scoped composition
continues withdrawing unrecomputed observations. No mandatory forensic history
was added to saves.

The formerly red exact-parent compatibility expectation is now replaced by the
actual shared-writer contract: disjoint old-base comments both survive a reopened
store; a true same-address conflicting write refuses without changing HEAD or
losing either comment; selective removals restore the exact original revision.
All pointer-origin, alias, subject and stale-definition checks remain. This is a
test correction proved by the real writer, not weakened conflict detection or
new production behavior.

Test-first intended red **1/4.30 s** (lost provenance omitted); base sequence
**1/27.88 s**, then both scaled sequences plus all 14 call-boundary compatibility
controls and scoped observation withdrawal **17/85.72 s** on engine `d10fb6ab`.
One measured compile/link **16.61 s**; no header/prose rebuild or broad/native
qualification loop. Observer/authoring repairs **2.83/2.81/4.87 s** (coordinate-less
expression rows, ordered metadata buckets, actual register assertion IDs) are
separate from progress. Full-work, latency, complete retraction, native/v26,
real-media and cutover gates remain unqualified/red. No private admission,
authority/default, main, target, Pandora or merge changes.

#### Prefer region replacement; first missing boundary is exported semantics

**Decision:** prefer re-evaluating the complete affected routine/region or
cross-region SCC over adding general per-value support bookkeeping now. The
existing native fixed point already resolves internal joins/loops from complete
entry inputs. Replacing all owned outputs avoids using erased advisory origins
for retraction. It is not enough to replace rows inside a control extent: effects
and inferred source interpretations can leave it. No fast route is certified.

| Design | What it buys | Required boundary / cost |
| --- | --- | --- |
| Whole region/SCC | Reuses the current transfer/fixed point; no need to retain every internal proof edge or distinguish internal value supports after the solve. | Complete entry/import identities, output bundle, exported semantic contributions and shared-output ownership. May redo a large routine/SCC; measure that before refining it. |
| Per-value support | Could eventually reduce work inside a genuinely large affected SCC. | New support semantics across every transfer, AND join, alternative, loop and kill, plus support storage/index/allocation traffic. Does not remove the external-domain/ownership problem. Defer until measured region work justifies it. |

[Executable boundary receipt](validation/restore-region-boundary-choice.json)
extends the existing shared fixture with an actual backedge and independent
outside reader. At the base point the candidate is **[58,96)**, with its call
contract at **96** and outside reader at **98**, field use **102**. The separate
proved helper at **24** still uses `Pair_second`. The native analysis converges;
its complete source/model outcomes match the saved revision after each change
and fresh reopen. No new analyzer, compiler pass, optional observation format or
production path was added.

Changing one region input to incompatible `Other` withdraws its field at **84**
**and the independent reader's field at 102**. The outside load changes from a
hit on the cross-program stored-type interpretation to a miss. An executable
negative oracle replaces every candidate-region source unit, but deliberately
retains outside units: it leaves the old operand at 102 and differs from clean
analysis. Merely keeping the internal loop/call inside the candidate is unsafe.
Conversely `Pair_second` at 24 and its authored type declaration survive; a
routine must not claim the global symbol just because it used that spelling.
Unknown escape removes the local must-value while the separate source-typing
reader remains symbolic in this full-engine context. That is not a runtime
lifetime claim or permission to treat unknown escapes as empty; the route widens.
Both supported and absent cell outcomes are compared, not inferred from an
omitted diagnostics field. Exact inverse restores the original revision/source.

The existing code explains the seam:

* `m68k_analysis_render_lookup_solve_source_region` recomputes internal CFG/loop
  state and withdraws old local observations; its entry provider uses explicit
  complete/unknown domains. `EXIT_REGISTER` exposes only a limited register
  type/origin result at declared control exits. It does **not** return a complete
  region storage/call/return-effect contribution bundle or all emitted outputs.
* `render_lookup_record_typed_storage_store` and `typed_storage_merge_value`
  accumulate shared stored-type interpretations in `typed_storage_slots`;
  `typed_value_for_memory_read_operand` can consume those from another routine.
  The current merged slot is not a replaceable per-region contribution set.
  `lookup_inferred_direct_function_summary` is another external semantic input.
  A changed summary must schedule its actual readers, including previous misses.
* `routine_source_definitions` is a scalar source projection, not general region
  planning: it rejects calls/shared stores and several forms and verifies old
  field ownership. Removing these refusals would not create the missing exports.
* `definition_expression_ownership.Ownership` identifies disjoint operand cells,
  not every shared semantic fact. `ScopedComponentUpdate` is the existing atomic
  publication mechanism. Neither should be replaced by a parallel database or
  writer. Type-owned declarations remain with their authoritative type; derived
  global facts need contributions, distinct from local operand-site ownership.

**Smallest next implementation cut:** extend the existing routine/region native
interface to accept authenticated boundary definitions and return **one complete
region result**: owned source decisions, positive/negative import dependencies,
return/export signatures, and per-region storage/inferred-call contributions
captured *before* global merging. Recompute from fresh inputs, never the old
region's derived outputs. Replace its contribution in the existing indexed
current store; rejoin the remaining contributors and propagate only changed
summary signatures. A cross-region dependency cycle must be re-solved as an SCC,
excluding its old contributions until the new fixed point converges. A complete
unknown domain is explicit input, not a guessed killed predecessor; an unclosed
alias/escape/control boundary uses the current wider async path.

The writer then needs only a revision-bound output bundle and exact import read
set (including absent lookups), preserving concurrent unrelated changes through
its existing atomic protocol. Use source-site claims for local expressions and
selections; keep authored declarations under their current definition owner.
Derived shared outputs require region-level contributions, **not a general
per-value proof graph**. Use portable accepted boundary definitions, not native
packets, journal replay, a second authoring stack or a hidden cold full solve.
The existing interface does not yet encode these products, so this checkpoint
pins the missing state rather than reporting a successful scoped save.

Focused base **1/12.46 s**, two independent scale cases plus existing expression
ownership controls **7/36.66 s**; zero native builds, no full-suite replay. The
fixture's unchanged default source/metadata/coordinates/contracts were compared
to `0f3a6f49` at all three scale points without native admission. Actual wider
saves still materialize **171/907/235** rows and **28/156/28** accepted instructions
for base / extra code / extra storage; no bounded-work, latency or cache win is
claimed. Internal region work is not separately instrumented. Keep all existing
budgets and red gates, broad async fallback and independent publication proof;
no authority/default, private, main, target, Pandora, merge or pilot changes.

#### Bounded region qualification is now executable red; representation blockers

[Receipt](validation/restore-region-bounded-red.json) strengthens the *same normal
Restore* loop/external-reader test. It first completes the semantic save, clean
source/model oracle, external-reader propagation, exact reopen/inverse and a
real disjoint helper comment accepted before a deterministic propagation gate
is released. The original job is not discarded or retried. Only after all of
those controls does it require **zero whole-document materializations** and
measured affected/unrelated region-node, definition-row and allocation-byte
counters; unrelated work must be zero. Missing counters cannot become zeros.
This is intentionally **red**, not a newly passing scope claim. All three scale
points reach the intended assertion, with one observed document call and
whole-owner work still present. The broader async route is unchanged.

The implementation boundary is more concrete than a missing wrapper. No safe
source-changing route was kept, because the current ABI/representation cannot
carry the required products without changing their meaning:

| Required product | Exact current obstacle | Necessary shared implementation |
| --- | --- | --- |
| Type-only imported storage interpretation | `M68kRoutineCellInput` requires a mapped target; `typed_flow_provided_entry` sets both pointer-value and pointer-target-known bits. It also sets all memory-write barriers for unknown entry memory. The external reader's inferred type has **no proved pointer target**. Supplying zero means a concrete mapped target, not absence; replacing it with a register seed is not equivalent. | An explicit source-type-summary import domain, separate from observed concrete entry cells/RAM must-values, including absent/unknown and the correct source/RAM kill and join epochs. Do not fabricate a target or clear unknown-memory barriers to make it work. |
| One replaceable contribution per region | `render_lookup_conflict_typed_storage_slot` does nothing if no slot exists; `render_lookup_add_typed_storage_slot` later creates a known slot. A region's already-merged table loses unknown write presence, so empty is not a no-write contribution. | Collect the region's semantic contribution **before** the global merge, retaining write presence/unknown/conflict as well as useful values. Replace its old contribution and rejoin; don't join merged slot tables or reuse old results as new inputs. |
| Bounded native working memory | `solve_source_region` still allocates a `section->size+1` mask. `typed_flow_build_nodes` allocates and initializes an offset map over the full `render_section_extent`; decode absence caching can allocate `section->size` too. A small selected node count is not bounded allocation. | A source-coordinate-preserving bounded/sparse region working view in the existing decoder/solver. Keep stable global identities and external-call/cell addresses while allocating only touched region/index storage. Re-basing bytes without adapting those identities is unsafe. |
| Complete source/output publication | The existing scalar source API rejects calls/stores and returns a restricted projection; control extents don't own exported summaries. The current component publisher is useful but cannot manufacture those products. | Return a complete owned region output bundle plus import read set and summary contribution, then stage/publish those indexed components atomically and schedule changed-summary readers/SCCs. Keep authored/shared type declarations with their existing owner. |

A focused native test calls the **actual exported reducer** in the unchanged
engine (not a Python join model): unknown-only yields **zero slots**;
unknown-then-known is **not conflicted**, while known-then-unknown **is
conflicted**. Its one tiny test consumer is compiled and linked against the
existing library; the engine is not rebuilt. This shows why the present table
is not a composable region summary. The full engine's repeated fixed point can
observe the later conflict; a one-shot join of per-region merged tables cannot
recover the erased write.

The normal-entry counterpart appends one initially unadmitted unknown-value
writer. Admitting its real code root retracts the independent reader's symbolic
field while leaving the loop's local must-result symbolic. Removing that root
restores the reader, and inverse restores the exact original state/source.
Every state matches clean analysis and fresh reopen. Thus “no useful exported
value” cannot be treated as “no external effect,” even on this bounded public
fixture. No original bytes/media are published.

**Disposition:** keep the region/SCC design, but the smallest coherent next cut
must introduce these boundary products together: bounded working view, type-only
imports, pre-merge contribution states and complete source output replacement.
Do not incrementally bless the old control proof, concrete-pointer cell ABI or
merged tables. Unknown alias/escape remains a fail-closed wider result. The
existing atomic publisher and one analyzer remain; no second authoring stack,
cache, inferred authority, mandatory log or optional diagnostic path was added.

Qualification: normal gate **1 red / 13.24 s**, then independently scaled code/
storage **2 red / 40.61 s**; both fail at the intended bound after functional and
concurrency controls. Actual affected/unrelated allocation counters are still
**unavailable** and required by the new assertion, not inferred from row counts.
The two reducer/normal unknown-writer controls pass **2 / 11.87 s**. Zero native
engine builds or full-suite rounds; one small native test-consumer compilation.
No production implementation, scope/latency success, authority/default, private,
main/target/Pandora, merge or pilot change is claimed. This is the explicit
code-level obstacle checkpoint permitted by the assignment, not a completed
region route.

Retirement note: the native reducer order-dependence assertion characterizes the
current lossy table, not desired future behavior. Replace that characterization
when a qualified pre-merge contribution/join supersedes it; keep the normal
unknown-writer add/remove and bounded-save controls. Do not preserve the loss
just to keep this checkpoint's characterization green.

#### Selected native coordinates now use bounded graph/index storage

[Focused receipt](validation/restore-selected-region-storage.json) implements
part of the preceding prerequisite, with the **same decoder and solver**.
`m68k_decode_ir_freeze_selection` fixes the admitted candidate coordinates;
missing coordinates refuse further discovery. Selected decoding does not build
a member-sized absence bitmap. Scoped routine and call-source constructors now
borrow that presence set instead of allocating and clearing full-section masks.
The source-node index uses contiguous sorted coordinate/node pairs for selected
analysis, preserving original offsets and node order; ordinary broad analysis
keeps its dense map. Graph consumers share one accessor. Holes require explicit
accepted control edges; missing branch destinations and boundary escapes refuse.

For the same 11-node loop, independent extra code/storage and an additional
65,536-byte unselected tail retain **852,720 node request bytes**, **208 index
request bytes**, **0 heap presence bytes**, **861,080 graph-arena owned bytes**
and **12,680 decoder-arena owned bytes**. Arena counts include allocated capacity
and headers; node/index requests are subsets, not additive totals. The separate
render-lookup arena grows **33,160 / 83,144 / 49,576 bytes** across base/code/
storage. Transient scratch, policy and Python storage are not claimed as measured
total peak memory. Exact dependency records also survive the tail control.
The frozen decoder negative proves a missing candidate neither allocates an
absence map nor decodes new bytes. Three new controls pass; five existing scoped
routine/call save, clean-source/inverse and unknown-call controls also pass.

**Still open:** the normal region-save gate reaches its intended whole-document
failure after clean-oracle, external-reader, concurrent comment and inverse
checks (**14.76 s**). There is no new save permission or scoped publication claim.
The type-only import domain, pre-merge unknown-write contribution and complete
region output bundle remain separate necessary solver products. The existing
unknown-before-known versus known-before-unknown reducer witness still proves
its asymmetry; absence cannot stand for unknown. Dense render-lookup storage
also remains an explicit allocation boundary. Broad async fallback is unchanged.

Iteration accounting is in the receipt: one failed compile exposed the dense
call-graph consumer signature, two successful incremental builds, two hole
fixture authoring repairs, focused tests only. No full-suite round, private
media admission, export, disk gate, authority/default, target or Pandora change.

#### Native region storage boundary: nominal imports and writer contributions

[Receipt](validation/restore-region-storage-boundary.json) implements the next
native cut after `61aa440e`. `M68kRoutineTypeImport` is separate from concrete
observed cells: it names a source cell and nominal interpretation, with explicit
absent/known/unknown/conflicting state and **no target or numeric bytes**. The
existing sparse-cell transfer, physical write kills and CFG joins consume it.
The actual downstream register-input control proves no concrete value, pointee
or invented single producer; a named import dependency owns the interpretation.
Unknown entry memory and original-prefix barriers remain intact.

`M68kRegionStorage` collects possible writer/type contributions from converged
source-site transfers, once in the final record traversal. It does not log
intermediate worklist values or count incidental origins as supports. Compact
source-coordinate cells retain useful nominal type and unknown-write presence
independently. Known types join through the existing `typed_storage_merge_value`;
unknown cannot disappear because it arrived before a useful type. Replacing a
whole region re-joins its retained neighbours, without resurrecting an old
merged table. Source-wide persistence and atomic publication are **not** enabled.

Three independently scaled public cases pass clean full-analysis **field-fact**
comparisons for the loop and outside reader. Losing either A0 or A1 input tests
both actual unknown/known store orders. Known/unknown contribution orders agree;
removing the unknown region restores the outside field, while another identical
known contribution survives. Conflicting types retract the field. Local kills
and physically disjoint preservation work through the common transfer. Wrong
or overlapping imports refuse. Partial/overlapping LONG writes, unknown aliases,
hardware writes and unknown call effects retain the wider fallback. The first
lane certifies only uniquely mapped absolute LONG cells; no global bank, IRQ,
call-target or dynamic execution claim follows.

Measured at each scale point: **11 nodes / 18 loop visits**, **3 outside nodes /
3 visits**, two recorded writer sites and one **24-byte** contribution cell in
**4,200 owned arena bytes**. An additional unselected 64 KiB tail preserves the
exact contribution, dependency and selected-allocation outputs. The selected
graph still owns 861,080 bytes; **11 nodes request 852,720 bytes**. Track that
77,520-byte per-node layout as a separate locality finding, not a sparse-index
success. Dense lookup, policy/JSON/Python storage and transient scratch remain
outside these partial allocation measurements.

Qualification: **3 / 15.46 s** scaled native cases; **10 / 10.13 s** existing
routine/call/concrete-cell compatibility cases; four prior native selection and
legacy-table negative controls pass on this engine. The normal bounded-save
case still reaches its intended whole-document failure after correctness,
concurrency, clean source and inverse (**14.40 s**). Complete owned region
outputs, stable revision-bound imports/contributions, shared declaration
ownership and atomic component publication remain the next gate. No scoped
save permission, production/default/authority change or target publication.

Iteration costs and the genuine overlap red control are retained in the receipt.
Seven changed-code native library builds (six timed, about 110 s total; first
untimed), focused runs and one hardware-fixture syntax repair; no full-suite
loop, private admission, export or media gate. Extra actual-value diagnostics
are capture-only, not mandatory ordinary-analysis logging. Keep the legacy
merged-slot reducer only for its current callers and negative control; retire
that role after the new boundary is integrated and publication qualified.

#### Normal region output publication: qualified raw subset

[Receipt and reproduction](validation/restore-region-output-publication.json)
closes the normal-route gap left at `bbb75cea` for **nominal entry-type changes
on qualified absolute-LONG writer regions and their read-only consumers**.
This supersedes the earlier “native only / no scoped save” disposition for that
subset, not for arbitrary call effects, alias escapes, new code or layout edits.

Admission records the complete input/control/type identities, exact source
summary queries **including misses**, producer membership and one semantic cell
contribution per writer region. It stores definitions, not original bytes,
source text, native arenas or capacity reports. Normal add/remove uses the
existing selected decoder, fixed-point transfer/join and operand projector.
Changed joins re-evaluate qualified external readers. Instructions, owned field
expressions, converged source observations and the changed region contribution
land through the existing immutable components and **one atomic publisher**.
Shared declarations retain their authored owner and exact dependency; a
withdrawn field does not delete a declaration still used by another routine.

The clean oracle compares source globals, instruction/data selections and
presentation. The normal rejoin additionally compares **all** source dependency
rows and accepted definitions. Both writer orders, normal rejoin, two-region
contributions, fresh reopen, exact inverse and one frozen raw-byte proof pass.
A genuinely independent nominal save completes while propagation is gated;
selective inverse preserves it. Real overlap refuses without losing the
accepted change. Partial stores, unknown aliases/calls and unqualified imports
remain conservative broad asynchronous work. No private/Main/disk-set pilot or
complete SCC/call-storage save permission follows from the public raw fixture.

The final normal gate passes **9 / 108.58 s**, including independent clean
oracles and reopen. Four native/record-page controls pass **4 / 15.49 s**.
A final observation-window correction includes type/control rows in the
component-read meter and disables observation on fallback; its two-producer and
three broad-path controls pass **4 / 25.40 s**. Shared component/type/index
compatibility passed **70 / 95.23 s** before the final native bundle's
length-refusal guard; unchanged shared paths were not rerun merely for that
guard. These are focused checks, not the complete replacement qualification.

| Fixed changed cone; extra code/storage | 0 / 0 | 32 / 0 | 0 / 32 |
|---|---:|---:|---:|
| Reconciled nodes / source rows consumed | 14 / 14 | 14 / 14 | 14 / 14 |
| Unrelated nodes / source rows consumed | 0 / 0 | 0 / 0 | 0 / 0 |
| Explicit project C allocation calls | 336 | 336 | 336 |
| Total C heap request bytes | 3,697,044 | 3,697,130 | 3,697,130 |
| Dense render-lookup extent bytes | 0 | 0 | 0 |
| Whole-operation index-node lookups | 3,784 | 3,984 | 3,815 |
| Enumerated index keys | 3 | 3 | 3 |
| Writer lock held, seconds | .0617 | .0517 | .0510 |

Heap requests include policy parsing, both native solves, projection,
serialization and contribution joins; they are **not** RSS, live allocation,
stack or external/Python allocator totals. Metadata ancestry/hash/parse work
remains separately visible; do not describe all metadata cost as identical.
The 11-node graph still requests **852,720 node bytes**. That locality finding,
mutable authentication and existing foreground/cutover gates remain open.

Audit/retirement updates from the actual route:

| Path | Disposition and closure evidence |
|---|---|
| Global `typed_value_for_memory_read_operand` summary provenance | **Fixed:** cross-program type summaries no longer claim the table's incidental writer site as a reaching producer. Full and imported summaries share the unknown-origin contract; concrete local reaching cells are unchanged. |
| `render_lookup_conflict_typed_storage_slot` | **Fixed:** retain an unknown tombstone before a useful writer arrives. Both reducer orders now agree. Retired the old lossy-table characterization; keep the global consumer for broad analysis. |
| `ObjectAccess.require_changes`, scoped inverse and `definition_component_merge.merge_group` | **Fixed:** compare immutable changed keys, stage selected deltas, preserve unchanged order when source cells are reserved. The measured red enumerated 215 keys; final selected save enumerates three at each scale. Nonindexed migration/container fallbacks remain explicit. |
| `definition_record_view._pages` / `definition_edit_session._owner_preflight.page_rows` | **Fixed:** direct selected page lookup; honor the retained group's actual page size. Three existing record controls exposed the pre-existing hardcoded-PAGE refusal, then passed after correction. |
| `m68k_render_lookup_build_region` | **Qualified subset:** build semantic lookup inputs without byte-dense render grids; borrow authenticated original bytes and accepted source symbols. No second emitter or analyzer. Overlong planned expressions refuse the bundle rather than truncate. |
| General writer/reader SCC and unknown call/shared-memory closure | **Keep broad path.** Close only with complete authenticated imports and propagation/output ownership; this receipt does not grant permission. |

Iteration costs are explicit in the receipt: seven changed/instrumented native
builds, roughly **182 s** total, focused red/green runs and several fixture or
observer repairs. No unchanged Main preparation, full-suite round, private
admission, target export, authority/default/main/merge or Pandora change occurred.

#### Canonical disk owners and linked views: same nominal-region lane

[Receipt and reproduction](validation/restore-region-disk-qualification.json)
qualifies the preceding semantic lane through normal Restore disk routing. The
public fixture has Main's looping producer and separate reader, an embedded
alias at its entry, an isolated same-address overlay, data-only owner and opaque
media tail. Target parameters use the reported **canonical owner coordinates**;
a linked alias has no separate mutable definitions, summary or HEAD.

The test-first baseline found that region recipes lacked `disk_owner_binding`.
V2 certificates now pin the exact original input-plan revision/canonical owner
as well as member, bytes, decoder and context. Writer, reader and retained
contribution owners/type identities must agree. Stale and wrong-owner contexts
refuse. Fresh review also found the adapter discarded native summary-query
records: it now retains kind 15 and rejects new unadmitted domains/cells,
including misses. Deliberately disabling either guard permits the false scoped
result; enabled guards force a clean broad result. These controls do not claim
new game observations or cross-owner pointer identities.

Review of total work found two additional real costs, both fixed in the same
store/publisher rather than another cache:

| Path | Finding and disposition |
|---|---|
| `definition_region_storage.capture` control document | Retained unrelated entrypoints and summaries, copied on each save. **Fixed:** only region-local entry/label membership, called and interior summaries; bounded nominal namespace and actual scope controls remain. Global immutable control identities still guard membership changes. Removed unused duplicated recipe `entries`/`labels`. |
| Source model/expression group order | The unchanged global key list was serialized with each changed group: owner metadata grew 2,210 → 5,030 bytes. **Fixed:** store source-defining order as a separate authenticated JSON object in the existing immutable store; local replacement shares its reference without reading the complete order. The source-model writer/withdrawal and owned-expression admission use this encoding. No second store, emitter, command or writer. |
| Old inline order / v1 certificates | **Keep read/inverse compatibility.** Legacy reopen/export and exact inverse pass. V1 certificates do not silently gain v2 permission: broad editing remains available, with proof recertification a separate future gate. No journal is made authority. |

The frozen focused candidate passes **15 / 135.09 s**: twelve disk scenarios and
three order-codec controls. Coverage includes alias add/remove/rejoin, exact
source/all stored dependency rows, fresh reopen/inverse; disjoint overlay
annotation before propagation release; genuine same-owner conflict; and a
same-size mutation of the *other disk's opaque tail* before publication. Conflict
and changed-input jobs fail explicitly with one discarded result and zero
retries. The unrelated annotation composes without semantic discard/retry.
Corrupt order objects, unprepared new references, legacy inline order and exact
restoration of the prior revision have direct controls.

The frozen media proof is now **one separate test**, not an edit/scale
precondition. It independently assembles each canonical owner both ways, derives
the alias from its assembled owner, re-decodes placements and matches both
original image hashes. The alias is an assembled owner slice, not a second
independent assembly. Earlier lifecycle iterations repeated this public proof;
that coupling was removed after the observer repairs. No private image was used.

| Independent unrelated growth | baseline | 32 code roots | 32 storage rows | 8 owners |
|---|---:|---:|---:|---:|
| Reconciled nodes / source rows | 14 / 14 | 14 / 14 | 14 / 14 | 14 / 14 |
| Unrelated nodes / source rows | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| Actual owners opened by edit | Main | Main | Main | Main |
| Explicit native allocation calls | 350 | 350 | 350 | 350 |
| Native heap request bytes | 3,776,180 | 3,776,268 | 3,776,268 | 3,776,180 |
| Definition JSON bytes copied | 50,531 | 50,672 | 50,656 | 50,531 |
| Owner metadata bytes serialized | 1,632 | 1,637 | 1,634 | 1,632 |
| Index lookups / enumerated keys | 4707 / 3 | 4971 / 3 | 4764 / 3 | 4707 / 3 |
| Semantic worker, seconds | .410 | .500 | .329 | .334 |

The complete four-point witness asserts copy spread <1 KiB, measured metadata
<2,300 bytes, no whole-document/complete-source-order read and actual index work;
it does not infer a bound from native node count. Native dense lookup extents
remain zero. Heap requests are not process/Python live memory or stack. Metadata
ancestry/hash work is separately visible, not claimed identical. CLI context
browse + save + completion takes **.66–.86 s**, not a 250 ms pass. Mutable
publication still reads **1,802,240 media bytes and 14,409,856 tool bytes under
the lock**, held **.068–.102 s** here; that authority/work gate remains red.

Support checks: **73 / 95.43 s** component/type/index/order checks after order
integration, and **3 / 33.91 s** final raw composition/legacy controls after
consumer finalization; initial seven disk/raw safeguards also pass. The receipt
separates those stages, fixture/observer repair, red work assertions and actual
frozen qualification. Zero native compilations or full-suite rounds occurred.

Cross-owner storage propagation remains unqualified: a matching numeric address
alone is not a relationship. Out-of-owner cells and competing runtime maps
receive no local certificate; their broad results match clean analysis. Changed
call contracts, arbitrary SCCs, large native node capacity, remaining workflow/
retirement/performance gates and private real-media qualification stay separate.
Pandora, source authority, defaults, main and target publications are unchanged.

#### Frozen integrated candidate: 9eda740b, contract v26

[Pinned receipt and reproduction](validation/restore-integrated-v26-qualification.json).
One normal-entry run plus the **unchanged** compatibility check took **1,031.42 s**
in the harness (approximately **1,032.28 s** process wall time). The candidate was
clean `9eda740bdeed8c2a1d4282c69e2e575014d71aa7`; contract SHA-256 is
`89abc1e37b8ef10eaf2d1442aab7541bda1a5e8ef06c13916e86b7f66a1f85ec`.
The existing `ceea011c…07b32cb` engine was **not rebuilt**. Input and engine
identities remained stable. **46/52 scenarios and 159/159 compatibility tests
passed**; compatibility took **48.75 s**. Acceptance is **red**, not release or
real-media qualification. No implementation, assertion, threshold or authority
change was made for this run.

| Red scenario | Classification and discriminating evidence |
|---|---|
| `durable_undo_reopen` | **Fixture issue:** the corruption selector at `cases.py:673` reads an indexed manifest as an inline group dictionary (`KeyError: source_selections`). Earlier inverse/fresh-reopen and wrong-original checks ran; the final corruption assertion and case verdict remain unqualified. |
| `ordinary_work_scale`, `disk_work_scale` | **Fixture issue:** `scaling.py:64` likewise reads index metadata as group rows (`KeyError: kind`), before the first measured save. Their scale, authentication, completion and timing gates are **unexecuted**, not passed. |
| `live_working_session` | **Reproduced product work defect:** all six sample-level semantic, concurrency, affected-source and inverse checks complete, but raw diff hashing/JSON parsing grows with unrelated code/types. Hash bytes **248,038 → 410,184** for 64 unrelated code roots; parsed bytes **104,011 → 172,371**. Disk 0/8-owner work is unchanged here; that does not qualify arbitrary disk scale. |
| `machine_probe_raw`, `machine_probe_disk` | **Unexecuted machine proof:** no legal local `COPPERLINE_ROM` is configured. The disk case runs scope negatives, then encounters this prerequisite instead of its intended later refusal. No positive machine receipt, observation or latency is qualified. |

Five measured metrics also miss **250 ms**: rename **566.5 ms**, live foreground
browse **256.1 ms**, live scoped diff **445.4 ms**, note save **325.0 ms**, and
local-scope planning **452.5 ms**. These remain product latency failures, separate
from absent scale/machine samples. The retained verdict is **71 pass / 30 explicit
exclusions / 4 red**: state/rollback inherit the interrupted corruption scenario;
behaviour/probe still point to absent family flags/routes in
`retained_scoped_routes`. Passing native evidence and authored review cases do
not satisfy that stale mapping or establish all machine/profile scope. The gate
is retained unchanged. No expected unsupported boundary receives green credit.

Focused follow-up, still pinned to the same candidate/engine, traced the three
early failures without changing production or tests. A **7.67 s** stdin observer
attempt could not spawn fresh-reopen inspection for the durable case; a proper
file-backed observer then reproduced `cases.py:673` in **6.76 s**. Both scale
traces reproduce `scaling.py:64`. This observer repair is iteration overhead,
not another integrated qualification or a product failure. There were **zero
native compiles**, **one full run**, no extra frozen-media gate and no private
media admission. Do not repeat the full suite merely to repair these adapters.

Audit dispositions / next coherent work:

* **Fix test adapters, not assertions:** select groups/chunks through the existing
  authenticated immutable metadata reader, preserve the original corruption and
  fixed-touch gates, and rerun only discriminating cases on a separately pinned
  follow-up. The mutable whole-image-under-lock finding remains open from prior
  evidence; this run did not reach its new measurements.
* **Keep scoped diff work red:** unrelated raw definition growth still causes
  measured object work. No new permission follows from fixed native node counts.
* **Next semantic boundary:** changed call-effect/import contracts. Current
  `definition_region_storage.capture` rejects input-dependent callee source;
  `save` rejects moved fixed control/effect context. Extend complete region
  imports, owned output replacement/retraction and reader propagation only with
  clean-oracle and unknown/alias/escape controls. Reader/write SCCs and actual
  cross-owner storage propagation remain broad, not silently empty effects.
* **Keep migration explicit:** backend/original/source identity is binding;
  readable/invertible v1 certificates do not gain v2 local-save permission.
  Reviewed recertification and real saved-project/media migration remain unrun.
  No migration reader or fallback is retired on synthetic counts alone.

This checkpoint changes only the compact public receipt and this register.
Production defaults, main, published targets and Pandora specialist tools are
unchanged; private pilot and cutover remain prohibited while acceptance is red.

#### Indexed adapters and scoped-diff attribution: focused follow-up

The integrated **46/52** result above is preserved, not replaced. The
[adapter receipt](validation/restore-indexed-harness-adapters.json) pins the
test-only repair at `2a50daac`: both helpers now open the indexed manifest with
the actual `definition_group_index.opened` reader. The corruption witness
selects the offset-zero source page, proves that it contains that row, checks
the healthy positive, changes its actual content, and requires normal refusal
without losing HEAD or the exact restored source. Same-size wrong-original
refusal remains independently checked.

The three-case focused run took **121.05 s**. Undo passes; raw scale reaches all
assertions and passes its correctness/work gate, but browse **301.6 ms** misses
250 ms. Disk scale now reaches the intended red:
`whole_image_hash_under_writer_lock`; foreground **299.4 ms** also misses its
budget. These are reliable observations, not another integrated qualification.
With the *same existing verified local* ROM/executable hashes from the runtime
ownership receipt, both real synthetic raw/disk machine cases pass in **20.55 s**.
No new executable/ROM/game input was obtained. Captures and prerequisite paths
remain private; direct-payload proof is not original-game boot proof.

[Attribution implementation, measurements and checks](validation/restore-indexed-routine-attribution.json)
records the next coherent query change. The old normal diff enumerated every
owner group for **each changed coordinate**. New admission/explicit inline
metadata migration derives canonical dyadic interval cells into the **existing
immutable key index**. Publication updates changed boundary contributions using
that index's deltas; a point lookup retains every overlapping extent. Accepted
extent records remain truth, not this reconstructible projection. There is no
new analyzer, authoring API, cache, writer or emitter. An old indexed revision
without the optional projection retains its scanning reader: it is not silently
migrated by browse/save, and a general upgrade of those saved owners is not yet
qualified. Keep that compatibility reader until explicit migration/caller proof.

Routine details also reopened full dependency proofs solely to display the
extent/schema. Their exact compact projection now travels with existing group
metadata. Full snapshot verification checks projection/record parity (including
closed=false records) and the complete interval inventory. It refuses fabricated
or missing contributions; normal lookup retains absent, overlap, foreign header
and corrupt-content refusal. Derived index roots are not semantic conflicts;
the one publisher still authenticates consumed/staged objects and composes or
refuses actual group dependencies. Undo reconstructs deterministic roots.

| Raw query, same live-session fixture | prior integrated | interval + compact detail |
|---|---:|---:|
| Object hash bytes, baseline / 64 unrelated code roots | 248,038 / 410,184 | 183,392 / 208,226 |
| JSON bytes actually parsed, baseline / 64 roots | 104,011 / 172,371 | 84,612 / 97,020 |
| Hash bytes, 16 unrelated types | 277,518 | 190,848 |

**Keep total-work red.** The final six live samples preserve all sample-level
semantic, clean-source/affected-set, missing-change oracle, disjoint/conflicting
save, fresh-reopen and inverse checks. The frozen public disk fixture still
rebuilds through both assemblers with exact placements/media. Nevertheless,
raw work grows and one diff takes **483.9 ms**; no timing speedup is claimed
from unmatched outliers. Final foreground browse is **225.5 ms** and completed
save **1.485 s** in this sample; earlier misses remain visible.

The discriminating read trace covers authentication, parse and attribution:
remaining growth is shared compressed-index ancestry, not the former complete
group scan. Changed-row delta reads grow **46→50**, selected metadata paths gain
ancestors, and the unchanged mutable operation guard rehashes consumed files at
completion. No counter/filter/threshold or final guard was narrowed. Meeting
the exact fixed-work gate still needs a proved coordinate/metadata lookup
layout or explicit dependency-read boundary; another warm cache or accepting
logarithmic growth would not satisfy the existing gate.

Focused process accounting is retained stage by stage: first 10 controls pass
in **1.73 s**; the broader affected persistence checks find **3 real migration
interaction failures / 84 passes, 64.61 s**. Corrected migration controls pass;
two incomplete new test doubles are repaired separately. Final migration/order/
interval controls pass **13 / 19.81 s**; final component/order/interval safety
checks pass **47 / 21.94 s**. Two focused live rounds take **44.50 / 51.99 s**.
The last full-snapshot parity hardening is covered by the final safety checks,
not mislabeled a new timed live run. The receipt records the observer repairs.
There are **zero native builds and zero full-suite rounds** in this follow-up.

Open audit/retirement items remain: exact diff total-work and latency, mutable
authentication under the writer lock, explicit projection migration for prior
indexed owners, retained coverage mappings, changed call-effect/SCC/cross-owner
closure and real-project migration/cutover. Large-project interval-index admission,
storage footprint and memory high-water are not qualified here. Only the owner-wide scan and needless
proof read are replaced for projected revisions; necessary compatibility reads
stay marked. Source authority, production/defaults/main/targets and Pandora are
unchanged.

#### Scoped diff: authenticated read-set boundary and exact-bound counterexample

[Pinned focused receipt](validation/restore-scoped-diff-read-set.json), based on
`7b27f6fa`, retains the v26 integrated baseline, prior adapter/machine results
and every existing work/latency gate. The native engine remains `ceea011c…07b32cb`.
No new index, authority mode, authoring API, emitter or writer is introduced.

The existing `OperationFrame` already reuses each exact object within a query.
New opt-in **test instrumentation** distinguishes the initial hash, actual
parse and final mutable-path recheck, accounts for every existing measured byte,
and rejects absent/duplicate observations. Weak frame keys retain no payload or
completed request. Public summaries remove private paths, retaining totals.
Both six-sample live runs show **zero repeated initial hashes/parses**. The
second object hash is the required final guard, not a removable cache miss.
Stable native-tool authentication remains visible at **28,819,713 bytes/query**;
source/tool checks and the mutable authority contract are unchanged.

One avoidable read-set member was found: global declaration/expression metadata
embedded its complete order vector. New source definitions use the **existing
order-reference codec**, already used for dependency rows. Stable expression
cell replacements keep that exact order identity without consuming/rewriting
it; insertion/removal still authenticates and updates it. Inline emission for
these source groups is replaced, while the old reader/exact inverse remains.
This is cold metadata separation, not an optional projection or parallel store.

The real raw/disk tests prove that a diff does **not** consume declaration order,
whereas normal export authenticates it (two initial/full checks plus final guard
here). Corrupt order may not invalidate an unrelated decision diff, but **does**
make export refuse. All moved bytes remain observable to the real consumer.
Clean full analysis/render, package equality and exact atomic batch inverse are
checked outside query timing. Review correction: the older live samples prove
fresh readback; their prior per-sample inverse wording was too broad. The new
read-set tests execute inverse and copied-store/fresh-process reopen explicitly.

| Raw diff, fixed touched dependencies | 7b27f6fa | cold-order correction |
|---|---:|---:|
| Baseline / 64 unrelated roots: hash bytes | 183,392 / 208,226 | 183,950 / 208,784 |
| Baseline / 16 unrelated types: hash bytes | 183,392 / 190,848 | 183,950 / 188,090 |
| 16-type growth over baseline | 7,456 | 4,140 |

Fixed reference overhead raises the small baseline; the order vector no longer
grows the hot metadata. Save/write/fsync and export consumption costs are kept
in the receipt rather than hidden outside the query. No whole-pipeline speedup
is inferred from two different wall times (**44.89 / 39.10 s** focused live runs).
Final browse/save/diff maxima are **148.9 ms / 898.9 ms / 174.8 ms** in this sample;
earlier latency misses stand. **Exact work remains red.** The 64-root difference
is **12 extra selected index nodes / 12,408 initial bytes**, plus **9 bytes of
selected variable-length metadata**; final authentication repeats those bytes.
Definition payload remains the same twelve objects / **3,346 initial bytes**.

The smaller executable counterexample uses the *existing* `OwnerIndex`, not
another index: change key `00000000:00000003`, retain anchor `…0006`, ask for
absent `…0004`, and add unrelated keys `…0010` through `…004f`. Real authenticated
reads grow **15→19 nodes**, **8→10 pages**, **4→6 runs**; only the same selected
leaf's two versions are read. Initial hash/parse grows **8,787→11,023 bytes**,
and the final guard repeats it. There is no enumeration or duplicate initial
read/parse to remove. The current compressed-path representation therefore
cannot satisfy exact byte invariance through read-set reuse alone.

**Next representation boundary, not implemented here:** replace the hot
family/coordinate routing representation with stable-address, fixed-geometry
pages and fixed-width digest/length/count/extent headers; keep variable orders
and portable definition JSON cold. Reuse the existing store/interfaces and one
publisher, replacing the relevant encoding rather than adding another index.
Compare real cold/warm proof bytes, memory/capacity, allocations, durable writes,
held readers, migration/interruption and exact output first. Padding all long
string paths or accepting logarithmic growth is not a proved solution and does
not change the frozen gate.

Focused controls cover warm child corruption; deterministic same-size mutation
after capture; a deliberately disabled-guard negative that accepts stale captured
bytes (showing why that shortcut is unsafe); unconsumed corruption versus explicit
full verification; stale revision/backend/member, overlay isolation and changed
original/media refusal; copied-store restart without journals; and real unproved/
overlapping caller withdrawal. **27 final controls pass / 44.48 s**; three new
codec controls had the test-only `Work` versus `_Work` typo and pass separately
after correction (**3 / 1.77 s**). Earlier observer repairs and the genuine cold-
order red baseline are itemized in the receipt. No full-suite round, native
rebuild, private input/runtime run, default/main/target/Pandora change or cutover.

#### Closed declared register-effect imports: normal raw/disk qualification

[Focused receipt and reproduction](validation/restore-region-call-contracts.json).
The exact scoped-diff work gate above remains **red**; its routing-format cut is
recorded and deferred. No index/storage rewrite was attempted in this pass.

The normal `target.function_summary.add/remove` reducer now first attempts the
**existing** region solver and component publisher for a narrowly certified
replacement. Admission proves complete accepted-instruction coverage by native
closed boundaries, reconciles their direct call sites with converged call-effect
lookups (including the absence of unresolved calls), and binds the callee's
portable import certificate to its canonical owner and complete caller region.
A writer with incoming external references is not a closed return-state boundary.
Only one caller region, an input-independent callee, unchanged empty input/result
signature, explicit empty memory/escape effects, and register kills/preservation
of already admitted type-only entry roles qualify. Missing older certificates
retain the existing broad path; no journal or new native engine is required.

The same native transfer/join projects the entire writer output bundle and its
per-region storage contribution. A changed join re-evaluates the admitted outside
readers. Source operands, expressions, model rows, summary policy and the portable
region certificate publish atomically through the shared writer. Unrelated
summary declarations and register-seed components are preserved. No new command,
second analyzer, cache or publication authority is introduced.

| Finding / exact path | Disposition and proof boundary |
|---|---|
| `definition_type_scopes._save`: every summary edit bypassed the admitted region path | **Fixed subset:** normal raw/disk saves withdraw then rejoin actual caller and outside-reader field operands; full clean analysis/source comparison, fresh reopen and exact inverse. |
| `definition_region_storage.capture/_call_imports`: no complete caller/import certificate | **Added admission proof**, not inferred from one xref. Additional caller and alias-writer controls do not receive permission. Unknown calls, incomplete ownership and input-dependent callee source stay broad. Admission indexes closed extents; it does not add a per-instruction/per-root quadratic scan. |
| `definition_region_storage.save`: summary changes invalidated fixed effect context rather than replacing owned imports | **Fixed subset:** old/new policies use the existing region ABI; contribution replacement and reader propagation retain unknown writes. The changed contract and its new fixed identity publish with its outputs. Genuine overlap refuses; disjoint annotation and closed nominal saves compose without discard/retry. |
| Independent nominal test originally chose helper `$18`, which has a real caller | **Legitimate broad boundary**, not a stale guard to remove: its broad save moves `source_scope_epoch`. The positive control uses a separately admitted caller-free scalar routine. Source remains exact; that existing scalar path explicitly marks its own optional diagnostic range unavailable. All other model rows, including the changed writer/readers, match clean analysis. |
| Declaration deletion, changed pointer input/result, unknown memory/escape, aliasing writes or multiple callers | **Keep broad async analysis.** Absence is not empty effects; no guessed pointee or no-op unknown call. General changed memory/escape summaries, caller-return propagation and arbitrary SCCs remain unqualified. |
| `tests/restore_workflow.run` machine setup | **Preflight before fixture admission:** missing/unreadable ROM/tool is explicit unexecuted red; record configured identities, never silently use bundled AROS as Kickstart 1.3. The already verified local ROM/executable remain available; no new acquisition or runtime replay. |

Fixed-touch samples retain the same writer/callee/reader coordinates while
independently appending unrelated code or storage. Native nodes, explicit native
allocation calls/bytes, unrelated selected rows and dense lookup extent are
asserted, rather than inferring bounded total work from a quick fixture. Whole
owner materialization and replay/discovery are forbidden on the supported save.
Mutable tool/media authentication and small variable-length metadata work remain
observable; neither this subset nor its timings closes the existing total-work or
250 ms gates. Native allocation requests are not RSS or allocated-capacity proof.

The receipt keeps the genuine red baseline, setup/normalization and comparator
repairs, measured useful overlap, the final focused run, existing-path regression
checks and one independent synthetic frozen-media proof separate. No full suite,
native rebuild, private game admission, authority/default switch, main/target
publication, merge or Pandora change. Broad reconciliation and migration readers
remain necessary; no retirement is claimed from this narrow admission proof.

#### Native typed-state locality: active value packets, fixed ownership

[Focused receipt](validation/restore-native-state-locality.json).
This is a copy-work improvement on the existing solver, **not** an allocation,
cache-miss or ordinary-latency qualification. The node representation still
reserves **77,520 bytes/node** on this x86-64 build: two 33,712-byte typed states,
two 4,900-byte platform states, and 296 bytes of control/diagnostic metadata.
Each typed state has a 6,040-byte prefix, three counts, and **27,648 bytes** of
fixed stack/base/field cell capacity. Provenance and unknown/conflicting occupied
cells cannot be discarded just because their useful-value flag is clear.

| Exact path / finding | Disposition and proof |
|---|---|
| `typed_flow_build_nodes` / `M68kRenderTypedFlowNode` | **Keep reservation, open compaction:** 11 nodes request 852,720 node bytes; graph arena owns 861,080 bytes including capacity/headers. Counted typed packet content is 133,408 versus 741,664 reserved typed bytes. These are distinct from cumulative malloc requests, stack use or RSS. |
| `typed_flow_instruction_input`, input recomputation, output publication, guarded call prefixes and loop snapshots | **Fixed:** replace full typed-state assignments with the one internal `typed_state_copy` contract. Copy the register/control prefix and every occupied cell, including unknown cells; no borrowed mutable vectors, per-cell allocations, interning or cache. Limits remain 32/32/32. The measured 11-node solve retains 92 core copies, reducing logical copied bytes **3,101,504 → 557,888** (82.0%); code/storage growth does not change selected work. |
| Optional typed-flow first-byte tracing | **Fixed:** the former whole-packet byte scan could inspect unspecified inactive tails after the copy cut. Diagnostic comparison now obeys the same count boundaries; it never feeds transfer/join. Poisoned-tail, positive changed-byte, shrink, self-copy and full-capacity controls run under UBSan. |
| Graph/lookup allocation and failure ownership | **Keep:** graph arena and predecessor/edge pools own nodes; temporary worklist marks rewind, graph/loop snapshots destroy on success and failure, lookup/policy/KB identities remain borrowed under their existing lifetimes. Scoped copy counters restore their thread-local parent on every post-admission exit. No new heap ownership or retained revision resource is introduced. A real held native reader survives eviction/release with exact output. |
| Source-offset lookup | **Keep:** selected offsets use the existing sorted index and binary lookup (208 requested bytes here), presence token uses zero heap bytes. This does not fix the separate immutable-index/diff or whole-owner work gates. |
| Native report formatting | **Account explicitly:** the normal 14-node save still has 350 explicit allocation calls. Requested bytes rise **3,777,246 → 3,777,920** solely from 337 bytes of new metrics in formatted temporaries and final JSON results. The test attributes the exact 674 bytes and retains the old base budget; no allocator saving is claimed. |

The normal raw/disk call-import save copies **1,763,680 logical typed bytes**
across its before/after writer and outside-reader solves; its full-width
*equivalent* is 9,641,632 bytes, not an independently measured old 14-node run.
Observed durable requests are **0.799 / 0.809 s**, worker-through-commit times
**0.516 / 0.550 s**. They are not a matched speed benchmark or a 250 ms pass.
Hardware cache counters were not collected (`perf` unavailable); copy bytes are
not hardware bus traffic. Native stack high-water/RSS was not measured.

A pre/post synthetic oracle preserves exact definitions, every model row and
source decisions for closed, unknown-escape and alias cases. Raw package hashes
initially differed because fresh fixtures generate different target IDs. The
comparison now validates both packages, permits only that exact header/filename
identity (and corresponding hashes), and checks all remaining bytes/metadata;
body-change and path controls reject. One independent frozen synthetic disk proof
passes with native/vasm owners and opaque media unchanged. No private input or
runtime experiment was used. The instrumented baseline library hash was not
retained before replacement; the final engine, files and measurement limitation
are pinned in the receipt rather than inventing an exact-engine timing claim.

**Remaining layout cut:** graph-owned compact immutable input/output packets,
with reusable mutable transfer scratch, could avoid reserving unused cell tails.
It requires explicit materialize/store boundaries for node states, entry/call and
loop snapshots, plus lifetime-safe ownership across retained workflows. Simply
replacing the inline arrays with pointers makes existing value copies alias
mutable storage and is unsafe. Keep this open; do not lower capacities, omit
negative/unknown state, serialize an arena or add a parallel cached solver.
Platform strings/state copies and full initialization also remain separately
unoptimized. The new shared copy boundary is preparation, not permission to
claim the node allocation problem solved.

Focused qualification and iteration costs are separate in the receipt. No full
suite was run. General call/SCC semantics, exact diff-work, mutable authority,
latency, migration and real-media cutover remain red/unqualified. The engine
changed; existing projects require reviewed re-admission, not relabelling. No
production/default, main/target, merge or Pandora change.

#### Locality comparison closed: do not adopt the compact adapter

[Comparison receipt](validation/restore-compact-state-comparison.json).
A private observer on the **same solver** captured packet reads/publications for
the existing public raw/disk caller and outside-reader cases. Its source/model
results match the unmodified engine; normal changed saves, clean reference,
fresh reopen and exact inverse pass. The production engine remains `9f875721…`
and the `b952434d` active-copy implementation is retained.

The tested representation uses a contiguous 40-byte control array, separate
platform/diagnostic arrays, and dense 6,080-byte typed headers with one contiguous
active-cell tail each. Tails grow geometrically, capped at the existing maximum;
replacement storage overwrites the new tail, avoiding resize-preservation copies.
These are measured **trial-owned buffers**, not a backend memory reduction:

| Comparison | Current | Compact trial |
|---|---:|---:|
| 11-node body reservation | 852,720 B | 249,936–251,472 B |
| Initial zeroing, same body | 852,720 B | 244,816 B |
| Writer + reader logical copies | 1,763,680 B | at least 2,012,768 B through the full-state adapter |
| Tail allocations during 40 actual solver visits | 0 | 28 (0.7/visit, plus 16 initial array allocations) |
| 11 nodes, saturated 32/32/32 vectors: owned / peak | 852,720 B fixed | 853,072 / 869,456 B |
| Saturation cumulative requests, excluding original graph | 852,720 B node array | 1,551,440 B / 136 allocations |

The copy comparison counts observed graph accesses materialized to the existing
full-state interface; it is a lower bound, omitting unchanged scratch-only work,
not a measured optimized solver. The trial is about 14% above current copy work
before that remainder. Native/runtime timing and cache-miss gains are **not**
proved. Extra materialization reserves one 33,712-byte scratch packet. Saturation
then emptiness retains the maximum tail capacity; shrinking every such transition
would reintroduce allocation churn. Steady saturated stores themselves allocate
nothing after growth. All three cell limits and byte-preserving round trips hold.

The decisive ownership obstacle is concrete: `counter_loop_prove` retains touched
nodes with struct assignment, clears their mutable states, then restores those
saved values. A compact control node pointing at mutable side packets makes that
snapshot shallow. The new UBSan control demonstrates both the current value-owned
law and the pointer-alias counterexample. Cold entry/reset initialization also
changes active packet bytes outside the shared copy helper (one observed change
per scoped solve); that is not a defect in the existing solver or automatically
a semantic difference, but the helper is not yet a complete storage publication
API. Finally, `typed_state_copy` is infallible today; adaptive allocations require
an explicit allocation/error boundary throughout transfer and retention.

**Disposition:** drop the trial, not the limits or ownership checks. Adopting it
would require a broader read/write-view and snapshot/error refactor to remove
materialization and preserve deep values. The memory saving alone does not
justify that change on the measured ~0.7 s normal workflow, whose main authority
cost lies elsewhere. No competing layout or observer is retained in the engine.
This closes this narrow optimization pass; return to workflow qualification.
The approved next priority is explicit pinned original/tool authority in the
draft, retaining mutable mode as comparison/fallback and all migration gates.
No production/default, main/target, private-media, merge or Pandora changes.

### Explicit pinned workflow and component-byte confirmation

Qualification continues from `60e2cdb7`, with native image `9f875721…`
unchanged. Filtered measurements and exact test/source identities are in
[`validation/restore-pinned-component-qualification.json`](validation/restore-pinned-component-qualification.json).
This is focused public-fixture evidence, not a replacement for the frozen
46/52 integrated result or permission for a private-media pilot.

| Boundary / code | Evidence and disposition | Remaining closure |
|---|---|---|
| `restoration_current_disk._set_input_authority`, `_open`; `sealed_native`; `authenticated_media` | **Keep explicit opt-in.** Existing sealed media/tool admission, mmap alias mutation, executed-tool binding/switch, restart, interrupted admission, authority conflicts and held leases pass on this engine. Fixed-touch 0/8/32-owner and unrelated-media rows preserve the same semantic work. | Mutable fallback retains full authentication and its red work gate. No default switch. Seal support is a capability requirement, not a portable-host promise. |
| Restart / relocated input paths | **Qualified for the same approved bytes.** A fresh process with missing paths refuses; same-size wrong bytes refuse even an explicit authority transition. Supplying relocated exact originals explicitly re-authenticates and restores the same revision. No journal or retained process is needed. | A new engine or changed original is not the same identity: current owner/backend bindings must not be relabelled. Reviewed semantic re-admission of existing definitions under a genuinely new engine/input remains unqualified. |
| `DiskSet._assemble_members`, `restoration_current_disk._verify_member` | **Reuse the one assembly primitive.** Normal `verify_member` now accepts authenticated media or canonical member files. It renders only the selected canonical owner, assembles native + vasm, compares every byte of that component and checks linked slices. The former current-member reproduction wrapper is removed; frozen probe receipts keep the existing verified-payload contract. | The flat assembler result does not certify a smaller origin/range/relocation closure. Use the whole component, never a source hash as assembled-byte proof. Full input-manifest reconstruction still occurs for this explicit proof; bounded-edit figures do not measure that as a save. |
| Component proof versus composition | **Separate claims.** Receipts bind project/owner/input revisions, context, tool/media authority and full assembled bounds. A linked view cannot shrink the proof to its two bytes. Omitted tail and origin-sensitive relocation controls fail. A member receipt cannot pass full-media review. | At `234496c9` automatic composition was unqualified; the closed scope below now has normal-route proof. Unknown composition/extent, release and migration still use the independent full gate. |
| `tests.restore_workflow.run`, `machine_probe.prerequisites` | **Fix early failure.** Full qualification now refuses before inventory/native/fixture work if the actual reviewed executable/ROM identities are absent or differ, retaining red/unexecuted partial diagnostics. The checked identity file contains hashes/sizes, no ROM or paths. Focused non-machine cases remain usable. | Launch with explicit `COPPERLINE_BINARY` and `COPPERLINE_ROM`; executable presence alone did not resolve the local registry. AROS is not credited as Kickstart 1.3. No full run was launched after this repair. |

The mixed field-removal/comment session durably retracts the real `second`
operand, preserves the note and unrelated owner identities, proves the complete
six-byte component, and restores the exact pinned revision on inverse. Measured
foreground/durable/proof times were 155/507/226 ms; its independent full oracle
was 405 ms. These are tiny public-fixture timings, not Main-scale claims.
Across the existing scale fixture, cold reopen was 181–319 ms, browse 91–125 ms,
foreground semantic dispatch 103–147 ms, durable completion 414–508 ms and
whole-project export 334–2,507 ms. The durable result is not a 250 ms save claim.
Every row decoded two instructions, visited four dependency nodes, materialized
six definitions, copied 3,367 definition bytes and reopened one semantic owner.
The exclusive save held 52–78 ms; its 196,051 object-hash bytes and 3,405 manifest
serialization bytes were fixed, not zero. Media/tool bulk reads under that lock
were zero; cold tool admission/authentication was measured separately.

Iteration accounting stays separate: no native compilation, runtime replay or
integrated rerun. The fixed-touch test took 46.48 s and authority safety controls
25.16 s. Small focused iterations repaired a fixture return shape, its temporary
native-library root and the batch action envelope before their intended negative
assertions ran; none is credited as a product fix. One stale member test now
queries the explicit owner inventory rather than assuming it in a save result.
The short transport reconnect retained completed/running gates without replay.
Earlier focused authority fixtures also performed their established full proofs;
these were not routine saves or an extra integrated qualification. No complete
coverage, arbitrary call/SCC closure, exact-diff work, engine migration or
mutable-work gate is closed by these results. Keep those audit rows open.


### Component-set acceptance findings (from `234496c9`)

| Finding / disposition | Exact proof or open exit |
|---|---|
| **Affected-owner completeness: passed for disjoint, closed canonical packages.** `restoration_current_disk._verify_components` uses the existing immutable owner-index delta; callers cannot choose a smaller affected set. It reuses unchanged certificates and includes canonical linked slices. | `tests/test_current_component_composition.py::test_normal_affected_components_reuse_and_completeness`: real Main/overlay field removals, unrelated palette, linked return view, omitted/stale negatives, reopen/selective inverse and one independent frozen full-media oracle. No local disk rebuild. Compact pins: `validation/restore-component-set-qualification.json`. |
| **Total scoped work: focused pass from `55b66b50`.** Admission now persists canonical assembly bindings in the existing immutable owner index. Ordinary verification uses selected authenticated bindings, exact owner-root deltas, and indexed certificate/file contributions; it no longer calls `plan.full()` or enumerates unchanged certificates. | `test_selected_assembly_work_separate_from_manifest_work`: 0/8/32 unrelated owners and separately links; 3 selected member records, 1 alias, 4 owner checks, 4 old/new certificates, zero full input validations. Total hash/parse/lookup/enumeration ceilings remain asserted. Fresh-process, metadata eviction, consumed-object corruption, migration and gated concurrent-save controls pass. Pins: `validation/restore-component-index-qualification.json`. |
| **Assembler/producer binding: keep.** The shared assembler executes an authenticated sealed vasm image; certificates bind its actual identity/arguments, native image, source producer and hash-validated package manifest. Source-file collision/placement checks use existing package validation. | Normal mutable-alias/mmap, stale producer/tool, wrong owner, corrupt consumed receipt, alias-placement, missing evidence and final-publication refusal controls pass. An exit failure cannot publish a complete-set receipt. Necessary single-member evidence may survive an interrupted set. |
| **Unproved input/file closure: refuse, do not infer.** External SDK/application includes, shared file ownership and moved component source entry paths are outside this incremental certificate scope. | `_closed_assembly_inputs` / `_component_evidence` and the normal negative witnesses. The full renderer/independent verification remains available. The existing mutable-tool full-builder fallback is retained and explicitly cannot supply immutable reusable evidence. No source-authority/default switch. |

The 46/52 integrated result and all other open gates remain unchanged; no integrated rerun, native build, private-media admission, target publication or Pandora change. The former full-manifest/certificate traversal is superseded in ordinary component verification; the full admission/migration/release path is retained explicitly.


Component-index follow-through (same draft, native image unchanged): the previous
complete receipt covers its exact authenticated owner-index root. A changed-key
comparison identifies the replacement set; only its old/new certificates and
source-file/ancestor cells are read. Unchanged historical certificate blobs are
not presented as newly checked data. Consumed bindings, index nodes, file cells
and certificates remain hash authenticated, including same-size corruption.
The universal coverage root cannot omit an owner. Old v1 receipt reuse refuses;
older input indexes require explicit authenticated migration. That migration
control covers an older shape under the same engine, not re-admission after an
engine change. Full freshness and input validation still have positive observer
controls on their explicit audit path.

The final fixed-touch matrix passes five rows: input validation member visits
fall from 20/60/180 to zero, owner revision checks from 9/33/105 to four, and
checked certificates from 3/11/35 to four (old and new affected pairs). Selected
assembly remains two owners / 12 bytes / one alias. Actual object hashing stays
762,931–765,520 bytes, parsing 131,490–132,118 bytes and index lookups
13,475–13,477; unrelated links do not change these figures. These are bounded
public-fixture results, not zero-work or a timing win: the indexed proof costs
more than the old smallest case and creates additional durable index objects.
Cold process + metadata eviction also passes at 0/0 and 32/32. Admission and
first native-tool authentication are separately visible. The frozen completeness
case agrees with one independent whole-media rebuild; scoped proof itself never
rebuilds the disk. A deterministically gated proof permits an unrelated comment
save, remains bound to its old revision, and refuses current/stale misuse.

**Remaining limits:** completeness here is two explicitly edited canonical
owners plus an alias, not one semantic edit propagating across canonical owners.
External/shared input closure, source placement changes and canonical composition
changes still refuse incremental reuse. Keep full release/migration proof,
mutable-authority work, prior latency/diff gates and the 46/52 integrated pin
separate. No private-media pilot or cutover is qualified. No native compilation
or integrated rerun was needed; focused fixture repairs (read-only object staging,
cross-filesystem rename, data-owner browse) are recorded separately from product
checks in the compact receipt.


### Cross-owner callable qualification (from `49b4ff44`)

| Finding / disposition | Normal-route evidence / exit |
|---|---|
| **One-hop declared register contract: focused PASS.** The existing function-summary input now carries canonical callee owner/entry, original member identity and semantic contract digest at an exact decoded caller site. Full and accepted-CFG solving consume it through the same native call transfer; external calls do not become fabricated local roots. | `test_one_callee_edit_retracts_foreign_caller_and_previous_certificate`: valid import renders `Pair_second(a0)`; one callee preserve-to-clobber replacement retracts it and matches a fresh full semantic oracle. Both concurrent caller-note and material caller-layout conflict arms pass. Historical red remains in `validation/restore-canonical-callable-semantic-red.json`. |
| **Atomic dependent publication and inverse: focused PASS.** Both owners prepare off lock using the existing solver and component stager. The same project HEAD publishes the complete cone once. The reverse caller index is part of that root, not another summary authority. | Actual HEAD replacement observer sees no callee-only accepted root. Unrelated note composes with zero native discard/retry; genuine dependency change refuses without partial publication. Fresh reopen, stale/omitted/wrong-owner certificates, coupled inverse and selective annotation inverse restore exact revisions. |
| **Owner and negative dependency guards: focused PASS for this scope.** Same address/bytes/interface under another canonical owner have a distinct binding. Missing or wider callee contracts refuse; no unknown effect is made empty. | `test_canonical_import_same_address_identity_and_unresolved_refusals`; flat/nested foreign requests cannot silently bind locally. The forged-owner publisher control recomputes a valid source candidate before testing the read-set rejection. Raw/legacy import admission refuses without a canonical resolver. |
| **Frozen reads: focused PASS.** Diff and namespace facades reuse the authenticated operation lease only after checking input/authority identity. | Current mutable session source diff names exactly operand 6, with zero analysis/full render. Existing exact total diff-work gate remains separately unqualified. |
| **Scope/performance: still limited.** This lane reconciles whole affected canonical owners, not bounded routines. Initial fixture caller/callee work is 3/2 accepted instructions and 15/11 materialized rows. Typed inputs/results, memory/alias/escape effects, phase and recursive imports require wider analysis or refusal. | Current mutable/sealed sessions, one reconciliation of a concurrent note, clean full semantic agreement, component proofs, fresh process and sealed-alias mutation control pass. No Main-scale or arbitrary SCC claim. |
| **Independent bytes: separate proof.** One synthetic frozen full-media oracle used native assembly plus captured vasm and preserved opaque/linked ranges. | Receipt records its exact historical revision and tool hashes. Later guard/query refinements use focused component/semantic checks, not a claim that the old receipt certifies a newer revision. Byte receipts still say global `cross_owner_semantic_completeness=not_verified`. |
| **Retirement / regression control.** Ordinary and coordinated saves share `ScopedComponentUpdate.stage` and the one publisher; no separate reducer, solver or persistent summary database. | Shared writer tests caught an eager empty-policy load, now removed by the authenticated canonical-empty descriptor. Two older Pair-chunk corruption adapters were repaired separately in `dd08f7ff`; neither is credited as a product behavior fix. |

Compact pins, observed session timings/work, test commands, process accounting and
exact independent oracle identities: [qualification receipt](validation/restore-canonical-callable-qualification.json).
The native ABI changed and was built once; the prior integrated 46/52 result is
historical, not requalified here. Bounded local verification 0/8/32 matrix passes
separately. Exact diff-work, broader call/SCC, mutable authority performance and
remaining retained-operation gates stay open. No integrated rerun, private media,
source authority/default, main, target or Pandora change.

### Frozen integrated qualification at `dbdf8524`

[Exact candidate receipt](validation/restore-integrated-dbdf8524-qualification.json).
One unchanged v26 normal-entry run, including the unchanged compatibility node
set, completed in **1,022.22 s**: **50/52 scenarios and 159/159 compatibility
tests passed**. The worktree and qualification inputs stayed clean/stable and
the actual engine was `11e59b3f…7b1`. The same launch environment passed reviewed
Copperline/Kickstart identity preflight; both real synthetic machine cases ran.
No engine build, fixture repair, integrated retry or production fix was made.

| Open gate / disposition | Observed evidence / next boundary |
|---|---|
| **Raw scoped-diff total work: reproduced product defect, first priority.** | Fixed-touch hash/parse bytes grow **184,762/84,867 → 209,596/97,275** with unrelated code, and **188,902/86,935** with unrelated types. No full snapshot, render, replay or native discovery occurred. All six diff clocks were below 195 ms; this does not waive work. Keep the existing routing-format counterexample and exact gate; no optional projection or another index. |
| **Mutable publication work: reproduced product defect under the unchanged authority contract.** | Under-lock media authentication grows **1,802,240 → 4,505,600 bytes**; each row also reads the **14,410,168-byte tool** under lock. Owner/project serialization remains fixed at **3,405/556 bytes**. Lock hold is 79–113 ms; total durable completion 527–611 ms. Qualify approved explicit pinned authority separately while retaining mutable currency/fallback, never substitute a watcher or pre-lock digest. |
| **Foreground latency: reproduced misses.** | Three rename saves are **430–552 ms**; two of seven local-scope plans are **255/272 ms** against 250 ms. Live browse max **134 ms**, live diff max **195 ms** and overlap remain useful current observations, not deletion of earlier misses. Next implementation needs a matched shared-route profile, not per-command timing polish. |
| **Inventory / retained coverage: stale harness bindings, still RED.** | The catalog digest still pins the pre-import `target.function_summary.add` schema. Behaviour/probe rows still bind to `retained_scoped_routes` placeholder flags, while dedicated `native_evidence_operations`, authored predicate and real raw/disk machine scenarios pass. No unmapped command or row/range catalog error. Keep frozen assertions unchanged here; qualify a later mapping change independently against the actual effects. |
| **Semantic coverage / release: explicit limits retained.** | The one-hop register import focused proof is separate and reconciles whole affected owners. Typed/memory/alias/recursive calls and arbitrary SCC closure are not established. This run's byte checks do not upgrade them; the first-green one-hop full-media receipt keeps its own historical revision. No private real-media pilot or cutover is qualified. |

The accepted disjoint live jobs had **zero discarded/retried work**; the real
conflict control discarded one job and did not retry. Useful overlap is retained
per sample in the receipt, along with source-diff oracle/omission controls.
Every required scenario executed; no prerequisite or unavailable-machine case
was hidden. The current product/work and harness identity failures remain red.
The next structural work is the existing scoped-diff representation boundary;
there is no newly exposed local bug justifying another tactical patch in this
qualification checkpoint. Authority/defaults, main, targets and Pandora remain
unchanged.

### Scoped-diff encoding comparison after `8580fb1c`

[Normal-route comparison and controls](validation/restore-scoped-diff-geometry-comparison.json).
**The active fixed-total-work gate stays RED. No production format was changed.**
Two concrete fixed-geometry alternatives were exercised through the existing
`OwnerIndex` writer/traversal, normal atomic field-plus-note save, scoped diff and
inverse in nine isolated spawned server/native processes. This is a test-only
comparison, not another index, writer or supported authoring format. Both use
real key routes and authenticating reads, without padded work or omitted checks.

| Existing-code alternative / disposition | Measured shared-path cost (base fixture) |
|---|---|
| `definition_project_index`: current compressed UTF-8 runs — **keep** pending a better coherent replacement. | 85,851 initial object bytes; 94 new save objects / 59,500 bytes; 96 file syncs; 0.68 s durable save; 81 ms exclusive lock. Unrelated code raises initial bytes to 98,267; unrelated types to 87,921. Each captured object has exactly one initial and one final read, so duplicate removal cannot close this gate. |
| Existing traversal with fixed nibble depth — **reject**, do not restore the old uncompressed writer. | 944,511 initial bytes; 471 new objects / 470,218 bytes; 473 file syncs; 2.38 s durable save; 400 ms lock. Routing bytes become constant but selected owner metadata still grows by 8/2 bytes. |
| Existing compact binary migration wire records, using the same current traversal/writer in a test adapter — **reject**, migration reader remains read-only. | 533,003 initial bytes; 1,804 new objects / 264,781 bytes; 1,806 file syncs; 7.82 s durable save; 1.47 s lock. Saves with unrelated code/types take 12.45/10.35 s. Even two bare 32-byte child identities for the 3,590 actually read branch nodes require 229,760 bytes, before any key/header/payload. Smaller JSON alone cannot fix that fanout/depth choice. |

All nine rows match clean full native source globals/selections/presentation and
the exact scoped operand/reference oracle; save/inverse restores the exact root.
Each tests stale revision, selected-node corruption and deterministic mutation
between capture and guard. Query Python traced peaks are about 15.1 MB current,
17.3 MB fixed nibble and 18.7 MB fixed binary; these include existing tool buffers,
are **not allocator counts**, and the binary traversal adapter expands slots in
memory. The receipt also retains isolated server/native process RSS high-water,
actual new disk bytes, syncs, lock work and all scale rows. Timing observers are
shared; these are comparison results, not a new latency qualification.

**Smallest remaining structural cut:** combine schema-owned hot key domains
(coordinates/families rather than the UTF-8 spelling of those fields) with
natural fixed-width operational headers for required sizes/counts/bindings.
Current fixed geometry still authenticates 3,613 → 3,621/3,615 bytes of selected
owner metadata. Changing routing alone cannot meet the frozen gate. The new
encoding must live in the existing index/group representation, retain exact
ordered/absent lookups, and prove read *and write* benefit before adoption; no
truncated digest, duplicate index, padding, warmer-cache argument or hidden scan.
This is a measured boundary, not a claim that the proposed encoding is proved.

The ten existing read-set controls pass separately (21.92 s), including normal
raw/disk corruption/race/omission guards, stale backend/input/owner and copied-store
fresh reopen with exact inverse. The comparisons start fresh before admission;
they do **not** qualify a new saved-format reopen/migration. Default canonical
rules deliberately reject the counterfactual unary geometry. A future format
needs explicit versioned migration, not a constant flip. No new concurrency
claim, native rebuild, integrated run, full-media gate, authority/default/main,
private-media, target or Pandora change. Mutable authentication, foreground
latency and stale retained bindings remain separate open gates.

### Combined schema-key/header cut after `9c80d2c2`: rejected; next gate profiled

[Measured cut and fallback profile](validation/restore-combined-schema-codec-comparison.json).
The **same scoped-diff total-work gate remains RED**. One combined design was
implemented only as an opt-in test fixture around the existing index traversal,
object store and atomic publisher. No production encoding or default changed.

The prototype binds a versioned key domain in each immutable index descriptor:
compact fixed coordinate/interval fields, explicit source-family IDs with
lossless suffixes, and existing compressed UTF-8 for arbitrary mixed-key maps.
Version-tagged selected headers retain all nested meaning, with naturally
fixed-width integer/count/size fields, binary digests and 16-child pages. It
contains no original payload, source text or native cache. Default readers
refuse this wire/domain version; it is not an automatic migration reader.

| Representative normal save/diff | Current compressed encoding | Combined prototype |
|---|---:|---:|
| Consumed immutable objects | 159 | 223 |
| Initial authenticated bytes (same again at guard) | 85,851 | 99,014 |
| Actual parser input bytes | 80,201 | 92,834 |
| New save objects / bytes | 94 / 59,500 | 113 / 50,695 |
| File syncs / exclusive lock | 96 / 79 ms | 115 / 137 ms |
| Observed durable save | 0.615 s | 0.920 s |

Actual index calls decrease slightly (10,185 → 9,844), but that does not offset
more unique I/O objects, parsing and durability barriers. Selected page/header
bytes increase from 72,450/3,613 to 89,096/4,143. Python query traced peak rises
about 245 KB; isolated server/native RSS high-water rises about 920 KiB. These
are not allocator counts or cache-miss measurements. Query timing is noisy and
not used to credit the design: the stable absolute work regression rejects it.
**No unrelated-growth variants were run after base-cost rejection.**

The normal route passed actual field-plus-comment save, scoped operand/reference
comparison with untimed clean full source, captured-node corruption, stale query,
post-capture race refusal and exact inverse. A cheap separate control covers
ordering/floor/absence, arbitrary Unicode/NUL fallback, held old index view,
nested cold meaning and truncated/trailing/unknown-version refusal. New-format
saved reopen, lease/concurrency/migration/crash and full byte qualification are
explicitly **unexecuted**, not waived: this counterfactual failed before adoption.
Its test-only module is reproducibility scaffolding with no production caller;
never dispatch normal saved roots through it or count its green round-trip as
a green replacement gate. Current and old migration readers remain untouched.

**Evidenced blocker / disposition:** compact textual keys and complete tagged-map
headers do not by themselves recover the extra objects imposed by fixed typed
paths. Do not iterate more fanouts, padding or caches. A future shared record
layout must first demonstrate fewer real selected routing objects *and* smaller
header decode footprint, with its own explicit version/migration proof. Keep the
current representation until it does.

Following the requested stop rule, the next tracked foreground gate was profiled
through existing `rename` and `retained_local_scope_plans` scenarios. Both retain
correctness. Three actual rename jobs each materialize **55 definition rows**,
reconcile the **whole 9-instruction/28-byte accepted CFG**, and replan **12 source
selections**. Both CPU-profile modes observe six full `authenticate_objects`
passes and 318 index puts. The planner performs repeated snapshot/index reads
and explicitly scans complete label/declaration lists for namespace collision
proof (`restoration_current_scopes.plan`). Investigate the rename's actual symbol
read/write cone before another fast path; retain global collision and mutable
publication guards. This is a source/job-counter finding, not permission to
substitute strings or drop the native resolver.

Instrumented profile clocks are not latency qualification. The first pass used
scope observers (63.34 s); one rename-only CPU pass omitted those observers
(16.42 s). Async cProfile entries include self/cumulative anomalies; the receipt
marks that limit, never adds cumulative costs or promises a derived saving.
The unchanged integrated 430–552 ms rename and 255/272 ms local-scope outliers
remain the timing baseline. Early prototype repairs (shared empty identity,
optional absent families, inverse value/list lookup) and repeated setup are
itemized. No integrated rerun, native build, new independent full-media gate,
private media, authority/default/main/target/Pandora or merge change.

### Rename publication read set after `9c60784f`

[Red/green, fixed-touch samples and guards](validation/restore-rename-publication-readset.json).
**Rename's 250-ms and bounded-work gates stay RED.** Scoped-diff work is explicitly
parked; neither rejected codec is active. Local-scope latency and coverage-map
repair remain separate work.

The normal rename path now carries the existing `ObjectAccess` payload read/write
set through `CurrentDefinitions.prepare_update` to the same atomic publisher.
It removes a second complete owner-inventory walk under the lock, not the final
authentication: consumed and newly written payloads are force-checked, staged and
consumed metadata keep their existing guards, original/tool checks remain, and
HEAD changes only after the same final publication guard. This API requires its
active object/root/resource frame and refuses preparation used after that frame
ends. There is no cache, alternate command, second writer or changed authority.
Other producers without a qualified set retain their full-authentication path;
that fallback is still required, not a retired duplicate.

| Unrelated work held outside the renamed symbol | Full-publication control | Carried-set sample |
|---|---:|---:|
| No added code/types: full owner inventory passes | 2 | 1 |
| No added code/types: actual durable CLI save | 598 ms | 471 ms |
| 64 added code routines: actual durable CLI save | 1,521 ms | 1,352 ms |
| 16 added types: actual durable CLI save | 721 ms | 664 ms |

These are matched samples, not a statistical speedup or latency qualification.
The final frame-guard/independent-byte fixture repeated at **596 ms**. Actual
payload authentication bytes slightly increase (42,551 → 45,015 in the base
pair) because the carried proof includes writes too; no byte/work counter is
excluded. The deterministic reduction is **two full inventory traversals to
one**, across all three variants. Native reconciliation and first materialization
remain whole-owner: **55 → 631 rows** with added code. This does not satisfy a
fixed-touch semantic work claim.

**Why no analysis-free name patch:** source operands expose positive
`has_target`/`target_offset`/`target_symbol`, but this layout lacks complete bounded
symbol-to-consumer and global-name-absence proofs. Declarations can share an
ordered `other` chunk. Authored storage names, runtime aliases, generated names,
local scope and asset names do not have interchangeable contracts. Native label
reduction/source planning therefore remains in use; no token substitution or
claim that a spelling change cannot affect meaning is introduced. A bounded
presentation-only lane needs those complete accepted dependency/namespace
contracts first. Archive-specific behavior was not separately qualified here.

Focused controls prove clean same-engine dependent source and fresh reopen,
exact inverse, consumed/written/metadata corruption refusal, unregistered
reference rejection, stale and global collision refusal, and a real conflicting
foreground inverse. A gated normal rename also accepts an independent comment
without losing it. A linked-view rename updates canonical Main only, preserves
the same-address overlay and every unrelated export file, matches clean native
source, reopens in a new process, rejects wrong-owner inverse and restores the
exact original project/export. One independent frozen **public raw component**
vasm/native byte check passes; it is not a full-media or global semantic proof.
Its existing receipt does not carry a vasm executed-image digest; no stronger
release identity claim is added.

The first collector duplicated metadata authentication and was slower; final
code carries definition payloads while keeping the mandatory metadata/final
resource guard. Observer/fixture repairs (canonical unused types, actual rendered
comment, normal export parameters and complete disk policy) are itemized rather
than credited as product fixes. No integrated rerun, native rebuild, original or
private media, default/main/target/Pandora or merge change.

### Name-cone prerequisite blocked; evidence mappings repaired after `cc090b58`

[Executable blocker / frozen red](validation/restore-name-cone-and-mapping-red.json).
Two normal-route rename controls pass as **blocker evidence**, not a bounded
rename qualification. A two-reader label has two real reference pages; a partial
page omits a consumer. The existing query visits **4 → 132 source-selection rows**
with unrelated code while its two expression references stay fixed. A real
occupied global name has **zero** reference hits, yet native rename correctly
refuses it. An already-authored global's spelling change updates both references,
compares with clean source, reopens and undoes exactly, but still materializes
**22 → 598 definition rows**. Dropping one changed operand fails the full result
oracle. Positive identity/reference rows alone are not a bounded complete
consumer/declaration and namespace-absence certificate.

Stop rename changes here: implementing that missing proof would need a new
source-definition projection/layout decision. No generic index, store/format
work or string substitution is authorized by these observations. The existing
safe native fallback, timing and scaling reds stay visible. Work moved directly
to the queued mapping repair after this executable checkpoint (`341381c5`). Its
normal-route assertion first failed against v20: behaviour/probe pointed at
obsolete placeholder flags. Those historical bytes remain frozen.

**Mapping disposition: focused repair passed, not integrated qualification.**
[Exact evidence](validation/restore-native-evidence-mapping-repair.json).
Versioned retained/coverage v21 binds behaviour/probe to the actual assertions and
normal successful requests from `native_evidence_operations`. The real scenario
observed three behaviour and two probe successes, native modeled-word/return,
review/freshness, frozen verified-byte and negative-limit/undo effects. Removing
each required assertion or the successful request, or leaving only legacy-phase
requests, keeps its group red. Machine raw/disk and authored semantic review
remain separately required; Pandora specialists stay intact/outside Restore.

The `target.function_summary.add` catalog pin was refreshed only after actual
local caller effects and canonical-import save/reopen/inverse, independent note,
same-address wrong-owner and unresolved-contract controls passed (**21 focused
branch/catalog tests**). A pending stale digest was the sole failure during the
initial 37-pass mapping/contract check; the final **37 controls pass** after the
digest-only refresh. Exactly two retained groups, two operation bindings and one
command digest changed. No surfaces were removed/excluded; all **74 compatibility
nodes** and v26 workflow cases/budgets/concurrency rules remain unchanged. The
historical history/regenerate transition assertion now pins its v20 transition;
a new exact v21 predecessor/delta control covers this repair.

No integrated scenario/compatibility sweep was rerun, and the previous pinned
50/52 result is not retroactively green. The bounded rename/source-name graph,
parked scoped-diff work, mutable authority, timing and real-media/cutover gates
remain open. No production analyzer/writer, native build, store/format, private
media, default/main/target/Pandora or merge change.

### Paired current disk-scale authority qualification

From `856e70ef`, unchanged native `11e59b3f…` (14,410,168 bytes):
[focused receipt](validation/restore-paired-input-authority-qualification.json).
The existing scale scenario now runs mutable then explicit
`sealed_media_tool_v1` on the **same physical synthetic project**, with the same
original hashes, six-byte reader, field removal, clean semantic reference,
complete exported file/hash inventory and exact inverse. Each mode opens in a
fresh spawned process. The old standalone sealed-only test is superseded by this
paired witness; the integrated mutable case and its evaluator remain unchanged.
No production implementation, authority default or acceptance score changed.

| Check / audit disposition | Observed result |
|---|---|
| **Explicit pinned ordinary work: focused PASS.** | At 0/8/32 unrelated owners and separately 1,802,240/2,703,360/4,505,600 media bytes, all ten saves visit **2 instructions / 4 dependencies**, copy **3,367 definition bytes**, and materialize **6 definitions / 1 semantic owner**. No history replay, whole-owner document, unrelated saved chunk or whole-CFG save. Media/native guard counters are active and positive. |
| **Mutable authority: RED retained, not retired.** | Per completed save, **1,802,240 → 4,505,600 media bytes** and **14,410,168 tool bytes** still read/authenticate under lock. Same evaluator returns `whole_image_hash_under_writer_lock`. Sealing returns no bounded-work failure; actual media/tool reads and hashes under lock are **zero**. Selected component hashing remains about **196 KB**, owner serialization **3,405 B**, project validation serialization **556 / 1,268 B** mutable/sealed; these are not claimed zero. |
| **Actual normal request latency: measured, no budget waiver.** | Mutable foreground dispatch **146–165 ms**, browse **136–174 ms**, durable **551–616 ms**. Sealed dispatch **120–183 ms**, browse **97–120 ms**, durable **331–382 ms**. Mutable lock hold **75–95 ms**, sealed **53–104 ms**; the 32-owner sealed outlier is retained. Complete 32-owner export is **3.15 / 3.21 s** mutable/sealed. This is one ordered matched run, not a statistical speedup or a local-export claim. |
| **Admission / true restart: explicit cost.** | Initial one-time mutable migration **0.88–2.27 s**; saved-project open **85–109 ms** then explicit sealed transition **153–198 ms**. Those different operations are not compared as a migration speedup. Scale cold state requests take mutable **245–352 ms**, sealed **182–336 ms**, excluding server startup but including CLI startup. A separate base-session restart through rendered semantic read takes **692 / 461 ms** total, including **357 / 283 ms** server startup. Fresh sealed open re-authenticates original/tool bytes; cold input-definition validation grows **843,400 → 4,196,052 B** with owner count. Cold admission/recovery is not hidden in a warm-only claim. |
| **Concurrent save / real conflict / undo: focused PASS.** | In both modes foreground browse and an independent note finish before a genuine native propagation gate releases. The original field job then saves with **0 discarded / 0 retried**, one native invocation. Fresh reopen sees numeric operand plus note; selective inverses restore the exact root/source. A same-field accepted inverse during propagation causes explicit **conflict**, one discarded job, no retry, preserving the foreground revision. Sealed live browse **97–113 ms**; combined browse-plus-note durable **267–337 ms**, still above 250 ms. First-session dispatch outliers under concurrent test load remain in the receipt. |
| **Identity / interruption / exact frozen proof: focused PASS.** | Live same-size original/tool alias mutations do not change admitted sealed execution, and mutable fallback refuses them. Fresh processes separately refuse changed tool, changed media and missing media; restored exact bytes reopen, and an equal-byte tool at a new path reopens after fresh loading. Live tool binding switch, falsely claimed tool identity, wrong expected media hash, kernel writes, interrupted/unavailable admission and stale old-authority review all refuse. **One** normal frozen synthetic build/review compares complete regenerated media to originals; no full media build per scale sample. |

Eight focused cases pass. The first paired run (98.31 s) reached both semantic
verdicts but failed on a **test observer** missing-zero key: image hashing emitted
no key when none occurred. Zero initialization was added only inside the active
exclusive-lock observer; the mutable positive hash control still proves it sees
real hashing. The final paired run took **95.83 s**; live-session final **15.58 s**,
lifecycle four controls **11.45 s**, transition two controls **4.55 s**. Initial
live session was **16.86 s**; one small rerun added process-start timing, no media
rebuild. No native compilation or integrated/compatibility sweep. The existing
pin/result remains historical, not retroactively green.

This qualifies the approved opt-in authority for this fixed-touch lane, **not**
a default switch or complete replacement. Mutable currency work, parked raw
scoped-diff work, rename/local-scope latency, wider call/SCC semantics,
migration/retirement and private-pilot/cutover gates remain. The matrix did not
independently vary link count or qualify new cross-owner semantics. No private
media, main, target, Pandora or merge change.

### Local-scope planning: repeated row work removed, latency remains red

From `2ec42acb`, unchanged native `11e59b3f…` and v26 **250 ms** budget:
[focused measurements](validation/restore-local-scope-read-reuse.json).
`restoration_current_scopes.plan` reconstructed an already checked owner through
`_inspect` when making its rename proposal, queried unused review notes, and
repeated the namespace owner/boundary/policy work even when both were the very
same snapshot object. It now carries that checked row into the existing
row/action/element payload validators. Different archived namespaces still get
independent checks. Full global-label/declaration collision evidence, headers,
native instruction boundaries, enabled commands, final HEAD and operation-frame
input authentication remain. No new cache, index, renderer or operational path.

| Finding / disposition | Exact evidence |
|---|---|
| **Duplicate planning work: fixed, narrow shared cut.** | Current-namespace label reads **5→3**, policy-label reads **6→3**, index lookups **1,551→879**. Archived-namespace label reads **5→4**, lookups **1,551→1,277**. Recorded baseline fails the new work assertion. Authenticated bytes remain **100,830 / 111,374** current/archived; this is reduced traversal/plumbing, not eliminated authentication or bounded namespace absence. |
| **Latency gate: RED preserved.** | Original three unprofiled/scoped warm samples **158–181 ms**, revised **147–174 ms**; first request **169→174 ms**, so no general stopwatch speedup claim. The actual unchanged normal planner case passes correctness but still has **314 / 505 ms** fresh-process outliers. A focused child-process observer measures **404 ms = 217 ms server + 186 ms outside**; its cold request does not first call state/inspect. Cold loading reads **14,410,168 native-image bytes** and the unchanged mutable checks read **28,820,336 tool bytes**. Warm transport/CLI remains roughly **74–112 ms**. Server startup is explicitly outside these request clocks. |
| **Evidence/namespace safety: focused PASS.** | Existing normal raw/disk case passes exact proposals, zero mutation, fresh reopen, prior namespace, linked/overlay/wrong-owner and global collision refusals, concurrent save during held plan and explicit stale refusal. Extra normal controls cover a declaration-only collision, same-size corruption of actually consumed global evidence after planning but before return, new-read corruption refusal, retained old immutable rows and exact restoration. Accepted-source read failure still propagates. |

The remaining cold request cannot be certified below 250 ms by this reuse cut.
Do not begin another namespace/index representation or mutable-authority change
from these observations. Global absence remains a separate representation
boundary; cold tool/command initialization and real CLI/transport costs remain
visible. Explicit pinned qualification, mutable default/red, rename, parked raw
scoped-diff work and integrated score are unchanged.

Process costs: baseline **4.88 s**, initial two focused tests **5.99 s**, added
cold observation **7.21 s** (correctly red only for latency), guard control
**4.92 s**, selected existing normal case **18.24 s** / driver **19.77 s**.
One guard fixture first failed before mutation because objects are read-only;
explicit synthetic permission/byte restoration fixed the witness (**4.07 s**
failed attempt), not production behavior. An initial stdin driver could not
spawn a fresh process; the actual existing module CLI was then used. The case's
one public raw frozen rebuild remains separate from planning. No native rebuild,
integrated rerun, private media, authority/default/main/target/Pandora or merge
change.

### Shared request boundary: causal comparison, no new gate pass

[Matched current evidence](validation/restore-shared-request-boundary-evidence.json)
from `504205fe`, unchanged engine `11e59b3f…`, reuses the pinned planner, rename,
read-set, persistent-client and paired-authority receipts. One focused normal-route
comparison adds only the missing same-project CLI/live-client distinction:
**12 samples**, raw mutable / disk mutable / explicit sealed disk, existing local
namespace fixture and existing 44-byte data-label rename/diff fixture. Each
transport gets a fresh server; admission, server start, first authenticated
access, repeated reads, dispatch and durable completion remain separate. No
cProfile, native rebuild, integrated run, new service or production code change.

| Cause | Matched observation / limit |
|---|---|
| **Client lifetime, real fixed cost.** | Typical fresh-CLI read remainder **80–130 ms**, existing live `RestorationClient` **1–7 ms**. CLI repeats the app-contract handshake per process; live client does it once. Server startup separately costs **279–399 ms**. The live client does not remove first project admission: initial raw state **81–269 ms**, disk **103–367 ms**, with a **259 ms** sealed-live first-state outlier retained. Direct HTTP is the existing client shared by CLI/MCP, not a measured MCP SDK round trip. |
| **Authority, separate from transport.** | Mutable current requests still read **28,820,336 tool bytes** in either transport. Disk plans additionally read **3,604,480 media bytes**, diffs **1,802,240**. Explicit sealing makes repeated operation media/tool auth bytes zero, while cold state still loads/authenticates originals and tool. Same-project CLI/live pairs are exact; cross-authority projects here are independently instantiated. The earlier same-media paired receipt remains the authority causal control. No default or mutable check waived. |
| **Source demand, not solved by a live client/pin.** | Raw diff remains **464 index lookups / 167,956 hash bytes**; disk **584 lookups**, **196,152 mutable / 195,078 sealed hash bytes**. Plans retain **879 raw / 1,428 disk** lookups and complete namespace proof. Rename still materializes **55 rows**, supplies **9 accepted instructions / 28 bytes** to whole-owner reconciliation, and replans **12 selections**. These are input counts, not invented per-visit counters. |
| **Durable result, not dispatch.** | Raw rename CLI/live **573/379 ms**, disk mutable **648/405 ms**, sealed **1,357/339 ms**. The sealed CLI dispatch **469 ms** outlier is retained; no speedup factor is inferred. Faster live completion makes **11–13 polls** versus CLI **4–5**, but every poll has zero media/tool authentication and explicitly remains historical evidence. Both transports observe the real changed operand/diff and exact inverse. |

**Next shared boundary: the retained-operation contract at the existing live
Restore entry.** The official HTTP client already removes the common process
floor, but `restoration_mcp.restoration_query` cannot express a revision-pinned
`source_diff`, and that facade has no local-scope planning operation. This is a
source/schema-confirmed gap, not a new SDK effect qualification. Use one canonical
retained operation definition/routing model for the current client/adapters,
not individual caches or another client/writer. Before integration, run the same
existing planner and working-session effect/diff assertions at the actual worker
entry and pin its missing interaction red; require exact owner/revision, conflict,
undo and invalid-input controls. Keep the existing cold CLI/server 250 ms test
independent. A live pass must not replace that red sample.

There is **no newly proved safely redundant mutable authentication** to remove.
The frame's entry/return checks cover different moments; the historical completion
path already avoids current-source work. Cold planner **404 ms**, rename's missing
complete name/consumer and namespace-absence proof, and raw diff's variable
routing/header work remain separate blockers. Do not reopen rejected encodings,
weaken validators or infer an all-gates solution from the live numbers. The hand
maintained facade/catalog duplication is a **replace-after-contract-proof** audit
item; no callers, specialist tools or migration paths are deleted now.

Process accounting: the diagnostic comparison passed in **27.98 s**. Two short
setup attempts (**3.79 / 3.76 s**) tried to combine the namespace fixture with an
unqualified imported-local rename; those failures receive no behavior or speed
credit. The final comparison instead reuses the already-qualified global
`original.s` data-label rename and the existing planner fixture separately.
No private media, full rebuild, score/authority/default/main/target/Pandora or
merge change. The opt-in pinned result remains narrowly passed; all earlier red
latency/work and integrated qualifications retain their pins.

### Worker retained-operation parity: executable red before adapter integration

[Red checkpoint](validation/restore-worker-operation-parity-red.json), from
`62d332a2`: six actual SDK/stdio cases fail at unknown tools for local planning
and exact two-revision source diff, across raw, mutable disk and explicit pinned
disk. All three diff cases first complete the existing rename and read its actual
changed operand through the worker entry. These are missing interactions, not
missing schema-discovery credit. The test then requires canonical-result parity,
historical selection after inverse, stale/current claims, wrong-owner/overlay
isolation, exact undo and new worker readback. Native/service/writer, mutable
checks, all cold/latency and broader semantic/work gates remain unchanged.

### Worker retained reads: focused red → green

[Qualified evidence](validation/restore-worker-operation-parity-qualified.json)
follows the pushed test-only `4c916940` red: **6 unknown-tool failures → 6 actual
SDK/stdio passes**, plus **4 existing focused transport/durable-edit controls**.
`restoration_mcp` adds only two typed read methods (**35 lines**) forwarding to
the existing `plan_local_scopes` and `query(kind=source_diff)` service operations.
No analyzer, validator, writer, cache, store or HTTP route was added. A dedicated
source-diff method keeps two selected revisions mandatory without relaxing the
ordinary query's current-revision/limit signature. Both methods preserve server
validation and existing read-only tool annotations.

**Closed narrowly:** raw, canonical mutable disk and explicitly pinned disk.
Full worker plan/diff responses equal canonical normal results. Planning from an
older namespace after a real independent comment retains that namespace while
requiring the new current root; stale old-root and missing namespace refuse.
Rename completes through the existing worker writer, changes the real operand,
then undoes to the exact base. The historical selected diff remains valid after
undo, while a stale current claim or omitted selected revision refuses. Wrong
canonical owner/overlay planning refuses; explicitly selecting the valid overlay
for diff yields only its empty isolated result. A new worker process reads the
saved inverse. Ordinary replay/discovery counters are zero. This is not a claim
that all other facade operations or broader semantic scopes are qualified.

Actual worker tool clocks: initial/moved plans **29–97 ms**, changed/historical
main-owner diffs **38–67 ms** (isolated overlay **17–52 ms**, kept separate).
One-time public fixture admission **604–964 ms**, explicit pin transition and
worker startup are separately retained; SDK/stdio startup **685–1,068 ms**.
SDK rename dispatch and exact durable result remain separate; durable
**436–507 ms** here still does not meet a 250 ms lexical-save goal. Underlying
server is already admitted; these are not fresh CLI/server cold samples.

The test-first run took **16.61 s**, first green **26.15 s**, strengthened final
**29.72 s**, and four existing focused controls **16.63 s**. Final controls add
historical namespace selection, mandatory revision refusal and zero ordinary
replay checks; no native recompilation, export, full rebuild or integrated run.
The entry gap for these two operations is closed. Existing fresh 250 ms red,
mutable authentication/default, broader rename dependency/excess-work and raw
scoped-diff gates retain their prior pins. No private target/media, main/default,
Pandora, target publication or merge change.

### Rename scope: missing complete membership invariant, no fast permission

[Exact boundary/evidence](validation/restore-rename-complete-scope-boundary.json)
from `1f40f72b`, unchanged engine `11e59b3f…`. Four focused cases pass: two
existing scaled name-cone cases plus two decisive source-writer controls.
No production code or bounded rename lane was added.

* Code-root admission/retraction changes actual consumers **[0] → [0,8] → [0]**
  while the referenced label's authenticated cell remains **identical**. Ordinary
  rename updates both real operands, matches clean analysis and undoes exactly.
* A concurrent normal equate save occupies the proposed destination name with
  **zero inbound references**, also without changing that target label cell.
  The gated pending rename explicitly refuses; the foreground namespace save,
  clean source and exact inverse survive. The existing broad guard is safe.
* With two touched consumers fixed, unrelated code **0→64** increases reference
  query selection rows **4→132**, rename materialized rows **22→598**, and
  accepted CFG inputs **3→131 instructions / 10→266 bytes**. These are measured
  input/row counts, not copied-byte or native-visit estimates. The bound stays red.

The writer audit pins actual functions/hashes in the receipt. Broad/control
changes use native `capture_source_definitions`; scoped type writers replace
instruction `symbol_accesses`, expressions and declarations; view ownership
tracks selected kind-1 expression cells; region/call propagation replaces its
source outputs. Those ownership models correctly support their own retraction,
but none asserts a complete symbol-wide use/name universe. `_source_references`
intentionally filters physical-xref modes and scans tables: it is not a rename
identifier-use or namespace-absence certificate. Native package naming also
consumes declaration/runtime/storage labels and asset/fixup/overlap conditions.
Those latter paths were inspected, not newly qualified by this tiny fixture.

**Specific missing invariant:** every admitted source producer must publish an
exhaustive, revision-bound contribution of identifier uses **and namespace
definitions**, including empty/unknown cases, with canonical symbol identity
separate from spelling/physical-target availability. Add/remove/reinterpret must
atomically replace that complete contribution. The current target-cell hash,
positive hit pages, source-site expression owners and negative *type* lookup
proofs do not establish it. Binding the whole prior root is safe, but loses reuse
on unrelated changes and does not meet bounded work. Full source information is
not lost: existing definitions remain sufficient for full native reconstruction.

**Smallest coherent replacement boundary:** the existing native source-program
construction/capture and its current-definition records, not a second reverse
index. Record the complete supported identifier/name contributions there; make
all broad/scoped/view/region/call and inverse writers replace their owned
contribution with the output in the same component publication. The emitter and
rename proof must consume that same source definition truth. Disposable lookup
indexes may accelerate it but cannot grant completeness independently. Unknown
aliases/contexts/asset roles or old records lacking the contract keep the broad
fallback. Then qualify the bounded rename with omitted-use, reader add/retract,
namespace race and scope negatives, fixed-touch scale, clean source and **one**
independent frozen byte oracle. This is a source-ownership/API cut, not permission
to retry the rejected scoped-diff codec designs or add a best-effort map now.

The new consumer control took **12.13 s**; the existing scaled cases plus namespace
race **26.27 s**. Clean native comparisons ran only at relevant changed/retracted
states. No native compilation, integrated run, media/rebuild gate or new byte
claim: no production transformation changed. Existing ordinary rename's pinned
byte proof and every auth/default/latency/fallback gate remain. No private media,
main/default/target/Pandora or merge change; draft test/evidence checkpoint only.

### Native identifier contributions: exercised partial source-record boundary

[Contract and measured receipt](validation/restore-native-source-identifier-contributions.json),
with [frozen red](validation/restore-source-identifier-contract-red.json) at
`a3e1c668`. Native capture now embeds identifier contributions in its existing
instruction and label records. Simple same-section physical label uses carry a
symbol identity separate from spelling; `self` means the enclosing authenticated
canonical owner. Complete-empty and unknown are distinct. Local/storage/platform
or ambiguous domains remain unknown. The global contract is **always partial**:
expression/declaration/runtime-alias/packaging and effective composed-source
consumer coverage is unqualified. **No bounded rename permission was enabled.**

Admission and the existing atomic component update validate the changed records
with the same native classifier. Missing/stale/foreign-owner/foreign-namespace
contributions and coverage promotion refuse before publication. Broad native
capture, code-root add/retract, normal rename, exact inverse and scoped field
reinterpretation are exercised. Scoped type/routine writers now replace the
instruction and its native contribution together; the field test caught the
previous split replacement. Old unmarked records remain unqualified; an exact
trusted inverse may restore that legacy shape. This does not waive engine
identity or admit an old engine's state under the new binary.

Focused final evidence: **14 contribution tests**, **10 emitter/worker controls**,
and **2 consumer/namespace safety controls** pass (38.43 / 29.78 / 17.47 s;
independent processes overlapped). A separate final frozen lifecycle/independent
byte check passes in **6.96 s**, with clean-source/reopen and exact undo. The
concurrent namespace occupation still refuses safely. These are focused public
synthetic raw controls, not disk/linked or real-game qualification. The retained
ordinary broad fallback and all prior integrated red pins remain authoritative.

Measured added storage: the public fixed-touch fixtures with 0/64 unrelated code
roots add **1,026 / 25,250 serialized bytes** versus identical definitions without
these fields. One native validation requests a **4,200-byte JSON arena** and
**194-byte output**, uses a **5,216-byte planned record**, and visits 2 display
operands; the resulting Python contribution retains 1,312 bytes by the existing
size estimator. No solver-node storage was added. These are not total allocator,
process-memory or cache-miss measurements. Existing JSON assembly owns the
capture additions; no per-use heap objects or second reverse index were added.

There is **no fixed-touch saving yet**: normal rename still materializes
**16 → 592 rows**. Whole-operation immutable writes are **63,513 → 75,260 bytes**;
lock hold **83 → 394 ms**, semantic-job elapsed **468 → 1,830 ms** in these
instrumented overlapping runs. Those counters include the broad operation and
cannot isolate contribution overhead. This checkpoint establishes a producer
contract, not a latency improvement or complete namespace proof.

Retirement/disposition: retain broad reconciliation and unknown handling until
all effective source producers atomically replace exhaustive contributions in
the same owner/root publication. The two scoped adoption sites now share one
record replacement helper; no alternate writer, scanner, cache or post-save
index exists to retire. Next closure must qualify remaining producer families
and canonical disk/linked contexts before any complete consumer claim. Do not
infer namespace absence from this partial record set. No integrated rerun,
private originals, main/default/target/Pandora change or merge.

### Mixed native source universe: bound red; no further partial metadata

[Normal-route test](../tests/test_current_rename_mixed_universe.py) and
[pinned evidence](validation/restore-mixed-source-rename-universe.json) on
`f90204b7`, unchanged native engine `783acd0e…`: **3 controls pass; 2 bounded-work
assertions fail** in 37.49 s. No production implementation or extra contribution
fields were added. This is a deliberately red acceptance boundary, not an
improvement or replacement qualification.

The public raw owner actually emits `lea Values(pc),a1`, `dc.l Values`, the
nominal `Pair_second(a0)` expression and `Pair_second RS.W 1` / `Pair_SIZEOF`
declarations. Native construction produces the non-instruction kind-4 pointer
expression through `plan_rendered_structured_pointer_expressions`, then
`derive_rendered_pointer_declarations`; nominal definitions go through
`plan_asm_layout_symbol_once`. Their real captured records are asserted before
rename, so this is not another instruction-only positive fixture.

**Omission control:** remove just the source-offset-12 data expression from a
throwaway captured definition, leaving every instruction contribution, label
contribution and declaration unchanged. The partial identifier validator passes;
the existing emitter loses `dc.l Values`, and the exact source oracle rejects
the difference. Nothing is published. This is not an input-authentication bypass:
the test explicitly reseals/re-admits its throwaway source bundle to isolate the
producer-completeness question. The advertised contract remains partial. It
cannot serve as the complete consumer or namespace certificate.

The retained broad rename changes **both** instruction and data consumers,
preserves nominal declarations, matches clean native analysis after independent
reopen, and restores the exact original revision/source on undo. Its changed
revision passes one independent frozen original-byte check. A deterministically
gated rename allows foreground browse/comment save and preserves the comment
through selective inverse; a concurrent equate occupying the destination causes
explicit refusal without losing the foreground save. These passing controls do
not make the bound green.

With touched outputs fixed and 0/64 unrelated routines, normal rename still
materializes **22 → 598 rows**, gives the native solver **3 → 131 instructions /
10 → 266 input bytes**, hashes **522,771 → 3,292,288 object bytes**, and parses
**151,139 → 919,434 JSON bytes** in its semantic-job phase. Immutable writes are
**70,654 → 81,368 bytes**, lock hold **69 → 411 ms**, and semantic-job elapsed
**411 → 2,101 ms**. Full per-phase measured work is in the receipt. Allocation
counts/peak native memory were not available in this observer; no such reduction
is claimed. The prior contribution cost remains unchanged. No fast candidate
exists to justify an A/B improvement claim or to enable the lane.

**Disposition / coherent replacement boundary:** current expression records
retain physical targets where available, but `expression`, `target_symbol`,
`base_symbol`, operand decoration names and declaration names still duplicate
spelling. Nominal declarations do not have uniform canonical symbol identity.
Existing source-site ownership handles retraction; source-page expression
buckets and the non-layout declaration `other` bucket do not certify a complete
symbol consumer set or an absent destination name. A guard assembled from these
records must enumerate the owner or trust an incomplete set. More per-row
metadata alone would add cost without removing that work.

Replace that representation at the **existing native accepted-source-program**
boundary: typed symbolic references to canonical owner/namespace identities and
one authoritative symbol spelling/namespace definition, consumed by the same
emitter. All admitted native producers must publish/retract their namespace
claims and typed references with their source outputs in the existing atomic
root, including explicit unknowns; no post-save scanner or independently trusted
lookup may grant completeness. Qualify versioned admission and the changed
writers before permitting bounded rename. An incremental secondary lookup can
be disposable, but cannot repair missing authoritative references. This is the
smallest coherent design cut identified here, not an implemented migration or
permission to start another storage experiment. Retire copied-spelling and
partial-contribution duplication only after the replacement covers its callers.

Keep the broad fallback and all disk/package/alias contexts unqualified for this
lane. No native rebuild, integrated rerun, private originals, source-authority,
main/default/target/Pandora change or merge. Iteration cost was one 19.87 s focused
run (both intended work reds plus a test-only context-manager mistake), a 2.15 s
fixed omission control, and the 37.49 s frozen run; only that last run requested
the independent changed-byte proof.

### Canonical source symbols: implemented native/component/emitter slice

[Implementation evidence](validation/restore-canonical-source-symbol-program.json)
and the existing [mixed-owner harness](../tests/test_current_rename_mixed_universe.py).
The final engine is `e8dd422a…`. **Six cases pass; the two original total-work
assertions remain red** (48.99 s). This closes the representation/emission slice,
not the normal bounded rename gate. No new command, service, scanner or writer.

* Native accepted-source capture interns the winning physical/nominal names into
  one owner/revision-bound definition table. Typed expression, declaration,
  label and instruction slots reference it; persisted consumer fields no longer
  carry another authoritative spelling. Canonical capture does not emit the old
  partial identifier metadata. The legacy format remains the default/fallback.
* Custom-layout declarations now retain the real native type/field producer
  identity. The existing header emitter consumes its admitted spelling instead
  of regenerating a competing field name. Literal constants remain literal;
  unsupported expression/body/alias producers refuse this representation.
* Existing component admission, prepare/update, atomic publication and inverse
  persist the records. The same emitter resolves names into temporary C DTOs.
  Two symbol-definition changes update the instruction, `dc.l` expression and
  nominal field declaration with **unchanged consumer records**, matching the
  clean native source. Independent reopen and exact undo pass. A prepared save
  composes with an independent comment and its inverse preserves that comment;
  stale saves and namespace collisions refuse.
* Native resolution rejects missing/duplicate slots, foreign owner/namespace,
  stale physical/nominal origins, copied named alternatives and unclaimed
  definitions. The original byte-local instruction check is retained. Nominal
  ordinals bind the exact semantic policy (comments excluded); changed policy
  requires re-admission rather than silently reinterpreting old identities.

The final saved revision has an independent exact-byte receipt `36597d42…`.
Earlier `7849…` (pre-policy-binding) and `e158…` (previous native image) are **not**
used to certify it. Four existing emitter/input/DTO/lifetime controls also pass
on the final engine. Ten source/worker controls passed on the preceding engine;
that evidence is kept separately, not relabelled. No integrated rerun or full
compatibility claim. No private media, main/default/authority/target/Pandora
change or merge.

Measured one-time source admission at 0/64 unrelated routines requests
**22,084 → 754,756 bytes across six contiguous native arrays**, with **6 → 70
symbols / 20 → 148 references**. These exclude bridge DTOs, JSON/output,
resolver scratch and process peak; no allocator/cache-miss/RSS claim. The direct
empty native control now correctly meters its **6,092-byte** minimum reservation.
Source-definition JSON is **5,608 → 5,558 bytes** for the small named/canonical
pair and **95,287 → 82,054 bytes** for the larger pair. Baseline includes the
previous partial-contribution metadata. Full checkpoint size differences also
include explicitly invalidated optional proofs and are not storage savings.

The final observed **component API** save is **0.98 s**, changing one component;
it is not a CLI/worker 250 ms pass or a matched broad-route speed comparison.
Full source materialization/native validation and mutable authentication remain
visible in the receipt. The canonical symbol program is currently one value;
rewriting it and validating all source cannot qualify fixed-touch work. The two
unchanged normal-route assertions still expose whole-owner work.

**Qualification / retirement register:** normal canonical browse, references,
planning and semantic commands explicitly refuse; only frozen export/verification
and primary-definition reads are exposed for the opted-in representation. No
normal owner is converted automatically. Old source-type/routine scope proofs
bind the named encoding and are invalidated on this explicit admission; authored
policy/facts/source are retained, active output views refuse migration. Remaining
work is binding-aware normal readers/writers, stable dependency identity for
policy edits, source-owned partitioning of symbols/uses, broader producer and
namespace closure, and real migration/compatibility gates. Retire old persistent
spelling producers/partial contributions only when those callers are covered;
keep the one emitter and legacy migration/fallback until then. No bounded rename
permission is inferred from this slice.

Iteration costs are recorded, including seven changed-input native builds
(approximately 60 s of log-write windows, not CPU profiles), fixture/observer
repairs, focused controls and the premature proofs superseded by the final
subject. The 125.67 s initial focused freeze and 47.48 s compatibility check
were concurrent; they are not additive wall time or comparative benchmarks.

### Normal raw canonical browse/name edit: source slice qualified, total red

[Executable mixed-owner cases](../tests/test_current_rename_mixed_universe.py),
[receipt](validation/restore-normal-canonical-raw-rename.json), engine `61a0d433…`.
This supersedes the component-only interaction limitation above for one existing
authored global raw data label: real normal `inspect`, `label.rename`, reopen,
comment composition and exact inverse now execute. No new command or writer.
Explicit opt-in admission remains; defaults and existing targets are unchanged.

The existing owner component root now stores `source-symbol-components-v1`.
ID/namespace keys reference **one immutable definition object**; owned typed
reference slots are grouped by native source record. Cold export reconstructs
and validates the same portable definitions. Browse fetches only its source
record, owned slots and referenced definitions, then uses the **same native
resolver** and existing instruction renderer. Names remain absent from persisted
consumer records. Normal rename replaces the definition/namespace claims and
selected owned annotation through the existing atomic publisher; the existing
label reducer updates authored policy. No post-save map, reverse-index authority,
separate service or full source reconstruction on this path.

The focused freeze is **19 pass / 2 red** in **136.87 s**, including the ten
existing emitter/input/lifetime/worker controls. Both work cases first complete
normal browse/rename, exact clean-source/full definition-use comparison,
independent reopen and exact undo. Canonical IDs are compared modulo a bijection
from actual definition ownership sites; names and all source fields still compare,
so this does not waive a missing consumer. Reference corruption and changed
same-size original refuse. A gated save permits real foreground browse/comment,
then composes without losing it; a second normal label save claiming the same
namespace causes explicit conflict, preserving foreground work.

At **0/64 unrelated routines**, the active read-set observer finds **zero
unrelated source payload reads and zero whole-document calls**. Injecting a real
extra source read is detected by that same witness. Accepted CFG inputs and
source replanning are zero. The two total-work assertions **remain red**:
whole-policy materialization is **9 → 73 top-level rows**. No metric relabelling:
whole-document definition rows are zero; policy rows are reported separately.
The original no-whole-document assertion is retained, with the additional
whole-policy failure rather than calling a partial source improvement bounded.

Actual semantic-job work is **309,851 → 379,019 hashed object bytes**, **124,462 →
143,080 parsed bytes**, **45,831 → 49,972 written immutable bytes**; observed
server job elapsed **341 → 576 ms**, lock hold **66 → 98 ms**. These are instrumented
samples, not a fresh CLI 250 ms pass. **14,454,680 native-tool bytes still read
under lock** in each sample. Mutable original/tool checks were not weakened.
Source-local selection is useful, but total work and foreground budgets are not
qualified. Initial admission/native arrays remain measured separately.

One final normal-route frozen export passes the independent exact and framework
byte oracle (`fc5138ed…`), then undoes exactly; the test exits red at its unchanged
work requirement. It ran asynchronously while the remaining policy reads were
traced without changing the frozen input. Overlap duration was not measured.
No integrated run, private media, disk/package broadening or runtime replay.

**Next shared boundary / retirement:** `save_rename` loads policy for the shared
reducer; `partition_delta` validates before/after policy; label contexts inspect
authored comment declarations. The semantic policy digest and group read set
remain coarse. Replace these only with a proved selected-policy/nominal dependency
boundary, preserving collision/absence and stale guards. Independent semantic
name edits may still conflict conservatively; comments are qualified. General
canonical reference/planning/type/code writers remain explicit unsupported paths.
The single-value canonical writer is no longer generated; its generic value
reader stays only for explicit cold legacy export/re-admission. Retire that reader
and legacy spelling producers only after real project migration/caller gates.
No authority/default/main/target/Pandora change or merge.

### Canonical raw rename: certified policy inputs (v2)

The existing normal mixed-rename gate now passes **13/13** focused cases
(**87.24 s**) plus **10/10** emitter/input/lifetime/shared-reducer controls
(**1.94 s**). Exact receipt: `docs/validation/restore-canonical-rename-policy-keys.json`.
The existing reducer's actual global-name inputs are code labels, absolute labels
and data entities. The v2 source header binds semantic policy by key; the normal
lane authenticates those keys plus target kind and empty layout/suppression
bounds, including absent-key dependencies. Atomic publication retains those exact
read dependencies and unchanged policy identities. Label context reuses the
existing address partition rather than copying unrelated entrypoint declarations.
No second reducer, name scan, store, renderer, native ABI or default path.

At **0/64 unrelated routines**, whole-document and whole-policy materialization
are both false; selected policy is **3/3 top-level values** instead of **9/73**.
The active observer confirms zero unrelated source **and entrypoint-policy**
payload reads. The omission control is behavioural: omit an authored namespace
constraint and the existing reducer admits an actual colliding data name; the
certified normal path refuses the omitted input and leaves HEAD/source intact.
Concurrent comments, true namespace conflict, corruption, wrong same-size
original, clean source comparison, independent reopen and exact inverse pass.
Unknown layout/suppression bounds explicitly require wider reconciliation.

The one final independent changed-export case passes exact/framework bytes
(`5092c83c…`, full case **8.42 s**, not isolated assembler time). No native build
or integrated run. The gate overlapped focused controls and read-only work review;
overlap duration was not measured. Iteration overhead and failed controls remain
in the receipt, including a stale-loaded-source run and a corrected missing import.

**Still open:** verified index/header work grows: semantic hash **257,097 →
290,212 B**, parse **99,187 → 113,680 B**, immutable writes **47,737 → 51,878 B**.
Server semantic stage **270/289 ms**, lock **42/57 ms**, are samples, not a fresh
CLI 250 ms qualification. Mutable tool authentication remains **14,454,680 B under
lock**. Required policy keys are still whole-key reads; unrelated rows *within*
those required keys are not claimed bounded. Parked encoding, latency, broader
producer, native/retained-operation and real-project migration gates remain.

**Retirement:** v2 ordinary rename no longer uses the aggregate policy scan/digest.
Keep the v1 full-binding reader/fallback for explicit old checkpoints only; no
silent schema promotion. Remove it only after canonical checkpoint migration and
old-reader callers qualify. Keep the shared broad reducer for uncertified producer
classes; this change does not authorize bounded rename there.

### Compressed-index publication: one shared batch plan

`docs/validation/restore-index-batch-transaction.json` pins the focused evidence.
The new red witness found **33 new index objects / 13 final reachable objects**
for one four-key update. The normal 64-routine rename emitted **66 nodes**.
`MetadataMap.changed` now uses one touched-path overlay over the existing trie;
normalization precedes durable emission, so common paths are not serialized and
fsynced after each individual key. Sparse slotted nodes are transaction-local;
portable definitions and the one root publisher remain authority. No format,
second index, native ABI, authentication or durability-barrier change.

The batch creates only **13 final objects**, with **13 file / 1 directory sync**;
retry reuses exact objects with **0 file / 1 directory sync**. A run-split red
caught unnecessary decoding of an unchanged sibling leaf. The existing canonical
run boundary now preserves that tail by reference. This is not a full audit of
unused values: actual read/edit of the deliberately corrupted leaf still refuses.
The old per-key `_changed` implementation is removed; retained `with_value` and
`without_value` callers adapt to this one planner. Admission/full construction and
prior-format migration readers keep their existing roles and refusal boundaries.

**Qualification:** 39 focused rename/index cases pass (**135.06 s**), including
normal source/clean agreement, comments/conflict, corruption, migration, reopen,
inverse and a new normal staging-interruption/retry control. Fresh review found
the put/remove-absent net-noop compatibility edge; a red control precedes its fix,
then six focused edge checks pass (**3.26 s**). Ten emitter/input/shared-reducer
controls pass (**1.45 s**). One final frozen changed-export independent byte case
passes exact/framework-exact (**8.87 s** full case, not isolated assembly), in
parallel with compatibility while read-only review continued. No native rebuild
or integrated run; iteration/setup costs are retained in the receipt.

At **0/64 unrelated routines**, normal rename index puts fall **62/66 → 47/51**,
file syncs **61/65 → 46/50**, and index writes **43,693/47,829 → 30,055/34,191 B**.
Both sizes remove **13,638 B** of intermediate writes, **40,914 B** of verified
object reads and **13,638 B** of parse work. Whole-policy materialization remains
false at **3/3** values and unrelated source/entrypoint-policy payload reads remain
zero. These are work reductions, not equivalent-work stopwatch claims.

**Still red:** total verified work grows **216,183 → 249,298 B**, parse
**85,549 → 100,042 B**, immutable writes **34,099 → 38,240 B**. Selected routing and
header representation work remains; this does not reopen the rejected codecs.
Server samples **301/212 ms**, lock **42/46 ms**, do not qualify the fresh CLI
250 ms gate. Mutable tool authentication remains **14,454,680 B under lock**.
No RSS/allocation-peak claim, producer expansion, authority/default/main/target or
Pandora change, private media or merge. Existing broader semantic, migration and
retained-operation gates remain separately graded.

### Selected source-record authentication: paired raw save gate

`docs/validation/restore-source-record-authentication.json` pins the actual
`e4776569` red and focused candidate. Classifying the **already captured** read
sets isolates the old growth: **14 extra routing pages**, **14,490 initial page
bytes / 33,120 verified page bytes**, 14 fewer run bytes and **11 extra selected
header bytes**. No extra source/policy payload is involved in that save stage.

The same index, batch planner and atomic publisher now have an explicit
`definition-source-records-v1` wire/domain. Native section-zero uint32 coordinates
and source-family/row IDs route as numeric fields, not their textual formatting.
Branch frames contain all sixteen full SHA-256 children in compact binary-digest
encoding; no digest truncation or fabricated padding. Selected group headers
reside once in their authenticated leaves. Their operational counts retain exact
uint64 values. This removes header indirection instead of adding the rejected
prototype's tagged duplicate map. Header bytes remain included in index/read/write
counters. Semantic `accepted-source-symbols-v2` facts and native emitter are
unchanged; this is not another analyzer, renderer, cache or application route.

| Same normal raw rename, 0 / 64 unrelated routines | Old wire | Source-record wire |
|---|---:|---:|
| Selected unique immutable objects | 157 / 171 | 157 / 157 |
| Verified object bytes | 216,183 / 249,298 | **193,020 / 193,020** |
| New immutable bytes | 34,099 / 38,240 | **29,546 / 29,546** |
| New objects / total file syncs | 52 / 56; 54 / 58 | 53 / 53; 55 / 55 |
| Index file syncs | 46 / 50 | 50 / 50 |

The small-case extra object/sync is explicit, not hidden by the smaller wire.
The paired test compares actual authenticated shapes, **exact leaf keys**, sizes
and multiplicities and reconciles them to operation-level byte counters; deleting
an observed dependency fails. It fails against the real pinned old framework
(one pass / one growth failure), then passes on the new representation. Existing
zero unrelated source/entrypoint-policy payload and **3/3 selected policy value**
controls remain. The batch's no-intermediate-write, sibling-value, exact undo and
durability controls remain active.

**Qualification:** 45 focused checks pass (**124.54 s**), plus ten existing
emitter/input/lifetime/shared-reducer controls (**1.31 s**). The paired assertion
was subsequently strengthened to retain leaf keys; both focused cases pass
(**20.37 s**), with framework code unchanged. Old-format save/undo stays on its
old layout. Explicit re-admission tests failure before HEAD, successful migration,
held old-reader meaning, fresh-process read/save/inverse and exact document/source
agreement. Unknown domains/counts, missing/wrong-owner records and malformed
children refuse. Concurrent comments compose; actual destination collisions
refuse. One final frozen independent exact/framework byte case passes (**6.56 s**
full case, not isolated assembly). It ran beside compatibility and read-only
counter review; no native rebuild, private media or integrated run.

**Still open:** foreground inspect/interpret authentication **87,424 → 94,402 B**
is outside this save-stage gate; its growing read set needs attribution before
another change. Semantic manifest serialization **6,594 → 6,600 B**, mutable
original/tool work and wider namespace-prefix growth are not claimed bounded.
Names retain ordered compressed UTF-8 routing. Parser input **80,175 / 80,187 B**
differs by reuse of the same required 12-byte scalar, not another dependency.
No new memory-high-water, allocator or CPU-cache qualification is claimed.
Observed fresh-CLI workflow **561/595 ms**, interpret-to-durable **323/363 ms**,
and **14,454,680 native-tool bytes under lock** leave latency/mutable gates red.
Independent semantic renames retain the prior conservative group conflict;
comment composition does not qualify broader semantic rebasing.

**Keep / retirement:** generic routing still serves arbitrary metadata, fallback
coordinate domains, old saved roots and unchanged defaults. Keep it and the old
canonical component reader/writer until real saved-project migration/callers
qualify; no covert reopen conversion. Non-section-zero, disk/package producers
and the broader integrated/real-media gates are not newly qualified. No
main/default/target/Pandora change, private pilot or merge.

### Foreground point-policy reads and useful completion

`docs/validation/restore-foreground-point-policy.json` pins the real foreground
red at `22d9e849` and focused qualification. `_row → policy_rows_at` opens the
`seeded_code_entrypoints` page index for offset 10 even when every declaration
starts at 16 or later. Its empty-scalar/nonempty-index transition adds **6,978
verified bytes**: three pages, a run, a leaf and a larger header. This is actual
foreground work, distinct from the previously flat save-stage set.

The existing primary policy record now carries versioned, complete **point**
bounds, including known-empty. Admission/changed-field construction checks actual
rows, ordinals and bucket extents; forged bounds/count/page size and missing or
unknown wire fields refuse. Reads outside the authenticated extent do not open
unrelated chunks. No secondary index/cache or source ownership extent is inferred.
Unknown/multisection shapes retain the prior full reader. Existing generic policy
chunk geometry is deliberately retained: reusing fixed numeric geometry here
measured worse (93,724 foreground / 198,720 save bytes) and was not adopted.

At **0/64 unrelated routines**, foreground inspect/interpret is now **88,792 /
88,792 B** (old **87,424 / 94,402 B**), and save authentication **193,854 / 193,854 B**
(old **193,020 / 193,020 B**). The small bounds-record overhead is explicit; written
bytes stay **29,546 / 29,546** and total file syncs **55 / 55**. Actual captured
shapes/keys reconcile to operation counters and compare across both sizes.

The shape transition exposed a scalar-sentinel/coordinate-namespace bug in
prepared-reference validation. One shared `changed_reference_rows` now serves
validation and inverse; distinct namespaces require new-object authentication,
with a direct missing-registration negative. The duplicated logic is removed.
Same-domain indexes retain sparse deltas. This is the same atomic publisher,
not a second mutation path. Old roots keep their old reader until re-admission;
new bounded point records do not silently appear on ordinary reopen.

A pending response is explicitly **unsaved / noncurrent / pending_proposal**.
The existing SDK/stdio worker proves three notifications (**35–39 ms**) and two
ungated durable renames (**181/183 ms**) against the **unchanged v26 250 ms** metrics.
Startup (**851 ms**) is separate. During a deterministic publication pause, browse
and an independent comment progress; completion remains historical, fresh inspect
observes the saved source, and reopen plus all inverse steps restore exact state.
The deliberate pause is not a durable performance sample. Real namespace conflict
and the existing corruption/wrong-original controls remain.

**Qualification:** 48 distinct focused cases pass in two parts: 15 before a test
refusal-text mismatch, then 33 remaining cases after repair (90.77/70.24 s). The
negative count was already correctly refused by the earlier ordinal validator;
no guard was relaxed. Ten compatibility controls pass (1.16 s). One final frozen
independent byte case passes exact/framework-exact (6.95 s full case). Compatibility
and byte proof overlap with read-only review; no native build or integrated run.

**Still red / causal boundary:** fresh CLI durable completion is **392/369 ms**,
not a 250 ms pass. Its exact historical polls take sub-millisecond server time but
roughly **80–115 ms per fresh CLI** outside the server. Current-source readiness
remains a separate authenticated request. Worker save time includes **52/30 ms**
native authentication and **44/51 ms** filesystem sync in **208/192 ms** elapsed;
ToolBinding time is nested, not additive. Foreground has no sync and about 22–24 ms
native auth in those observations. The live client removes repeated process cost;
it does not waive the cold CLI gate or mutable checks (**14,454,680 native-tool
bytes under lock**). No authority/default/main/target/Pandora changes, private media,
new transport, broader eligibility or full-stack latency claim. Keep broader
namespace, semantic, migration, memory and integrated gates separately graded.

### Fresh CLI completion boundary (test-only attribution)

`docs/validation/restore-fresh-cli-completion-trace.json` pins the focused normal
CLI trace on `cc93d2ca`. The existing mixed-owner test now asserts **one protocol
negotiation and one requested operation per process**. No duplicate current read
was found in the CLI. Exact historical completion polls perform zero source/tool,
media or immutable-object authentication and construct zero current snapshots;
the subsequent expected-revision inspect still authenticates current evidence.
Clean source agreement, fresh-process reopen and exact inverse pass.

The traced rename dispatch takes **171 ms**. The worker's terminal record follows
durable publication at **274 ms** from dispatch start; the observer receives it at
**399 ms**, another **125 ms** later. Two polls cost **109/99 ms** end to end but
only **0.23/0.17 ms** in their server operations. Before each protocol request,
fresh processes spend **66–95 ms** in startup/imports/argument parsing/connection
setup; exit/response consumption adds **11–14 ms**, protocol handling about
**0.05 ms**, and between-route transport about **1 ms**. These are attributed
wall-clock intervals, not separate CPU profiles. The semantic job itself takes
**149 ms**, including **30 ms** native authentication and **42 ms** filesystem
sync (nested measurements must not be added to elapsed time). Full mutable tool
authentication under lock remains **14,454,680 B**.

**Disposition:** no production edit is justified by this trace. The CLI is a
one-operation process; the harness starts another CLI for each explicit poll.
The existing long-lived worker avoids that repeated startup without another
writer. Its previous qualification does **not** close the cold CLI budget. This
single attribution case records the durable **over-budget** result and missing
three-dispatch sample count honestly; it does not change the v26 contract.
Contract negotiation and current-evidence checks are retained. Replacing the
standard-library transport or interpreter startup is not a demonstrated duplicate
operation and is not introduced here. Other rename/diff/authority gates remain.

**Focused qualification:** trace passes in 5.12 s, five existing transport,
changed-input/corrupt-reference and concurrent comment/namespace-conflict controls
pass in 16.02 s. An initial 5.95 s attempt exposed only the test observer remaining
enabled in the fresh-reopen adapter; repaired without production changes. No
native compilation, extra byte gate or integrated run; output code is unchanged.

### Mutable native-tool publication: fixed-touch work and final guard

`docs/validation/restore-mutable-tool-lock-work.json` pins the focused red at
`0ecf794d`. `test_mutable_tool_lock_work_gate` uses the ordinary CLI/server,
`comment.edit` and atomic publisher with a fresh admitted native image. Increasing
only an authenticated ELF trailer by 4 MiB changes lock-held native reads from
**14,454,680 → 18,648,984 B**. These are real image bytes and hashes, not padded
observer counters; decoder behavior and touched definitions stay fixed. Both
cases complete correctness controls and then fail only the zero-bulk-read gate.

| Observation | Base native image | Image +4 MiB |
|---|---:|---:|
| Normal CLI response / durable completion (synchronous annotation) | 168 ms | 216 ms |
| Server save route | 74 ms | 76 ms |
| Writer lock held | 23 ms | 24 ms |
| Full tool authentication under lock | 12.6 ms | 15.5 ms |
| Foreground browse while publication is deterministically paused | 163 ms | 132 ms |

These individual timings do not establish a new latency qualification. Foreground
response and durable completion coincide for this synchronous annotation; browse
is independently observed before the gate is released. Gated negative durations
are not performance samples. Fresh-process reopen and exact inverse succeed.

The post-preparation negative changes an actual tool byte through an already
writable mapping. **Device, inode, size, mtime and ctime remain unchanged** in both
observations; the exact hash changes. Final authentication refuses and preserves
HEAD. Existing before-check/at-replace controls also pass: the current contract
checks mutable aliases at its last boundary, but does not promise atomic external
path currency through HEAD replacement; subsequent current reads still refuse.

| Exact path / disposition | Proof or remaining exit condition |
|---|---|
| `ToolBinding.__init__`; `OperationFrame.check → ToolBinding.check → c_backend._validate_loaded_native_identity` | **Keep final mutable authentication; work gate RED.** Prepared and publication checks close different temporal boundaries. Moving the digest off-lock and substituting binding/stat checks misses the mapped-write control. No equivalent cheaper final guard was established; no production code changed. |
| Existing explicit `sealed_native` lease and `sealed_media_tool_v1` selection | **Keep explicit opt-in, not a mutable/default pass.** An enforceably immutable active input or a coordinated external publisher is the required boundary for cheap final checks. Extending raw authority or coordinating arbitrary tool writers is not silently introduced in this slice. |

**Process accounting:** initial fixture setup correctly refused rebinding pytest's
already-loaded native image (1.00 s). Actual admission now uses the existing fresh
server, retaining that guard. Discriminating red runs take 8.99/8.81 s; the final
run adds explicit changed-hash/unchanged-metadata and browse-clock observations.
Two existing publication safety controls pass in 5.41 s. No native compilation,
integrated rerun, private media or additional byte proof; output code is unchanged.
The work blocker is preserved, not marked fixed by the correctness passes.

### Current normal scoped diff: four-root encoding boundary

`docs/validation/restore-normal-scoped-diff-work.json` pins the normal-entry
fixed-touch red on `abb2fb97`. The existing live-session public fixture performs
the same atomic field rename plus note with **0/64 unrelated routines**. The
actual scoped result matches a clean full semantic oracle, a fresh process sees
the same selected-revision diff, inverse restores the exact base, and the
historical diff remains exact afterward. The final unchanged work assertion fails:
**173,088 → 197,920 authenticated bytes**, **80,309 → 92,717 parsed bytes**, and
**160 → 172 distinct objects**. Both initial and final guard reads are counted;
every selected object is read once and no object is parsed twice.

| Primary authenticated record family | Verified-byte growth |
|---|---:|
| Owner/group routing pages | +6,210 B |
| Routine-attribution routing pages | +4,140 B |
| Label chunk routing pages | +6,210 B |
| Source-selection routing pages | +8,280 B |
| Compressed runs across those roots | −24 B |
| Selected declaration/label/extent/selection headers | +16 B |
| **Total** | **+24,832 B** |

The 12 additional routing pages each have a 1,035-byte wire record, authenticated
initially and at the final guard. Selected expression, declaration, instruction,
label and note payload bytes stay fixed. Node lookups grow **661 → 691**, with
one enumerated key in each case. The attribution uses only already-observed
objects; no extra native inspection or render is part of the measured query.

**Disposition: RED, no production change.** `OwnerIndex.changed_keys/get`,
`MetadataMap.__getitem__` and `definition_routine_index.containing` need these
root-to-selected-record paths, including authenticated absence probes. Dropping
an ancestor would detach the row/absence proof from its authoritative root.
`OperationFrame` already removes duplicate reads/parses, so another memo or
read-set counter adjustment is not a fix. The existing canonical rename's newer
storage contract cannot simply be enabled for this expression-backed type edit:
canonical `source_diff` is still explicitly unqualified. A coherent cut must
qualify authoritative source-family/group and interval-root encoding plus
versioned admission across all four roots. No fourth geometry experiment,
query-only store or partial codec migration is adopted here; prior rejected
ordinary-cost comparisons remain constraints on that cut.

**Focused checks:** the red reproduces in 15.33 s, then 15.99 s with primary-root
attribution. Nine existing raw read-set/interchange/accounting controls pass in
10.14 s, including changed/corrupt referenced objects, mutation after capture,
stale input/engine/revision, an omitted-result oracle negative and exact inverse.
The raw diff CLI observations are **250/156 ms**, not a latency qualification.
No native build, integrated run or extra full media proof. The mutable-tool
guard, defaults, targets and all other red gates remain unchanged.

### Versioned source/routine routing: narrow normal-route qualification

`docs/contracts/restore-source-routing-v2.json` is the executable admission/field
contract. `docs/validation/restore-source-routing-candidate-v2.json` pins engine,
implementation digests, red/green results, ordinary costs and iteration accounting.
The final candidate uses **the normal raw CLI, solver, emitter, immutable store,
batch planner and atomic publisher**. No query-only index or second authoring
pipeline is added; the current/default path is deliberately kept as a red control.

Explicit `state` admission with `source_routing=source-routes-v2` selects primary
schema-family, true routine-coordinate and interval routes. Existing canonical
source-record full-SHA child storage and source-coordinate handling are reused.
Type names, including hex-looking names, remain literal identifiers; unknown
names retain exact fallback with no new bounded-cost claim. Named header fields
have natural uint64 widths and restore their original types. There is one primary
cold header reference, not a second hot copy. The initial inline-v2 branch was
removed. Old checkpoints are not converted on ordinary reopen.

**Essential admission correction:** the first candidate also normalized ordinary
point-policy descriptors, invalidating still-valid type-scope fingerprints. A new
normal-route scope-preservation assertion caught that in 5.12 s. The migration now
preserves logical descriptors and asserts their semantic dependency identities
are unchanged; it does not re-admit a proof. Existing point schemas still receive
their normal bounds validation. A deliberately stale type scope remains stale
and reaches the conservative wider path without publishing. Decoded definitions,
source facts and valid transformation inputs remain exact.

| Same touched work, 0/64 unrelated routines | Current | Qualified raw candidate |
|---|---:|---:|
| Diff authenticated bytes, including final guards | 173,088 / 197,920 | **169,288 / 169,288** |
| Diff parsed bytes | 80,309 / 92,717 | **77,390 / 77,390** |
| Diff index visits | 661 / 691 | **483 / 483** |
| Semantic-save authenticated bytes | 437,029 / 1,200,314 | **398,324 / 666,722** |
| Semantic-save file syncs | 74 / 76 | **60 / 60** |

The matched no-worse ordinary-work gate passes for semantic save, annotation and
browse. Native semantic work stays at **2 decoded instructions, 4 dependency
nodes, 4,384 copied definition bytes**, no whole-owner document materialization.
**Total semantic-save metadata work still grows**, so this is not a bounded-save
or full replacement qualification. The candidate's observed CLI durable saves
are **583/971 ms**, annotations **180/198 ms**, browse **141/120 ms** and diff
**180/142 ms** in the final comparison. Those individual clocks do not close the
existing multi-sample 250 ms, live-session or cold-start contracts. No cache limit,
source/tool authentication, work counter or safety guard was weakened.

The final focused cost run is **one expected current red / three pass, 37.39 s**:
candidate fixed-touch hashing/parsing, ordinary-cost comparison, and missing/growth
counter negatives pass. The safety run is **42 pass / 26.74 s**: exact fields and
absence, valid/stale scopes, wrong interval domain, atomic interrupted migration,
held old reader, stale/wrong input and engine, referenced corruption, mutation,
interchange, reopen and inverse. Disk candidate admission explicitly refuses in a
separate negative; it is not credited as disk parity. One final public raw native
and vasm exact rebuild takes **0.406 s**, outside interactive timing.

The earlier rejected normalizing prototype also ran a 0.358 s raw proof. That
receipt is superseded, not reused to certify the final revision: **two raw proofs
total**, no full disk/private media run. The receipt separates initial red,
inline/cold-header iterations, admission response and import-shadow repairs,
matched cost rejection, scope-preservation failure/fix and final qualification.
There is no native-engine compilation or integrated suite run. Actual object
writes/bytes and retention counters are recorded; native allocation high-water
and CPU cache misses were not collected, so memory efficiency is not claimed.

Admission also now refuses a nonexistent expected revision **before** first HEAD
publication on both current and candidate. The red previously returned stale
only after publishing. The selected profile is explicit in the normal admission
receipt; an ignored/unsupported selector cannot qualify by dispatch alone.

| Audit / retirement boundary | Disposition and exit proof |
|---|---|
| New primary routing and versioned admission | **Narrow raw review qualification passes.** Keep opt-in. Before default selection, qualify remaining semantic metadata traversal, disk/canonical-program diff, arbitrary-name costs, migration and full integrated gates. |
| Point-policy normalization during routing-only migration | **Removed.** Fingerprint-preservation invariant and valid/stale scope controls prevent recurrence; no proof hashes are blindly refreshed. |
| Inline-v2 header copy | **Removed** in favor of one cold primary reference; no competing v2 header layout remains. |
| Current generic and canonical v1 reader/writer | **Keep:** required by unchanged defaults, old projects and qualified canonical rename. Retire only after the appropriate migration/caller and full cutover gates, not from this small-fixture pass. |
| Type proof dependency collection / ordinary semantic metadata growth | **Open:** decoded solver work is fixed but authenticated metadata still grows. Use actual dependency ownership; do not credit fixed native visits as fixed total work. |

Mutable original/tool guards, production defaults, main and published targets are
unchanged. No private F.O.F.T. admission, pilot, merge or Pandora change.

### Raw routing follow-up: history controls and semantic-save verification

Evidence: `docs/validation/restore-source-routing-save-verifier-v1.json`.
The normal raw diff now explicitly labels pre-/post-admission comparisons as
`encoding_compatibility_scan`, with no bounded-work qualification. Encoding-only
migration has **no authored delta**; its 172 enumerated keys are compatibility
work, not admitted-to-admitted evidence. A separate native/full-source oracle
control proves that an offset uniquely covered by start 0 before and start 2
after remains **unassigned**, while its actual comment delta remains visible.

The semantic-save gate was pinned red before implementation. It requires active
phase instrumentation and equality of both total and lock-held authentication
work, not just flat native visits. The existing primary family routes now select
control inputs before headers are opened, including the unknown literal bucket
for negative dependencies. Source-cell updates and guards use actual page
boundaries and the existing persistent index delta. Absent-group guards compare
index deltas rather than re-enumerating every name. The old full source-cell
metadata reconstruction in this lane is removed. A profiling-only whole-owner
serialization is replaced by explicitly measured selected descriptor bytes;
actual total authentication/parse/index work remains visible.

| Fixed touched field + note, 0 / 64 unrelated routines | Before | Candidate |
|---|---:|---:|
| Semantic-save authenticated bytes | 398,324 / 666,722 | **383,776 / 430,390** |
| Authenticated bytes under writer lock | 196,880 / 331,080 | **189,613 / 212,921** |
| Diff authenticated / parsed bytes | 169,288 / 77,390 each | **169,288 / 77,390 each** |

**The semantic-save exact-work gate stays red.** Attribution isolates nearly all
remaining growth to `source_globals/labels` chunk metadata: 23,764 / 70,344
verified bytes. Existing accepted scope fingerprints hash that complete logical
metadata, not its immutable routing identity. Removing the scan requires a
primary authenticated dependency identity bound to that exact metadata, admitted
and maintained by every relevant writer. Reading only a selected label subset or
refreshing old proof hashes would weaken the current contract and is not done.
There is no new index, cache, proof re-admission or encoding in this cut.

Final focused run: **4 pass / 1 expected red, 30.09 s**. Both diff controls, clean
semantic oracle, fresh reopen/inverse, existing admission/held-reader/interruption
control and flat admitted diff pass. Separate final public raw exact native/vasm
proof: **0.374 s**. Observed request-to-durable save clocks are **472 / 513 ms**;
semantic lock hold **53 / 77 ms**; admission **1.12 / 9.39 s**. These are separate
stages and do not close 250 ms or full-workflow gates. Mutable native tool checks
remain, including 14,454,680 bytes under the lock.

Safety run: **86 pass / 2 red, 129.36 s**, including current raw/disk safety (not
new disk admission), stale-scope widening without publication, corruption/race,
atomic restart, exact inverse and real dependency refusal. The two disjoint-field
controls reveal a separately pre-existing fallback: selected native declarations
number `Other_extra` as nominal type 1 while the full program numbers it as 2.
This reproduces with the preimage scalar-scope implementation; the broad safe
path remains. Do not count these two cases as bounded or change their assertions.

No native compilation, integrated qualification or full disk/private-media run.
Existing focused fixtures repeated admission (roughly 1–1.3 s / 8.6–12.2 s) and
untimed native clean controls during iteration; the receipt separates that cost
from ordinary saving. Only the final candidate ran the independent raw assembly
proof. No allocator/high-water or cache-miss measurement was collected.

| Audit / retirement item | Current disposition / exit test |
|---|---|
| Full source-cell inventory rebuild in scalar save | **Removed**; selected page/persistent-index update, reopen/inverse and safety controls pass. |
| Full group-name XOR in the scoped publisher | **Replaced** by authenticated differing-key inventory checks, including absence conflicts. |
| Discarded proof/source header reads during dependency collection | **Removed for admitted family routing**; exhaustive-vs-selected and unknown-family add/retract controls preserve exact old fingerprints. Legacy encodings retain explicit inventory fallback. |
| Global logical label metadata fingerprint | **Open and measured**; exact total/locked gate remains red pending sound primary dependency binding. |
| Selected/full nominal declaration ordinal mismatch | **Pre-existing open boundary**; preserve broad fallback until real disjoint field edits pass in either order with full source equality. |

Defaults, source/tool authority, main, targets and specialist Pandora tools stay
unchanged. Raw qualification remains opt-in; no new disk admission or pilot.

### Primary logical label dependency identity (opt-in raw)

Evidence: `docs/validation/restore-logical-label-identity-v1.json`. The growing
whole-label fingerprint is replaced by **one authoritative identity in the
existing primary label header**, `source-group-header-v3`. It is the exact prior
`sha(canonical(logical label group))`, with the complete chunk root in that same
authenticated record. `store_group` computes it for every label write; normal
readers cannot supply or mutate a separate hint. No cache, parallel index,
post-save update or proof refresh is introduced. Full snapshot authentication
checks the relationship; local publication authenticates its consumed primary
header/root and new writes. Unread unchanged subtrees inherit their admitted
identities as elsewhere in the immutable store, not a claimed all-object scan.

Explicit raw admission upgrades an old header and asserts exact old/new logical
dependency equality. Existing proof records remain exact, including intentionally
stale ones. Ordinary reopen does not migrate. A new-to-old header comparison is
explicit compatibility work with no authored delta, even when both revisions use
family routing v2. Old header readers keep the full fingerprint fallback until
explicit admission; the default workflow is unchanged.

Normal code-label add, replacement, remove and `label.rename` maintain the exact
identity through fresh reopen and inverse. Independent label add/edit/delete do
not bless stale accepted proofs: the following normal field save widens/refuses.
A same-size consumed-header mutation after preparation refuses publication. A
deterministically gated semantic save also conflicts with a concurrent label
change, preserves the foreground comment, and reopens/undoes exactly.

| Same normal field+note, 0 / 64 unrelated routines | e20c86cd | Candidate |
|---|---:|---:|
| Total authenticated bytes | 383,776 / 430,390 | **371,916 / 371,950** |
| Authenticated bytes under lock | 189,613 / 212,921 | **183,590 / 183,608** |
| Index lookups | 3,891 / 7,833 | **3,657 / 3,657** |
| Logical label metadata serialized during save | Full fingerprint | **0 / 0** |
| New save object bytes / file syncs | 32,230 / 60 each | **32,230 / 60 each** |

**Exact total-work qualification remains red:** 34 total and 18 locked bytes,
plus parsed work of 126,537 / 134,566 bytes. No tolerance or counter exclusion is
added. These remaining descriptor/binding/parse costs must qualify separately;
fixed native work is not a substitute. New admitted diff work remains flat at
169,474 authenticated bytes, 77,390 parsed bytes and 491 index lookups.

Admission/writing cost is visible. Fresh admission has the same 582 / 4,692
objects and **93 extra stored bytes** at either size. It records 1,971 / 33,316
logical-label metadata serialization bytes across initial capture/admission,
rather than moving that scan into every save. Existing old-header upgrade does
510,427 authenticated bytes and 134,869 attempted index-serialization bytes; its
zero *new* object writes in that control reflect already-existing immutable
objects, not free admission. A normal label-add witness records 1,710 logical
metadata bytes over three calls and 33,417 newly written object bytes. Such
label-changing work is distinct from an unrelated bounded field save.

Final work run: **3 pass / 1 expected exact-work red, 23.30 s**, including one
independent public raw exact-byte proof (**0.334 s**). Save clocks are **475 / 539
ms**, lock hold **55 / 54 ms**, initial admission **1.08 / 7.93 s**; no 250 ms gate
claim. Label safety plus existing relevant controls: **15 pass, 43.62 s**; gated
conflict/comment control **1 pass, 7.51 s**. The two existing selected/full nominal
declaration ordinal tests are separately pinned and remain **2 red / 7.68 s**:
they block disjoint bounded field saves and keep their safe broad fallback.

The initial six label-identity controls were red before implementation. One fault
injector initially hit read-only permissions (3.57 s); after correcting the
injector, the unchanged preimage passed its corruption guard (3.63 s). Another
new observer initially misattributed shared content-addressed nodes as exclusive
label work. The corrected witness leaves all 11,658 shared bytes visible and
requires zero actual full logical serialization, with an old-header positive
control recording 3,420 bytes. The frozen total-work gate was never relaxed.
Two candidate work runs were needed around that observer repair; the existing
fixture couples admission and untimed clean semantic oracles. Earlier pinned
counters supply preimage evidence. No native recompilation, integrated run, full
disk/private media run, per-edit full build, allocator trial or target update.

| Audit / retirement item | Disposition / remaining exit |
|---|---|
| Repeated complete label-descriptor fingerprint on admitted local saves | **Replaced** by the primary header identity; normal mutation, stale-proof, corruption, concurrent conflict and inverse controls pass. |
| Old header full fingerprint | **Keep compatibility only:** ordinary reopen is read-only; explicit admission upgrades. Retire only with the old-format migration/default gate. |
| False claimed header relationship | Full audit refuses; accepted writers compute rather than copy a supplied assertion. Local saves retain scoped integrity, not an all-object corruption claim. |
| Remaining exact verification work / parsing | **Open:** 34 / 18 authenticated-byte growth and parsed-work difference remain measured red. |
| Selected/full nominal declaration ordinal | **Separate end-to-end RED gate**, no waiver from label qualification; conservative broad reconciliation retained. |

### Closed scalar declaration identity and independent inverse

Evidence: `docs/validation/restore-semantic-nominal-declarations-v1.json`.
The previously red sequential/gated cases now pass. Native custom-layout IDs index
**the supplied policy array**, not a universal type table (see
`m68k_render_ir.c:render_asm_declare_custom_struct_layouts`). At the selected/full
boundary, the native type name resolves through the existing accepted
`policy/custom_structs` descriptor to its owner ordinal. The field coordinate
remains byte offset+1; omitted zero means SIZEOF. No spelling heuristic, second
declaration registry or persistent format is introduced. Missing, ambiguous or
out-of-range identities widen; every selected baseline declaration, including
unchanged fields, is checked against its actual accepted source cell.

The stronger undo control found a second real boundary: after a later disjoint
field edit, the older inverse fell into the fixed-data-owner composer. A certified
raw scalar inverse now uses the same dependency guard, type reducer, selected
native solver and atomic publisher as a normal save. It recomputes against live
current definitions and restores only the selected prior type definitions.
Positive/negative inputs and source cells must still match; project, pointer,
call/shared-storage and other unproved scopes keep refusal/wider fallback. The
ordinary rollback reports its native work. Reducer-generated authorship is not
silently substituted: semantic fields must match the prior definition exactly,
then only its authenticated `source`/`citation` provenance is restored.

Both normal cases compare composed and selectively undone source to independent
full analysis and fresh reopen. Sequential undo removes Pair while later Other
survives; gated undo removes earlier-accepted Other while later Pair survives.
The foreground comment and proof records survive; removing the remaining edit
and note restores the exact original revision. A shared-routine change explicitly
refuses the older inverse and preserves both accepted edits and the comment.
Each forward save and recomputed inverse reports **2 decoded instructions, 4
dependency visits, 6 materializations and 2 source selections**, with no whole-owner
document materialization. The full clean source has **6 instructions / 7
declarations**; that is a reference scope count, not a measured full-solver visit
count or a claimed speedup.

Test-first baseline: **3 red / 6.90 s**, retaining both original failures and an
order-independent semantic identity control. The focused module run has **15
pass / one fixture error, 43.21 s**; the new shared-dependency fixture initially
attempted `.append` on a tuple before reaching its assertion. The repaired
negative plus final gated freeze are **2 pass / 12.60 s**, covering **16 distinct
checks** across those runs. The composed gated source passes one independent raw
byte proof in **0.234 s**. Intermediate checks exposed an optional-zero adapter
mistake, the old inverse boundary and provenance mismatch; equality and guards
were strengthened, not relaxed. No native rebuild or integrated/full-disk/private
media run; no 250 ms or total-work claim.

| Audit / retirement item | Disposition / remaining exit |
|---|---|
| Treating selected native type ordinals as owner ordinals | **Removed**; named semantic identity mapping and complete declaration equality pass. |
| Checking only removed declaration names | **Replaced** with exact checks for every selected baseline declaration, including unchanged fields. |
| Data-owner composer for certified scalar inverse | **Replaced in that scope** by the existing scalar guard/reducer/solver/publisher. Keep the composer for its real fixed-data-owner callers and unproved fallback; no general retirement claimed. |
| Sequential/gated ordinal gate | **Closed narrowly** for raw flat scalar saves/inverses. Same-routine dependency negative, foreground preservation, clean reference and exact reopen/undo pass. |
| Total/locked verifier and parsed work | **Open, not replayed:** retained 7069b18b evidence is 34/18 bytes residual and 126,537/134,566 parsed bytes; no green or current-speed inference. |
| Whole-label metadata work on actual label mutation | **Open:** prior measured add performs three logical serializations / 1,710 bytes; ordinary-save improvement never qualified mutation cost. |

Defaults, authority, disk admission, main, published targets, private F.O.F.T. pilot
and specialist Pandora scope remain unchanged.

### Ordinary live save loop — request-local evidence reuse

The normal atomic field-plus-comment request resolved the same immutable source
row three times, building display catalogs and review-note lists that mutation
validation did not use. The focused red test detects that count. Mutation
validation now uses the existing row producer once per exact reference in the
request. Only comment/rename contexts retain rows (at most the existing 128 batch
entries); other evidence retains canonical keys. This is not cross-request state.
The duplicate mutation-only display construction is removed; real browse catalogs,
review notes and the standalone comment route remain for their actual callers.

The existing normal MCP worker and fresh CLI each perform three distinct
read/edit/readback/undo cycles on one admitted fixture at each size. Setup and
admission, pending foreground reply, native work, durable commit, exact historical
job observation, fresh current rendered view and undo are measured separately.
A historical completion is not presented as current source evidence. The final
focused run passes both sizes and the six-reference bounded-retention control
(3 tests, 29.53 s). Earlier mismatch and same-size input-mutation controls pass
(3 tests, 7.16 s); the raw worker plan/diff/rename parity control also passes.
Deterministically gated analysis preserves an independently saved foreground note
without retry; a genuine changed input conflicts explicitly, then exact undo
restores the base. Fsync and final mutable media/tool checks are unchanged.

Final medians in milliseconds (three samples per row; spreads and all work counts
are in [the machine receipt](validation/restore-ordinary-live-loop-v1.json)):

| Unrelated routines / entry | Foreground reply | Durable commit from dispatch | Fresh usable field + note |
| --- | ---: | ---: | ---: |
| 0 / live MCP | 49.1 | 297.2 | 389.1 |
| 64 / live MCP | 43.3 | 302.4 | 361.3 |
| 0 / fresh CLI | 129.4 | 362.8 | 615.7 |
| 64 / fresh CLI | 143.0 | 451.6 | 680.1 |

Native medians are 1.6–2.2 ms (two decoded candidates, four visits), versus
131–160 ms inside durable commit and 46–59 ms between native completion and
commit entry. CLI dispatch outside the observed server route is about 84–128 ms;
this includes startup, handshake, transport, JSON and teardown, not an isolated
startup measurement. Poll counts and observation lag are recorded. All samples
create real immutable objects and durability barriers. No whole-member build,
discovery, manual replay or journal read occurs in the measured loop.

The structural 3-to-1 reduction is proved; the wall-time ranges overlap and do
not establish uniform speedup. A stronger intermediate run retained CLI misses
of 257.176 ms for browse and 252.600 ms for foreground reply at size 64. These
remain open despite the later passing samples. An earlier first live sample
needed 852.8 ms to usable readback, including 369.8 ms before native work; it is
not discarded. Prior 475–539 ms one-shot CLI observations used different setup
and did not separate a fresh current view, so are not matched current benchmarks.

| Finding / retirement item | Disposition and closure evidence |
| --- | --- |
| Repeated mutation evidence/display construction | **Removed narrowly:** exact shared row is resolved once; normal mismatch/context/source mutation refusals remain. |
| Row lifetime within large evidence lists | **Bounded:** real six-reference normal-route test observes unused rows released before dispatch; required mutator context survives, followed by saved readback and exact undo. |
| Ordinary-loop tail latency | **Open:** retain the two CLI misses and first-use outlier; no all-250-ms or integrated qualification claim. |
| Exact verifier/parsed-work and actual label mutation | **Open, not remeasured:** retain the 7069b18b 34/18-byte residual, roughly 8 KB parsed growth and whole logical-label mutation work. |

Iteration accounting, including the fixture-only shared-evidence-dict repair and
added current-view instrumentation, is retained in the receipt. No native rebuild,
full render/media proof, integrated suite, disk admission, private media, authority
or default change was required or performed for this ordinary-loop checkpoint.

### Publication required-write set — no barrier removal qualified

The normal repeated field-plus-note save was audited before attempting another
publication change. The first save creates 58 objects; after exact undo, each
of three distinct steady saves creates 49 objects / 27,529 bytes at both 0 and
64 unrelated routines. Every new object is unique and reachable from the final
root. The 51 steady **file** syncs are those 49 content files, one frozen manifest
and one pending HEAD; there are also 11 directory syncs (62 barriers total).
No superseded/intermediate/unreachable content write was found. This does not
prove that the representation itself is minimal.

The existing `definition_components._put` syncs each content file before rename.
`durable_objects` already groups child-directory durability. `ScopedComponentUpdate.stage`
constructs its immutable graph off lock, `_persist_manifest` makes the frozen root
durable, and `_publish` performs final authentication and one atomic HEAD replace.
The executable accounting test observes those boundaries without changing them.
Its complete-graph reachability walk is untimed test-only work, not a proposed
ordinary write/read-set scan. The initial diagnostic observer missed compact
base64 child edges; that observer error was corrected before interpreting the
reachable set.

The focused accounting samples put steady file sync time at 34–63 ms and
directory sync time at 3–5 ms. They must not be equated with the entire commit.
The unchanged normal loop then measured commit medians of 169/201 ms at size 0
(live/CLI) and 149/148 ms at size 64, with native medians 1.6–2.3 ms. Usable current
readback medians were 424/709 and 336/594 ms respectively. Three samples per entry
and all setup/admission, spreads, counters and historical-observation clocks are
in [the receipt](validation/restore-publication-required-write-set-v1.json).
The ordinary loop remains **red**: size-0 CLI browse took 396.872 ms once against
the unchanged 250 ms threshold. Prior CLI misses are not erased. No wall-time
improvement is claimed, and no production code changed in this checkpoint.

Four actual normal semantic-save publication boundaries now have fresh-process
crash controls: `metadata_staged`, `manifest_durable`, `head_pending_durable`,
and `head_published`. A reader held on the old immutable root renders exact old
content while each writer is deterministically gated, and after abrupt process
loss. A separate fresh server reopens complete old state before HEAD publication
or complete new field-plus-note state after it, with no replay/admission/discovery.
The first observer compared two elapsed-clock fields as semantic content; only
`query_seconds` and `freshness_seconds` are now excluded from that exact content
comparison. Corrected controls pass (4 tests, 16.62 s). These are real process
crashes, not a power-loss simulation. Existing barrier placement is unchanged.

| Finding / retirement item | Disposition and next proof |
| --- | --- |
| 49 required immutable content files per steady local save (`_put`, `MetadataMap.changed`, `OwnerIndex.changed`, `ScopedComponentUpdate.stage`) | **Open representation cost:** all are final-root reachable; deleting writes or suppressing file fsync would be unsound. No stale writer/helper identified for removal. |
| Grouping directory barriers only (`durable_objects`) | **Keep:** already used; further grouping alone addresses only 3–5 ms observed, insufficient evidence for a dominant architectural improvement. |
| Fewer file-content barriers | **Not implemented:** requires fewer primary files, e.g. versioned authenticated extents in a durable container or coarser primary records. This changes object-location/reader and migration contracts. Require fixed-touch read/write tradeoff plus corruption, interruption/power-loss, held-reader, exact inverse and frozen-output proof before adoption; no hidden pack, second store or syncfs shortcut. |
| Normal publication process-loss/frozen-reader boundary | **Closed narrowly:** focused normal-route four-stage test passes on public raw fixture, preserving complete old/new root behavior. |
| Total ordinary latency / exact verifier and parser work / real label mutation | **Open:** current CLI tail reproduced; earlier 34/18-byte residual, roughly 8 KB parsed growth and whole-label mutation remain separately pinned, not remeasured or waived. |

Process accounting: 26.62 s for the accounting plus initially miscompared crash
controls; 16.62 s for the corrected crash controls; 32.17 s for one unchanged
ordinary-loop run (1 pass / 1 latency failure). Two instrumented discovery probes
had separate fixture admission and unmeasured elapsed time; they are not latency
benchmarks. No native rebuild, full render/rebuild, integrated suite, private media,
disk admission, authority/default, main, merge or target change occurred. Further
publication tuning is not justified by these measurements without the primary
representation decision above.

### One batch feasibility candidate — rejected before integration

The publication pass is bounded to one candidate. First, exclusive stage
accounting now observes exactly one steady normal semantic save (not its undo),
on the existing public 0/64 fixtures. The final instrumented commits took
108/107 ms. Excluding nested fsync time, dependency guards took 22/23 ms,
changed-reference validation 7/8 ms, object construction/checking/serialization
15/22 ms, final binding checks 16/16 ms, and object authentication 3/2 ms.
There are two dependency guard calls and three changed-reference validations
inside commit, 61 object-put attempts, two manifest constructor calls and one
actual publisher. Attempt counts are not new-file counts. These are diagnostic
observations with test instrumentation; their ranges differ from the initial
attribution and prior unprofiled loop, so they are not a speed comparison.

One test-only batch candidate puts the actual 49 newly written objects into one
file: a 16-byte header, sorted 48-byte digest/offset/length records, and exact
canonical content. It binary-searches records without loading a whole index,
and authenticates only the selected content with its unchanged original SHA.
Even giving it the correct batch identity in advance, every selected read adds
64–304 routing bytes. The same 27,540 payload bytes require 39,700 read bytes
(12,160 extra, 44.15%). The file occupies 29,908 bytes before any global locator
metadata. Actual constructor instrumentation counts one file-content sync and
one directory sync. That is a real barrier reduction, but fails the required
selected-read work control; it is not sufficient for adoption.

The executable test asserts that split verdict: the existing layout fails the
one-data-barrier goal and passes selected-read work; the candidate does the
reverse. All 49 extents preserve their exact bytes and identities; selected
corruption and missing identity refuse, and the old batch remains readable when
another batch is created. This is a deliberately optimistic primitive feasibility
check, not normal-store integration, source emission, or a replacement proof.
The existing normal save still browses the actual changed field and exactly
undoes through the unchanged writer. See
[the receipt](validation/restore-publication-batch-feasibility-v1.json).

| Finding / retirement item | Disposition and next proof |
| --- | --- |
| Indexed per-publish batch with independent extents | **Rejected:** loses selected-read work before global object-location routing is included. Test helper only; no production import, API, cache, file format, migration path or alternate writer. No second candidate attempted. |
| Repeated semantic/ownership validation against the same observed immutable parent (`ScopedComponentUpdate._checked_changes`, `ObjectAccess.require_changes`) | **Open shared boundary:** two guard calls and three ownership checks inside one commit. A future revision-bound proof reuse must keep final object/input authentication, exact HEAD binding, true dependency conflicts, corruption and independent composition controls. This pass removes no guard. |
| Candidate crash/restart/migration and end-to-end speed | **Unqualified, not retained:** reject at necessary read-cost gate rather than build a new store. Existing production four-boundary/frozen-reader proof from 14dfd617 remains unchanged. No power-loss or migration claim for the candidate. |
| CLI tail / exact verifier and parsing / actual label mutation | **Open unchanged:** no ordinary-loop or integrated rerun to replace existing red evidence. |

Focused process accounting: first attribution/primitive test 18.51 s (2 tests);
second run with actual candidate barrier instrumentation 14.25 s (2 tests);
final run with both baseline/candidate verdicts derived from observed barrier
counts 13.61 s (2 tests). These instrumentation changes did not change encoding
or tune latency. An initial cProfile discovery mixed save and inverse
(0.475 s profile aggregate, not wall latency), so it was replaced by one-save
exclusive attribution. No native rebuild, full render/rebuild, integrated suite,
private media, disk admission, authority/default, main, merge or target change.

### Invocation-bound publication verification

Normal publication can now retain one logical result from its existing verifier
inside a single commit invocation. It binds the base/live immutable roots,
canonical owner/store and original path, exact changed definitions and expected
identities, removal/absence coverage, composition policy, dependency callback
and captured inputs, consumed/written registrations and their operation frame.
Indexed values contribute their primary root descriptor, without row enumeration.
The generated staged manifest and staged authentication registrations are bound
as well. A changed staged input refuses; a moved HEAD restages/re-derives against
the new parent. Nothing is persisted or shared with another request/revision.

The existing scalar dependency guard explicitly exposes every captured positive
and negative type, entry, source-cell, consumer-membership, incoming-relationship
and comment-boundary input. Opaque callbacks retain their locked execution;
legacy/unknown identity shapes fall back. The same verifier remains in
`_derive_changes`; `_checked_changes` may reuse its exact result. The duplicate
pre-stage ownership call is removed, and equivalent composition no longer
re-derives the same ownership result. Final object/input/tool byte authentication,
locked HEAD comparison, staging protocol and every durability barrier remain.

The red normal-route witness counted forward 3 ownership / 2 logical checks and
exact-parent inverse 2 ownership / 2 logical checks. Supported save and inverse
now each derive one of each, recorded by exact root/write/dependency/coverage
identity. Exact-parent inverse has no routine callback; it is not credited with
an invented one. Normal source readback and exact undo pass at both sizes.
Changed write set/reference, dependency/absence coverage, callback inputs,
owner/frame, returned manifest and staged registration all refuse after staging.
Same-size consumed-object and original mutation still refuse. A deterministic
post-stage parent move composes a foreground note with no native job discard or
retry; a real seed/input conflict preserves the foreground state and refuses.
Sequential/gated disjoint fields, new incoming dependency, namespace collision,
full clean source comparison and four crash/frozen-reader boundaries pass in the
focused 29-case selection. Final extra frame and exact-identity controls also pass.

The paired ordinary loop uses one admitted fixture per size, separated structural
warmup and three real saves per entry/mode, with exact undo and distinct equal-width
names. Its prior-order control reintroduces the old verification calls through
the **same** solver/publisher; it is test-only, not a product flag or second writer.
Order is reversed at size 64. Every save has 3,563 → 2,715 index-node lookups,
with unchanged object-auth bytes (371,865 / 371,899), 14,454,680 native-tool bytes
under lock and 51 file syncs. Native visits remain four. Final commit medians
(prior → reuse, ms): 156 → 130 live / 168 → 161 CLI at size 0; 140 → 142 live /
126 → 131 CLI at size 64. Timing is mixed; fewer logical derivations are proved,
not universal wall-time improvement or a new latency qualification. All spreads,
foreground/durable/usable clocks and polls are retained in
[the receipt](validation/restore-request-publication-proof-v1.json).

| Finding / retirement item | Disposition and evidence |
| --- | --- |
| Repeated proof for unchanged parent/write/dependency identities | **Replaced narrowly:** one invocation-local result; exact normal save/inverse identity witness passes. No cross-request cache or new portable authority. |
| Stale stage or altered proof coverage | **Closed for tested shapes:** input/result/registration changes refuse; changed HEAD re-derives, disjoint work composes, true dependence refuses. Same-size byte corruption still fails independent final authentication. |
| Unknown callback / legacy index / unsupported identity | **Keep conservative verifier:** no inferred purity or proof identity, no fast-path claim. Coordinated stage callers remain unchanged. |
| Byte authentication, locked HEAD and 51 file syncs | **Keep:** all still measured. No barrier, mutable-source check or frozen-reader guarantee removed. |
| Actual latency, parser growth, label mutation and full replacement | **Open:** paired timings do not erase earlier CLI tails or the residual 34-byte exact-work delta. No integrated/default or migration qualification inferred. |

Process accounting is explicit in the receipt: red 14.33 s; first candidate
observer failure 13.23 s; mutation/adapter run 41.45 s; parent-adapter correction
7.43 s; focused controls 98.04 s; final frame/identity controls 16.04 s; two paired
runs 34.89/35.56 s; strengthened exact-identity witness 12.80 s. Observer repairs
were the nonexistent inverse callback, MCP-shaped evidence sent to the CLI, and
counting the foreground comment's stage as the pending semantic stage. Production
review also bound the object publication frame and indexed storage root explicitly.
No native build, integrated run, per-edit full render/rebuild, disk admission,
private media, authority/default, main, merge, target or Pandora change occurred.

### Normal CLI session and exact completion wait

The CLI lifecycle audit distinguished caller work from server work:
`tools.restoration.main` performed one operation per process, constructing a new
`RestorationClient` and negotiating its app contract each time. The CLI itself
had no automatic polling loop; the reference host's `Session.complete` launched
additional one-shot `state` calls. `restoration_mcp.create_server` already offered
concurrent, persistent tools over one client, but through a separate startup
entry, and historical state had no completion wait. The three baseline cases
fail specifically at missing normal `--stdio` mode / rejected `wait_seconds`.

The normal command now exposes that **existing MCP protocol** explicitly:

```sh
python -m amiga_reversing.tools.restoration --server http://127.0.0.1:8123 --stdio
```

An MCP host uses the same `restoration_*` tools and parameters. The existing
one-shot `--target PROJECT OPERATION` form remains unchanged. Mixed one-shot
arguments in stdio mode refuse instead of being silently ignored. The legacy
`restoration_mcp.main` delegates to this same startup path; its duplicate parser
is removed, while the shared typed factory remains for actual callers. No daemon,
new operation family, REPL grammar, wire protocol or local analysis authority.
The HTTP project server must already be running, as before.

Existing exact historical `state` gains optional finite `wait_seconds` (0–30).
It waits on a condition over the existing disposable job registry, releasing its
lock while blocked. Terminal publication wakes waiters. One request reports the
exact completed/failed job; timeout reports running and does not cancel or retry
work. Current options mixed into historical scope, wrong/unknown owners/jobs and
invalid waits refuse. This also works from one-shot JSON parameters. An older
server that lacks the optional field refuses; there is no silent poll fallback.
The result is still `current_evidence=false`, with no top-level current revision.
A following normal inspect authenticates current inputs/tools and requires the
published revision; an intervening save makes that old expected revision refuse.

The final 0/64 witness uses one admitted fixture per size, separate structural
warmup and three real field-plus-note/readback/undo cycles in each mode. Session
mode observes **1 process, 1 handshake, 16 server operations, 3 completion waits**
at both sizes. The one-shot/poll control observes 18/19 processes and handshakes,
6/7 completion requests. Actual subprocess and incoming-request hooks count these;
there is no mocked dispatch or assumed process counter. No whole-member discovery,
history/decision replay or per-edit full render/build occurs. Every edit still
has 51 file syncs, 14,454,680 native-tool bytes authenticated under lock and four
native visits.

Final medians (ms), one-shot → session at 0 / 64 unrelated routines:

| Clock | 0 | 64 |
| --- | ---: | ---: |
| Foreground proposal | 164 → 58 | 123 → 65 |
| Actual durable commit from dispatch | 398 → 235 | 319 → 345 |
| Observed completion | 493 → 239 | 349 → 349 |
| Fresh usable current readback | 653 → 299 | 519 → 390 |
| Observation after actual commit | 96 → 4 | 31 → 5 |

The change removes launch/poll overhead; backend commit timings remain mixed,
not a claimed solver/storage speedup. Session startup is **0.836/1.273 seconds**,
first authenticated state 0.110/0.048 seconds, admission 1.009/5.067 seconds;
those costs and warmup are separate, not hidden in repeated-request timing.
One-shot foreground still reproduces a **385 ms** miss at size 0. Session samples
pass the unchanged 250 ms read/proposal/current-view gate, but do not replace
cold one-shot budgets or earlier 397/257/253 ms red evidence. Samples and spreads
are in [the receipt](validation/restore-normal-cli-session-v1.json).

| Finding / retirement item | Disposition and proof |
| --- | --- |
| Repeated CLI launches and caller completion polls in sustained work | **Closed narrowly:** same normal CLI supports existing persistent protocol and one exact wait per edit; three-cycle real 0/64 process/request and current-readback gates pass. One-shot remains supported for its callers. |
| Foreground progress while a completion request blocks | **Qualified:** deterministic real condition/native gates permit browse, comment, exact undo/readback and another save before release. Disjoint semantics compose; actual input conflict preserves foreground state and refuses. |
| Timeout and acknowledged-source currency | **Qualified:** timeout reaches the actual condition wait, does not cancel/retry, and leaves job running; stale current lookup refuses after a newer save, while historical acknowledgement remains historical. Exact inverses and fresh process reopen pass without admission/replay. |
| Legacy MCP entry parser | **Removed:** one shared CLI lifecycle; compatibility shim retained for existing host configurations. Retire shim only after caller/config migration at reviewed cutover, not by deleting the typed factory. |
| Stale interface tool count | **Corrected with evidence:** f2c41868 already had the same 20 tools. Require the exact pinned name set instead of stale 18; no new tools or semantic coverage claim. Three legacy entry parity variants pass after correction. |
| Storage/parse/label mutation, cold CLI and full replacement | **Open unchanged:** no authority switch, budget waiver or broad/default qualification inferred from this sustained-session result. |

Focused accounting: baseline 3 reds in 3.48 s; first lifecycle/wait 3 passes in
22.60 s; safety/compatibility 38 passes and 3 stale-count failures in 23.75 s;
only those interface variants plus the raw historical/current-source control
4 passes in 9.75 s; final lifecycle 2 passes in 24.02 s; deterministic timeout
1 pass in 3.75 s; explicit foreground undo/control 2 passes in 10.45 s. No native
rebuild, integrated suite, media rebuild, disk admission, private F.O.F.T.,
default/main/target change, merge or Pandora change. Tested on this Linux worker
and installed MCP SDK; no arbitrary-load, cross-platform or full-game latency claim.

Post-timing review also closed an input-validation edge: a huge integer wait
raised `OverflowError` during float conversion before its range check. A six-case
before-lookup witness reproduced one failure / five passes (1.05 s). Range-first
validation plus the existing real positive/timeout wait now pass all seven cases
(4.03 s). No job lookup or source access occurs for invalid waits. This refusal
ordering does not change the timed valid requests; no timing rerun was commissioned.

### Public integrated checkpoint — 0bc64a5c (2026-12-11)

The unchanged **v26 normal one-shot contract** ran once on clean
`0bc64a5cc5ae19630407ef9c97dc24b517281c99`, native
`61a0d433f4f424db421de84cce4a56f62143f0aefd0186ad9c875d2f40843c3c`:
**47/52 correctness, 159/159 compatibility; replacement remains red**.
[Exact command, identities, outcomes and measured work](validation/restore-integrated-0bc64a5c-qualification.json).
Reviewed local Copperline/Kickstart identities passed preflight in the runner's
launch environment; both public raw/disk machine cases executed successfully.
No missing prerequisite was credited as a pass. Native identity, inode, size
and mtime were unchanged; no native build. Previous integrated engine identity
was different, so these clocks are not a like-for-like speed comparison.

The current inventory maps 71 commands, 51 scoped commands and 26 operations;
there is no catalog drift or unmapped entry. Retained effects are **74 passing,
one failing, 30 explicitly excluded**, not 105 passing capabilities. The failed
family is string selection. Historical `restore-session-reuse-v2` v20 counts
remain frozen design-time evidence; v26 and this receipt are the current matrix.
The sustained raw session receipt remains supplementary: it does not replace
cold one-shot 250 ms gates, broaden semantic scope, or select a default.

Ranked blockers and disposition:

| Gate / exact path | Evidence and next disposition |
| --- | --- |
| Data-owner and named-string saves, `source_identifier_records.validate_changes` | **Shared product defect fixed in focused checks:** empty producer lists are authenticated scalar `[]`, not chunk maps. Validate that exact empty representation, retaining native checks for nonempty contributions; never interpret missing/malformed data as empty. Existing data-owner normal batch and canonical disk named-string route now save/reopen/undo. Data-owner clean oracle and independent whole synthetic media rebuild pass. Partial identifier coverage remains partial. No native, writer or authority change. |
| Raw `ordinary_work_scale`, `scaling._measure` | **Harness failure / scaling unqualified:** assumes `export()['package']` although raw default export is `source_text`; package needs explicit `binary_assets`. It aborts before intended scale assertions. Repair this adapter separately with a discriminating package control, then rerun only raw scale. Missing observations are not zero work. |
| Default raw scoped diff, `live_working_session` | **Product work gate remains red:** fixed edit with 0→64 unrelated routines hashes 186,904→211,738 bytes and parses 84,963→97,371. Unrelated types also grow work. Disk unrelated-owner work is flat in this case. Explicit source-routing admission is a different, narrowly qualified path. |
| One-shot foreground | **Latency remains red:** rename 331–431 ms; local scope planning up to 506 ms; one review-note proposal 259 ms, against unchanged 250 ms. Live request, cold launch, durable completion and current readback are distinct clocks. No new performance claim from the validator repair. |
| Default mutable disk authority | **Safety retained / work red:** media authentication under lock grows with actual media; 14,454,680 native-tool bytes also authenticated. Opt-in sealed input evidence remains separate; no default change or weakened mutable check. |
| Wider semantics / migration / retirement | Whole affected-owner reconciliation and conservative unknown/call widening remain explicit. One-hop cross-owner qualification is not arbitrary SCC support. Public synthetic qualification is not private-media pilot/cutover approval. Pandora tools remain specialist-only. |

The live scenario accepts originally gated independent work with **zero discarded
or retried jobs** at every scale; its real conflict discards one job explicitly.
Useful overlap is 0.61–1.15 seconds in non-conflicting samples. These semantic
controls passed even though raw diff work failed. No stale historical job receipt
was promoted to current-source evidence.

Process accounting: one integrated run **1,020.93 s** including **51.67 s**
compatibility. A missing `/usr/bin/time` wrapper exited before runner launch;
that was setup failure, not a second run. Focused trace was 2.55 s. The first
five-case red check took 10.26 s: one real data-owner failure, three malformed
scalar controls and one faulty test observer (raw named range did not exercise
the empty family). Existing identifier checks plus the first focused correction
were **18 passes / one observer failure in 51.74 s**. A 7.69 s observer-only retry
confirmed that raw range was the wrong witness. Reused the actual canonical
**disk** named-string route from the integrated failure: final two normal-route
checks **pass in 12.66 s**. The earlier observer failure is retained in the compact
receipt, not counted as a product red or erased. No integrated rerun or extra
native setup was commissioned; no game media or target publication was used.

### Raw scale observer and matched live profiles — after befce43f

[Focused receipt and exact commands](validation/restore-raw-scale-live-profiles-v1.json).
No integrated rerun or native build; same `61a0d433…` engine. The raw scale
observer now requests the documented `binary_assets=true` export, validates the
real package inventory, and requires its entry bytes/name to equal the actual
raw export. Missing package/file and inconsistent source controls all refuse
(three passing controls). There is no inline-text fallback.

The **one full `ordinary_work_scale` case passes correctness and its unchanged
latency/work assertions**, in 62.88 s (64.39 s runner). It executes all five
code/chunk cohorts, fresh-process reopen, clean native source/fact comparisons,
real package validation and exact inverse. Every edit has 2 decoded visits,
4 dependency nodes, 4,057 copied definition bytes and one reopened semantic
owner. Foreground proposals are 134–175 ms, durable results 472–840 ms, cold
reopen 183–315 ms and packaged exports 294–3,266 ms. This focused runner leaves
all 51 unrequested cases unexecuted/red; it does not refresh the integrated score.

**Passing these particular work assertions is not proof of bounded total save
metadata.** At 0→192 unrelated routines, under-lock object hashes grow
160,331→567,595 bytes; whole semantic-job parsed bytes grow
104,230→511,782 (not a lock-only parsing counter), while native work stays
fixed. Mutable native-tool authentication remains 14,454,680 bytes under lock.
Keep this publisher/metadata boundary open; no authentication was bypassed.

The existing live session was then run once per profile with identical actual
source/metadata hashes at raw 0/64 unrelated routines, 0/16 unrelated types and
the existing true-conflict control. Admission is explicit and separately timed;
`source-routes-v2` is not input sealing, disk admission or a default selection.

| Raw cohort | Default diff hash / parse bytes | Admitted diff hash / parse bytes |
| --- | ---: | ---: |
| Baseline | 186,904 / 84,963 | 185,634 / 83,141 |
| 64 unrelated routines | 211,738 / 97,371 | 185,634 / 83,141 |
| 16 unrelated types | 191,044 / 87,031 | 189,770 / 85,209 |

Both aggregate profile tests remain **red** under the unchanged exact-work
assertions (56.76 s total). Each cohort's real dependency/source oracle,
missing-change negative, fresh reopen, atomic comment and independent nominal
save pass, without full source snapshots on the measured diff. Independent
jobs have zero discard/retry; the genuine conflict explicitly discards one job.
The candidate proves code-only equality beyond the previous isolated edit, but
**does not qualify the broader replacement**: the type cohort reads two extra
index objects, makes six extra lookups and adds 2,068 parse / 4,136 hash bytes.
Definition payload (4,321 initial bytes) and owner metadata (5,355 initial bytes)
are fixed. Exact semantic keys behind the added index frontier are not yet
established; no fourth representation or blind geometry change was attempted.
The admitted type cohort also has a 266 ms foreground browse outlier, retained
against 250 ms; cold CLI and durable clocks remain distinct.

Next priorities: (1) the admitted type-dependent index frontier; (2) default
raw save metadata/authentication growth despite flat native work; (3) existing
cold/foreground latency misses; (4) unchanged mutable disk/migration boundaries.
Disk cohorts were not rerun; prior integrated disk results remain separately
pinned. Global label mutation was not exercised by this field/seed/comment
session and retains its existing open gate. No private media, full media
rebuild, default/main/target/Pandora change or merge.

Observer accounting: the first package-negative test had two expectation errors
(it caught `ContractFailure`, whereas the existing `check` raises
`AssertionError`), repaired and rerun in 0.46 s. The first raw scale execution
was not repeated. No production implementation changed in this checkpoint;
new optional arguments select profiles only inside the existing test case.

### Control-proof metadata on the raw save path — after daef09be

[Matched endpoint receipt, frontier and commands](validation/restore-control-metadata-v1.json).
The new normal-entry witness uses **the exact raw-scale source/metadata and
field removal**, at 0/192 unrelated routines, on default and explicitly admitted
owners. All actual payload hashes match the previous fixture. Fresh workers
record initial/final authenticated objects, first-observed logical family,
shared/unattributed index work, publication bytes and whole-job parsing. These
are real reads, not owner-size proxies; first-consumer attribution is not a claim
that shared routing nodes belong exclusively to that family. The semantic
frontier remains `Pair` field 2 and routine `[0,6)` (instructions 0 and 4).

The baseline endpoint tests both stay red under the new exact total-work check
(75.76 s). Explicit admission already removes most default growth, but not all:

| Semantic-job counter, 0 → 192 routines | Default baseline | Prior admitted | This admitted cut |
| --- | ---: | ---: | ---: |
| Hash bytes under exclusive lock | 160,331 → 567,595 | 144,962 → 148,483 | 137,466 → 137,602 |
| Total hash bytes | see receipt | 259,926 → 266,962 | 244,934 → 245,200 |
| Parsed bytes (whole job, **not lock-only**) | 104,230 → 511,782 | 92,213 → 100,164 | 82,113 → 86,679 |

The trace found `definition_type_scopes.dependencies` rebuilding fingerprints
by serializing indexed logical descriptors. In particular,
`policy/seeded_code_entrypoints` includes the unrelated roots. The v3 label
header already avoids its corresponding large scan. This change extends that
**same primary-header mechanism** to the other existing control-proof families;
it does not change what a dependency means or narrow its membership. Removing
the remaining full fingerprint scan accounts for exactly 10,100 / 13,485 parsed
bytes in the two admitted endpoints. The authoritative owner writer computes
the same `sha(canonical(logical group))` before indexing and atomically stores
it in a versioned v4 header. The existing dependency reader consumes it; full
snapshot audit independently recomputes it. There is no extra proof map, cache,
solver or publisher.

Explicit `source-routes-v2` admission now records
`source_dependency_metadata=control-logical-metadata-v1`. It authenticates the
old snapshot, preserves the exact logical document and accepted `Pair` proof,
compares old/new dependency identities, and publishes through the existing
root transaction. Old v2/v3 roots retain the full-fingerprint reader; ordinary
read does not upgrade them. The normal owner writer updates the identity when
a control-family definition changes. The label schema/error contract stays v3.

| Audit / retirement item | Disposition and evidence |
| --- | --- |
| Indexed control metadata fingerprint rebuilt during a local field save | **Reduced coherently:** existing primary header/writer generalized; normal save and exact inverse pass while any canonical serialization of an indexed control family is made an executable failure. Both endpoint clean source/fact oracles, fresh reopen and exact inverse pass. |
| Wrong/missing proof or actual changed control input | **Fail closed:** all three normal-route controls enter the conservative wider path; forced broader refusal preserves HEAD. False stored metadata identity fails full audit. |
| Old saved/admitted input | **Qualified on public fixtures:** old v2/v3 headers remain readable without mutation, explicit re-admission is idempotent and does not refresh scalar proof identity. Encoding-only history still has no authored delta; changed unique routine ownership remains unassigned. |
| Fingerprint fallback / v2-v3 readers | **Keep for migration:** retire only after reviewed project/caller cutover. No default/profile selection change and no parallel writer introduced. |
| Exact total hash/parse work | **Still red:** admitted residual growth is 266 total hash / 136 locked hash / 4,566 parsed bytes. Native visits and copied definitions remain fixed. No counter exclusion, padding or geometry adjustment. |
| Admitted 16-type diff growth | **Separate open gate:** two extra index nodes remain unqualified. `source_globals/declarations` is not a captured control dependency; sharing a physical owner root does not establish a common cause. No new claim or rerun of that cohort. |

Cost is explicit: initial migration/admission is 0.716/20.542 s before and
0.854/23.244 s after at the two sizes; this includes cold analysis and is not
ordinary reopen latency. Selected owner-metadata initial reads rise by 2,604
bytes, replacing 10,100/13,485 index bytes. Ordinary immutable bytes written stay
**20,999** and file syncs stay **39**; no durability barrier was removed. Single
instrumented durable samples are 430→568 ms at size 0 (worse) and 390→378 ms at
192. This is a measured work reduction, **not** a general speed or 250 ms claim.
The remaining 14,454,680 mutable native-tool bytes under lock are unchanged.

Focused accounting: prerequisite identity assertion red in 2.92 s; initial
admission/refusal controls 3 pass in 7.06 s; post-change endpoint plus old label
controls 1 retained work red / 5 pass in 58.14 s; expanded migration/refusal
controls 4 pass in 9.80 s; no-rescan normal save/inverse 1 pass in 5.54 s;
history/attribution controls 2 pass in 6.38 s. One throwaway trace initially used
an instruction-row catalog instead of the actual target context and refused
before saving; corrected without a broad solve/media loop. Probe wall time was
not separately instrumented. No native build or integrated run, private media,
disk authority/default/main/target/Pandora change, pilot or merge. Existing
independent frozen byte evidence stays separate; this metadata-only cut uses
the same clean full semantic/render oracles, not a per-edit media rebuild.

### Actual label/control writer audit — after efdf4899

[Test-first receipt and commands](validation/restore-label-control-writer-audit-v1.json).
No production code or identity format changed. The new normal-route case keeps
the original assembly **identical** across three cohorts: no extra state,
64 unrelated labels, or 64 unrelated routines. A fixed reachable carrier supplies
label sites independently of routine roots; the same raw tail supplies the
independent roots. Label6 add/edit/delete/rename and root146 add/edit/delete are
identical requests across cohorts. Each of **21 edits** matches clean full source
and logical facts and fresh reopen; selective/final undo restores the exact root
and source. Admission/audit/oracles are outside the measured saves.

The same-work baseline is **red for all seven writers** (238.67 s). The concern
is confirmed: v3/v4 capture moves a complete flat-map fingerprint onto an actual
label/control write; it is not an incremental identity.

| Operation / metric | Base | +64 labels | +64 routines |
| --- | ---: | ---: | ---: |
| Label-add primary control fingerprint bytes | 11,027 | 42,263 | 42,515 |
| Of those, physical label-map bytes | 1,710 | 32,928 | 33,180 |
| Rename primary control fingerprint bytes | 5,902 | 26,725 | 26,891 |
| Control-add primary control fingerprint bytes | 11,810 | 43,045 | 43,306 |
| Label-add total canonical bytes, semantic worker | 1,335,324 | 1,908,629 | 5,132,533 |
| Label-add stdlib JSON parse bytes, worker | 313,668 | 484,571 | 1,471,861 |
| Label-add instrumented native allocation requests | 501 / 10,960,247 B | 549 / 11,200,133 B | 1,087 / 28,915,372 B |
| Control-add instrumented native allocation requests | 545 / 11,488,770 B | 593 / 11,729,072 B | 1,913 / 30,740,794 B |

The native counts are **actual semantic-worker TLS deltas** on the existing
admitted image, with enabled instrumentation and unchanged image-set controls.
An initial driver-thread snapshot was invalid (zero deltas while worker ran);
its numbers are excluded. A focused six-save follow-up repaired that observation
without repeating the clean-oracle matrix (45.86 s, pass). Python traced peaks
in the full matrix range roughly 19–34 MB, including driver/server and observer
cost. These are not allocator event totals; native cumulative requested bytes
are not live/peak capacity and cannot be added to Python peaks. CLI/libc/Python
allocator events, native-internal parse byte totals and CPU-cache misses remain
unmeasured. Canonical/object and stdlib JSON counters overlap, not additive.

The larger problem remains visible: label edits use
`whole_accepted_cfg_reconciliation`; root edits use native reachability plus
accepted-CFG reconciliation. Unrelated routines grow accepted inputs from 70
to 198 instructions. These are conservative current fallbacks, **not proof that
all those source effects genuinely require a global solve**. In these samples,
primary fingerprints are about 0.4–2.3% of all canonical bytes. Removing only that
scan would not qualify the ordinary workflow or its time/memory budgets.
Tracing inflates the baseline clocks; the receipt separates those clocks from
worker-only follow-up and from admission. No new 250 ms claim.

| Actionable finding / retirement item | Disposition / closure proof |
| --- | --- |
| `definition_group_index.store_group` hashes a complete logical map on every affected v3/v4 header write | **Confirmed open:** all normal add/edit/delete/rename effects exercised; fixed-touch bytes grow. Retain current safety until versioned proof migration is qualified. |
| `definition_components.from_document` calls `type_scopes.dependencies` on flat groups before constructing primary metadata | **Same replacement boundary:** a header-only change would leave this import-time scan. New analysis/import and ordinary writers must use the same staged primary record identities. |
| Whole-owner source/CFG reconstruction on actual label/control writes | **Larger open burden:** complete consumer/namespace and reachability closure must justify narrowing. Do not call a global scan bounded or drop conservative unknown/call effects. |
| Native allocation observer sampled wrong thread | **Corrected:** optional test observer samples already loaded images on real worker; six real positive samples qualify. No extra tool load/authentication or native rebuild for counting. |
| Stale/negative dependency safety | **Preserved:** exact valid request replay refuses stale revision; a different authored `Carrier` definition causes a real namespace collision refusal. Concurrent real label change rejects the pending semantic result, preserves foreground comment and supports exact inverse (2 pass, 12.92 s). |
| Scalar 136-byte lock residual / 16-type diff / disk limits | **Separate and unchanged:** no geometry, padding, scope exclusion, admission/default or authority change. |

The smallest credible identity design is **one primary-root identity**, not a
fourth routing experiment or a cached flat digest:

1. Version the identity semantics. A bounded primary group header binds canonical
   owner/family/kind/count, the existing authenticated chunk-index root/domain,
   and the complete order reference where relevant. Its content address becomes
   the new dependency identity. Drop the flat logical hash from this new version.
   Legacy/unbounded inline-order or unknown shapes require explicit migration or
   wider fallback. Updating one leaf then uses the existing path-copy publisher;
   it does not reserialize every sibling. SHA256 of arbitrary flat JSON cannot
   generally be updated from the changed leaf plus its old digest.
2. Fix the **shared producer boundary** before enabling it: stage each primary
   control header once through the existing encoder, derive new accepted proof
   bindings from those exact staged records, attach the owned proof outputs, then
   construct/publish one final root. `from_document` must not first generate flat
   fingerprints, and the writer must not encode the same group twice. No separate
   identity store or intermediate authoritative owner root.
3. Make proof migration explicit. Authenticate/recompute the old flat identities
   once. Convert only proofs whose entire old dependency set, input/tool/context,
   closed-boundary and consumer assumptions still match. Preserve every other
   proof/output field; version the binding schema so the new digest is never
   confused with the old meaning. Mismatching/unknown old proofs stay stale or
   widen/refuse. Never replace their bindings with current IDs merely because
   bytes still match. Ordinary read must not perform this migration.
4. Keep one encoder/solver/atomic writer. Old v2-v4 readers and flat fingerprints
   are migration-only inputs until reviewed project/caller cutover; do not
   maintain parallel old/new authoritative stores indefinitely. Qualify import
   and edit identity equality, exact source/fresh reopen/inverse, stale-proof and
   absent/order/unknown controls, omitted consumers, namespace races, held old
   readers and interrupted HEAD publication. The existing seven-writer fixed-touch
   red remains the work gate. Check total writes/allocations/reads too, then use
   one independent frozen rebuild at a final candidate.

This is an **outline, not an adopted format**. Implementing only an O(1) header
hash without the flat import producer and proof migration would be another
partial fix. Its limited share of current whole-owner cost also argues against
claiming it alone will make these operations immediate. No integrated run,
native rebuild, private media/pilot, default/main/target/Pandora change or merge.

### Local code-name reconciliation cut (2026-12-11)

The [focused contract and receipt](validation/restore-local-code-label-v1.json)
now qualify `label.rename` on one uniquely authored code declaration in an
**explicitly native-captured/imported canonical raw owner**. This is not default
admission, disk support, or permission to treat every label operation as lexical.
`append_metadata_seeded_code_label_local` adds a declared source name; unlike a
seed it does not add an entry point. The qualified lane requires an existing
accepted instruction boundary, complete native source-producer capture, no
competing entry/data owner, no runtime/storage alias, and no attached label
comment. Independent entry comments remain supported. The existing metadata
codec limits this lane to ASCII names shorter than 64 bytes.

The same native reference slots, emitter, metadata projector and atomic component
publisher now replace the canonical spelling and namespace claim. Instruction
cells, reference slots and reachability stay unchanged. The validator checks the
exact existing projector output, including authorship provenance; inverse uses
the authenticated prior groups rather than ignoring those fields. No whole-owner
`document()` or reconciliation call is permitted by the test. An exact selected
instruction-cell publication guard permits a concurrent unrelated comment;
a real competing namespace save refuses the pending rename without losing the
foreground change. Full clean source/logical metadata, independent fresh reopen
and exact revision/source inverse agree.

| Operation / finding | Disposition and evidence |
| --- | --- |
| Existing eligible code-label spelling | **Qualified narrowly:** base, 64 unrelated labels and 64 unrelated routines each perform zero tracked native allocation calls/bytes and zero accepted-CFG input instructions during the worker save. Four focused tests pass (47.50 s including admission/oracles). |
| Add/remove declaration, interior label, seed or competing entry | **Retain wider path/refusal:** winning names, boundaries or reachability can change. Existing normal seed control actually adds two and retracts two instructions; no name-only shortcut. |
| Namespace absence, alias and metadata codec | **Preserved:** actual collision, runtime alias/unsupported producer, competing entry and name-length controls refuse; 63-byte name agrees with clean source and exact inverse. Existing omitted/corrupt canonical producer controls remain effective. |
| Concurrent source changes | **Qualified lexical composition only:** deterministic unrelated comment composes and survives inverse; actual second rename to the destination causes explicit conflict. No disjoint-semantic composition claim for the whole canonical group. |
| Python policy materialization | **Still open:** unrelated labels increase policy rows 4 to 68, parsed bytes 77,954 to 92,947 and canonical bytes 37,005 to 156,911. Native reconciliation has been removed for this lane, not all unrelated work. |
| Default/legacy representation and unknown source bodies | **Keep:** a raw unclassified tail cannot be admitted as name-free. The fixture explicitly declares word-format tails; unsupported native producer classes stay wide/refused. `source-routes-v2` alone does not enable this lane. |
| Canonical references query / other semantic mutations | **Unqualified:** actual caller assembly changes are proved, but the optional canonical reference-query API and wider semantic edits are not added here. |
| Flat identity migration, parser/type/disk/cold gates | **Parked/unchanged:** identity scan is a small share of prior work; no new format, authority, default or latency waiver. |

Instrumented worker-route samples were 187.6–212.5 ms; they are not fresh-CLI or
end-to-end 250 ms qualification. Admission and full clean oracle costs are
separate. Focused safety tests took 44.40 s, alias/bounds 15.38 s and existing data
rename regressions 17.36 s. Expected implementation failures (6.39 s and 28.57 s)
exposed instruction annotation and exact provenance mistakes before publication;
both are fixed. No unchanged native compilation, 21-case matrix, integrated
qualification or full-media rebuild was repeated. The native engine identity is
unchanged. The earlier independent frozen media proof remains separate; this
checkpoint proves clean human-readable source/metadata and exact undo, without
claiming a new independent media gate. No broad fallback can yet be retired:
its remaining callers include seeds, unknown producers and ambiguous ownership.

Final strengthened gate: **4 pass, 46.85 s**. It explicitly requires zero native
allocation calls/requested bytes at each size, rather than equality alone; clean
source, fresh reopen and exact inverse pass on that final candidate too.

### One source authority / mixed-session prerequisite (2026-12-11)

The [normal-entry replacement contract](../tests/test_restore_unified_source_session.py)
and [pinned receipt](validation/restore-unified-source-session-v1.json) expose a
real integration gap. On the **same public original** and normal `Session`, the
`source-routes-v2` arm passes caller-to-helper references, a `Pair.second` to
`Pair.value` semantic edit with actual changed helper operand, local code rename,
full clean-source/metadata comparison, fresh-process export and exact inverse.
The canonical-symbol arm passes browse/rename/reopen/export/inverse but remains
**red** for references and scalar save. These are explicit product refusals, not
skips, empty diagnostics or mocked dispatch. No second admission is allowed in
the ordinary operation/reopen/inverse sequence; untimed independent clean analysis
is only an oracle and does not publish. The mixed run is 1 pass / 1 fail in
21.85 s. An actual unclassified-tail admission refusal passes separately in
3.72 s and leaves source and HEAD unchanged.

`source-routes-v2` is a primary **encoding profile**, not another solver or data
authority. Both paths already use the same immutable owner store, original/tool
bindings, source emitter and `ScopedComponentUpdate` publisher. The incompatible
source DTOs and dispatch guards currently make them two operational subsets:

| Primary data / path | Ordinary admitted owner | Explicit canonical capture |
| --- | --- | --- |
| `policy/*`, `definitions/*`, input/backend/context header | Authored current definitions and accepted spans/facts; shared reducer | Same authority and original identities; not a separate binary or source-text store |
| `source_globals/{labels,expressions,declarations,runtime_aliases}` and instruction definitions in `source_selections` | Native accepted DTOs contain symbolic spellings; semantic windows replace owned outputs | Native capture strips winning spellings into `source_globals/symbol_program`; typed use slots point to canonical symbol IDs and `source_symbol_row` links |
| `source_presentation` / full emission | Existing `source_definition_records.prepare_program` and emitter | Same preparation calls existing native resolver into private DTO arrays, then same emitter |
| Selected browse | Existing `ComponentView.query` reads accepted unit | Same query resolves that unit with `source_symbol_program.selected`; actual caller spelling is correct |
| Reference query | `_source_references` reads accepted instruction accesses and native-predicated data expressions | Blocked by `restoration_current.execute`, and separately by `_source_references`; unresolved stored names must not be reported as empty |
| Scalar semantic save | `definition_type_scopes.save/window` consumes admitted routine/type inputs and invokes existing solver; wider `_save_impl` remains available | `_save` unconditionally diverts this representation to `save_rename`, which refuses the scalar intent |
| Closed semantic proofs | Four `source_type_inputs/*` / `source_routine_boundaries/*` groups in this fixture | `source_symbol_program.capture` deliberately drops those groups plus epoch/projection/policy-input proofs; zero remain, so removing the dispatch guard would not restore sound permissions |
| Canonical names / namespace | Broad native reconstruction for code rename | Existing names-only certificate replaces one symbol/namespace/policy claim in the same publisher; not a general semantic writer |
| Root routing after explicit capture/import | `source-routes-v2` survives ordinary saves | `cc.import_current` replaces the owner from the document and does not carry manifest-only `source_routing`; this sample becomes legacy literal routing. Meaning/export survives, but the prior routing/work qualification must not be assumed |

The native information is complementary, not competing authority: semantic edits
need decoded accepted forms, complete entry/type/storage/call imports and observed
positive/negative lookup closure; emission and renaming need winning physical or
nominal declaration identity plus every owned use slot. Symbol membership alone
is not a flow proof. Existing `source_symbol_program.require_binding` correctly
binds nominal producer ordinals to the exact semantic policy. Updating that digest
without rebuilding the changed owned outputs would certify stale source.

**Smallest coherent unification boundary:** extend the existing accepted-source
producer/consumer seam, not rename eligibility or another index. Use the existing
native slot resolver to supply transient named DTOs to ordinary query/solver
consumers. Have the existing solver/source planner export changed owned canonical
instructions, expression/declaration claims and use contributions through the
same native symbol construction rules, then atomically publish those with the
policy and updated dependency proofs. The current native capture ABI takes the
complete globals/instruction program; it does not yet export a selected semantic
output bundle that preserves/retracts canonical IDs and shared declaration uses.
The selected resolver is read-only, not that missing producer. This is why simply
lifting `_save`/query guards, re-capturing the entire owner after every edit, or
refreshing old proof bindings is not the replacement.

Qualify that producer and semantic-identity proof migration together before
retaining scoped permissions across representation admission; preserve the
manifest routing profile through the explicit import boundary. The red mixed
session is the exit test: one admitted owner must perform both edits, show the
actual references/operands, retain full clean-source/metadata agreement and exact
inverse without another authority replacement. Missing/unknown producer classes,
aliases and reachability continue to refuse or widen. No production path was
changed or enabled in this checkpoint. In particular, seeds/control work, label
policy/parser growth, type-cohort diff, cold/default/mutable disk and the full
replacement qualification remain open. No integrated suite, native build, full
media proof, default/authority change, disk admission or private target work.

| Audit / retirement finding | Disposition / exit proof |
| --- | --- |
| Canonical guard in `restoration_current.execute` and canonical-only `_save` dispatch | **Required now, not stale:** retire only when ordinary readers/semantic producers consume canonical records through the shared seam and the mixed-session contract passes. |
| Capture drops old semantic proofs / global policy-ordinal binding | **Safety retained:** replace with proved semantic-identity migration and owned-output rebinding, never silently refresh old permissions. |
| Parallel persisted spellings | **Do not introduce:** resolved names may be transient solver/emitter inputs, not a second stored source program or post-save index. |
| Existing broad semantic writer | **Keep:** necessary for unclosed dependencies and unsupported producers; no new re-admission wrapper or second writer added. |

### Mixed canonical session qualified through shared semantic publication (2026-12-11)

The [v2 focused receipt](validation/restore-unified-source-session-v2.json)
supersedes the v1 mixed-session red **for the exercised raw field/name scope**.
The final module passes **11 tests in 112.04 s**: ordinary and canonical owners,
field→rename and rename→field, actual caller/nominal references and source anchors,
full independent clean-source/metadata comparison, fresh process, exact inverse,
wrong/missing proof, inconsistent policy, consumed-object corruption, concurrent
note, real field conflict and unclassified-tail refusal. A final strengthened
canonical reverse-order witness also passes (14.74 s), explicitly checking one
current authority, preserved `source-routes-v2` and retained canonical records
after each operation. No ordinary operation calls administrative admission, `symbols.capture` or
`cc.import_current`.

The transaction now has one semantic producer and one publisher:

1. Native `m68k_render_source_program_json_alloc` serializes the **same resolved
   accepted DTO arrays used by the emitter**. Existing query reference predicates
   consume those transient DTOs; no stored duplicate names, scanner or new
   reference interpretation. The former query refusal is removed. The existing
   mixed instruction/data-pointer witness now requires exact equality to the
   ordinary reader, including source offsets 4 and 12 targeting offset 10.
2. Canonical field intents use the existing reducer and whole accepted-CFG
   reconciliation in `_save_impl`. The native source planner owns the resulting
   instructions, expressions and declarations. `source_symbol_program.project`
   is the existing native capture producer factored for that output seam; the
   initial `capture` frontend calls the same implementation. No second owner
   import, administrative re-admission, synthetic label rewrite or solver.
3. Canonical output is validated **before** proof construction. The existing
   native boundary solver rederives type/routine proofs from authenticated output
   and original bytes. Staging binds those new records to the exact final primary
   policy/source roots; disappeared proof contributions retract. Old proof
   records are not made current by updating a digest. Initial explicit canonical
   import similarly derives four valid proof groups instead of dropping them,
   and preserves the compatible authenticated parent's routing profile.
4. Policy, canonical symbols/uses, accepted source and new proof records publish
   through the existing `ScopedComponentUpdate` as one root. A deterministic
   pre-publication gate shows only the prior source until commit, permits an
   unrelated note save, and rejects a conflicting field save without losing its
   accepted foreground result. Reopen and inverse preserve source and root
   identity. Physical corruption and changed policy fail closed.

**This is conservative working compatibility, not bounded semantic editing.**
The canonical field save materializes 289 definition rows, feeds 70 accepted
instructions / 146 bytes to reconciliation and replans 71 source units. It then
re-evaluates two type and two routine proof records. Final request-through-save
and usable readback samples are 1.269 / 1.302 s for field edits, 0.741 / 0.664 s
for code renames, including the normal client/poll/readback route. Proof/publication
preparation is 0.331 / 0.418 s, not a pure solver timer. No 250 ms, fixed-touch or
allocation-budget claim. Reference queries also resolve/materialize the whole
accepted owner. Coarse proof dependencies can become stale after a names-only
save; they remain stale rather than refreshed, and the next canonical semantic
save takes the real whole-owner path. Missing and deliberately false proof
extent/dependencies are exercised: the full solver replaces them, and exact undo
restores the exact prior state. Scoped canonical proof migration/reuse remains
work, not an implied permission.

One independent frozen **public 408-byte raw** rebuild passed both the native
assembler and vasm, matching SHA256
`c69f2fbf36058d4ffcf7abb7c874ac34812cfc082d68f60feebfe23aed91714a`.
The receipt pins that exact frozen subject/source, not later working revisions.
It preceded the final validation-order guard correction; no emitter, native tool
or semantic output algorithm changed afterward. The final candidate has separate
clean-source/metadata and corruption/concurrency proofs, and does not reuse that
receipt to certify a newer revision. Native/vasm assembly stages were 17.4/17.0 ms;
these are not the total normal verification clock. No disk/IPF proof is claimed.

| Audit / retirement item | Current disposition |
| --- | --- |
| Canonical references refusal and all-semantic-to-rename dispatch | **Replaced:** references use the shared native DTO reader; admitted field intents use the existing semantic reducer/solver/publisher. Other unqualified operations still refuse. |
| Initial canonical proof/routing loss | **Corrected for this scope:** fresh native proof derivation and compatible parent routing retention; not false proof rebinding or automatic default admission. |
| Malformed canonical output before proof construction | **Fixed:** native validation precedes rederivation; all ten existing corruption/omission/origin/policy controls still refuse. A previously expected query refusal was replaced by a stronger actual instruction/data-reference comparison. |
| Whole-owner canonical semantic and reference work | **Open:** shared selected semantic output/proof reuse is not implemented; ordinary raw scoped path remains its separate control, not evidence of canonical bounds. |
| Compatibility encodings / wider safety paths | **Keep:** migration and unsupported producers still need readers/fallback. No duplicate writer or alternate analyzer was added; no old format is removed before reviewed migration. |
| Label/control, parser/type/disk/cold/default/mutable gates | **Unchanged/open:** this focused raw capability does not close them or the full replacement score. |

One actual native rebuild added the DTO serializer; no unchanged rebuild or
integrated qualification was run. Focused iteration costs and the two test
repairs are retained in v2: the corruption fixture initially could not write its
read-only object, and malformed output initially reached proof construction
before rejection. Both now have discriminating green controls. Pandora,
production defaults, source authority, main, private media and targets are unchanged.

### Incremental canonical field rename, selected native output (2026-12-11)

The [focused receipt](validation/restore-canonical-selected-field-v1.json) pins
both the new red and the selected route. The same admitted public raw owner is
used at 0/64 unrelated routines, with a field edit before/after code rename. The
red materialized 289→867 rows and reconciled 70→198 instructions; tracked native
requests grew from 1,764 / ~28.44 MB to 10,299 / ~100.84 MB. A separate normal-route
assertion forbids `CurrentDefinitions.document`, `reconcile_artifact` and the
whole-owner canonical projector during the certified save.

The new route uses **the existing selected solver** in `definition_type_scopes`,
with two native instructions at their original coordinates. `definition_routine_inputs._units`
imports current canonical references through the existing native slot resolver.
The native source producer then captures before/after selected declarations,
expressions and instruction DTOs. The lane requires exact equality of canonical
source records and use topology, plus one native-produced nominal name change.
It maps local nominal IDs to the saved owner using type/field identity and actual
declaration claims, and compares every selected instruction/expression/declaration
reference against its saved native use fragment. It never rewrites operand text.

Only the authored type and the canonical definition/namespace aliases publish;
the native-compared source units are already identical and need no body rewrite.
The same atomic component publisher and dependency recorder remain in use. Its
private request-local result binds the exact base/input, changed objects, read set,
protection callback and active resource lifetime; it is neither a portable cache
nor another authority. An omitted policy output fails before publication. Actual
field conflicts refuse; a concurrent note composes without discarding the native
result. Wrong/missing proofs and topology-changing field additions take the real
whole-owner route. Wrong policy and corrupted consumed bytes refuse.

The **certified grammar is deliberately narrow**: one raw-owner field rename,
unchanged layout, one nominal type, readonly closed routines, and no authored
declaration, alias, observation, storage, call-contract or other nonempty producer
family outside the reviewed set. Only the configured canonical identity execution
view is admitted. Physical imports, retained/unknown producers, changed topology,
new/deleted fields and mixed comment batches remain wider work. This is not a
claim of arbitrary SCC, shared-storage or disk semantics.

Dependency interpretation is explicit: freshly derived canonical proofs carry
`canonical-declared-source-labels-v1`. That version binds the physical required
boundaries in canonical labels; spelling/provenance of source-only code declarations
cannot create entries. Current code-label, type and register-input policy bindings
are separately authenticated. This permits a names-only rename without changing
unrelated proof objects. Old proofs lacking the marker widen to actual native
rederivation; ordinary reads neither tag them nor refresh their dependency hashes.
The old-proof read/widen/inverse witness passes. Input/engine/context bindings,
actual source cells, positive/negative type memberships, namespace absence and
current-root publication checks remain enforced.

The versioned 0/64 gate passes (3 tests, 112.47 s including fixture admission and
untimed clean oracles). All four saves use **2 nodes, 159 tracked native allocation
calls and 873,697 cumulatively requested bytes**; unrelated proof objects remain
identical. These are allocator-request counters, not peak/resident memory or all
Python/libc allocations. Both operation orders, ordinary raw controls, stale/wrong
proofs, deterministic note/conflict, exact undo/fresh reopen and wider-topology
controls pass in the focused 12-test follow-up (176.06 s). A final protection-bound
subset passes 4 tests in 46.32 s. Namespace collision, consumed corruption,
unclassified tails and the no-whole-owner guard pass separately. No native source
or ABI change/build was needed; the read-only native interface probe already
produced the two-node canonical output before the integration.

**No end-to-end latency or total-work waiver:** observed versioned request-to-durable
samples are 1.06–2.22 s, usable readback 1.23–2.51 s. Worker clocks are 0.359–0.897 s,
including first-save outliers; these are small observed samples, not a controlled
speedup claim. Total metadata is not flat: 0→64 adds 15 authenticated object bytes,
and parsed bytes grow by 1,731 before name change / 6,462 afterward. The selected
route still reads the complete type family for its existing policy binding, and
undo/reference/export can still perform broader authentication/validation.
Parser/type/index, cold CLI, mutable authentication and 250 ms gates stay open.

The normal frozen raw verifier also passes native+vasm byte equality on the
public 408-byte fixture. Each receipt names only its own frozen revision; no
receipt is promoted to certify another head. Follow-up proof-version/guard changes
are separately qualified and do not change the native emitter/output algorithm.
No disk/IPF, private media, integrated suite, default/main/target, merge or Pandora
change occurred. Repeated setup/clean-oracle costs and intermediate failed tests
are retained in the receipt rather than counted as save latency.

| Audit / retirement item | Disposition |
| --- | --- |
| Unconditional whole canonical reconciliation for every field rename | **Replaced for the certified lane:** shared selected native solver/output, exact source-slot comparison and primary publisher. Wider path remains necessary. |
| Code-name changes invalidate unrelated proofs | **Versioned rule qualified:** native-derived canonical dependency semantics; no read-time retag/digest refresh. Old records remain conservative. |
| Native local IDs / owned reference imports | **Qualified narrowly:** actual nominal identity/claim and source-site comparisons; physical/unknown imports widen. No new generic index or text substitution. |
| Request-local selected result | **Bounded lifetime/protection:** exact base/write/read/guard/frame binding; altered bundle refuses; immutable byte/HEAD checks remain independent. |
| Whole-owner routine count / native allocation growth on local saves | **Closed in the tested native/source layer:** exact fixed-touch equality at 0/64. Total metadata and wall gates remain explicitly red. |

### Warm canonical workspace: remove whole-owner reference readback (2026-12-11)

The [paired receipt](validation/restore-canonical-workspace-loop-v1.json) separates
one admission per 0/64 cohort, one normal `restoration --stdio` process per cohort,
four no-heavy-observer edit cycles and two separately observed work cycles.
Both phases (before/after code rename) save distinct field names, wait once on the
exact historical job, read current acknowledged source and outgoing references,
and exactly undo. Independent clean/fresh-process comparison runs once outside
the timed loop. Startup and admission are not counted as warm request latency.

The baseline was genuinely red: source readback itself was ~39/56 ms, exact
completion lag ~3 ms, but outgoing reference readback was **161/756 ms** at 0/64
unrelated routines. Each such query materialized the entire canonical owner:
71/200 source units, 176/432 root-map enumerations and 390/1,608 non-root map key
visits in the observed before-name samples. This dominated the 64-routine usable
loop; another solver or poll optimization would not address it.

The existing reference iterator now consumes an authenticated selected view for
**coordinate-anchored outgoing** reads. It reuses the existing source pages,
expression buckets, native reference-slot resolver and DTO serializer. Selected
instruction/expression records feed the same reference predicates; no new command,
index, cache, store or reference interpreter. Incoming, unanchored and unknown or
interleaved representations retain the complete reader. Expression ordinal lookup
still uses the existing order metadata, so this is not a general all-expression
fixed-work claim.

A focused differential contract compares instruction, nominal, data-pointer,
empty and interior-coordinate results exactly with the complete iterator. Incoming
queries still find both retained pointer/call owners. Stale revisions, corrupted
consumed use objects and wrong same-size originals refuse. Review caught a necessary
extra guard: the old complete reader also verified the native semantic policy
binding. The first selected implementation missed that check; an executable stale
policy test failed as intended. The final selected reader authenticates the exact
same full policy binding, using existing family selection rather than materializing
the source/analysis owner. No digest is refreshed and mutable authentication stays.

No-heavy-observer medians (four warm saves per cohort):

| Clock | Baseline 0 / 64 | Final 0 / 64 |
| --- | --- | --- |
| Foreground acceptance | 89 / 108 ms | 92 / 145 ms |
| Durable commit | 243 / 283 ms | 267 / 277 ms |
| Source readback | 39 / 56 ms | 38 / 66 ms |
| Reference readback | 161 / 756 ms | **47 / 83 ms** |
| Source plus references usable | 443 / 1,102 ms | **359 / 428 ms** |

The selected solver remains ~1–2 ms. Preparation is ~58–64 ms, projection/guard
~49–61 ms and publication ~65–72 ms in the final sample medians. Exact completion
lag remains ~2–3 ms. The measured correction is reference scope, not a claim that
these other stages became faster. The final warm foreground/source/reference
component checks pass their existing 250 ms limits; **whole save-to-usable is not
250 ms**. The cold one-shot path, total metadata work and broader replacement
gates stay open.

Observed before-name reference work: object authentication drops from
~835 KB / 2,579 KB to ~181 KB / 213 KB; parsing from ~239 KB / 1,223 KB to
~76 KB / 93 KB. Whole-owner materialization and root-map enumeration are zero;
23 selected policy-family names are still required. Non-root map iteration is
6 keys at either size (the observer's `namespace_keys` counts all non-root maps,
not only symbol spellings). Native-tool authentication remains **28,910,512 bytes
per observed query**, unchanged, and is not hidden outside the work receipt.
Policy binding still grows with unrelated authored definitions; no total flat-byte
claim or authority change. No native build was needed.

The final paired/control run passes 5 tests in 57.16 s. Six targeted qualification
checks pass in 48.01 s, including no-whole-owner semantic save, actual disjoint
note/conflict publication, exact reference results and policy refusal. One frozen
public raw milestone passes native and vasm byte equality; it certifies only that
frozen revision. No integrated suite or long safety matrix was rerun. Baseline,
provisional selected run, guard counterexample and final run costs remain in the
receipt; admission was ~4/15 s in the baseline and separate stdio startup ~1 s.

| Audit / retirement item | Disposition |
| --- | --- |
| Canonical outgoing coordinate query materializes all source/namespace records | **Replaced:** selected primary records and same native reference DTO/predicate path; complete materialization is an executable failure in the contract. |
| Whole reader implicitly supplied semantic-policy binding check | **Preserved explicitly:** red/green stale-policy witness; full authored policy identity remains authenticated. |
| Incoming/unanchored/interleaved complete reader | **Keep:** actual retained callers require completeness not provided by a coordinate slice; no reverse index introduced. |
| Remaining preparation/publication/authentication and cold CLI | **Open:** clocks and bytes visible; no polling, durability, final HEAD or input guard relaxation. |

### Request-owned index snapshot reuse (after 56220ba5)

The paired canonical warm loop found repeated **dispatch into the same request
read set**, not repeated disk authentication. A scoped save visits about 3,000
index nodes through preparation, native-output projection, guard and publication.
The index already retained each decoded node in `OperationFrame.index_nodes`, but
looked there only after constructing the backing path and calling the frame's
byte reader again. One profiled zero-cohort save recorded 4,489 frame read calls and ~112 ms
cumulative resource-read dispatch time (profiled, not an unprofiled budget
result); native solve and queue wait were negligible. The red normal-client witness counts the repetition
independently of latency.

The existing snapshot now returns a previously authenticated decoded node before
that repeated path/read dispatch. Its identity includes the backing store root,
format and content digest, and retains the checked byte length for every caller's
size constraint. There is no new retained pool, query index, client route or
cross-request cache. The original path remains in the operation read set; final
byte authentication, tool authentication and locked HEAD publication are unchanged.
A new operation admits its paths again. Equal content digests at different stores
do **not** authorize skipping admission of the second path.

| Warm no-heavy-observer medians, ms | Before 0 / 64 | Candidate 0 / 64 |
| --- | --- | --- |
| Foreground (including initial current row lookup) | 88 / 122 | 84 / 87 |
| Durable save | 287 / 260 | 218 / 215 |
| Preparation | 74 / 65 | 46 / 52 |
| Projection and guard | 67 / 46 | 49 / 41 |
| Publication | 79 / 62 | 65 / 60 |
| Save through current source and outgoing references | 382 / 386 | 312 / 309 |

Each cell summarizes four timing samples (two before and two after code rename)
from one admitted owner and one normal stdio CLI process per size. Min/max,
individual samples, startup/admission and heavy work observations are retained in
`validation/restore-request-index-snapshot-v1.json`. These are matched cohorts,
not a claim that filesystem/CPU noise disappeared. Candidate durable ranges were
207–239 / 211–239 ms; total usability 290–320 / 303–325 ms. **The complete 250 ms
usability gate remains open.** Cold/one-shot, incoming/unanchored, exact metadata,
larger semantic/disk and default qualification remain separate.

Across each heavy cycle, repeated node-to-frame reads fall from 3,294 before-name
and 3,238 after-name to **zero**, at both sizes. Distinct backing node admissions
remain 512 / 502, respectively. Actual authentication bytes, parsed bytes, native
authentication and index traversal counts match exactly between before and after
for each measured operation and size. In particular the semantic job still reads
14,455,256 native-tool bytes under lock. `repeated_bytes` in the observer means
bytes returned repeatedly by the in-memory frame, **not** extra physical/hash I/O.
No exact total-byte or parsed-work growth gate is closed by this change.

| Audit / retirement item | Disposition / proof |
| --- | --- |
| Parsed node snapshot consulted after repeated path/read work | **Replaced in the existing reader:** red normal warm loop and resource witness; no competing reader retained. |
| Snapshot root/size/operation scope | **Qualified:** changed root, wrong declared size, same-digest corrupt second store, fresh operation admission, mid-operation same-size mutation refused by final authentication. |
| Current evidence / source policy / conflicts | **Preserved:** normal stale revision, wrong original, corrupt use/proof, stale native policy; actual disjoint note composition and real field conflict. |
| Cross-request source/reference readback | **Keep distinct:** each is a current-evidence request and independently authenticated; historical completion is not substituted. |
| Remaining guard, policy projection, publication and readback costs | **Open:** no further lane, namespace proof relaxation or authority change in this cut. |


## Single-workflow replacement boundary — architectural checkpoint

Richard's direction supersedes the readback optimization. Baseline is
`a1df1d332403bf4b2a30f78fb24af5caf2ab6042`; **no production change is proposed in
this checkpoint**. The uncommitted composed-inspect patch and its receipts are
parked locally in `/workspace/scratch/restore-composed-inspect-parked.patch` and
`restore-composed-inspect-parked-receipt.json`. They are not part of the draft.
The experiment removed a request/authentication pass but did not prove the total
250 ms goal. It cannot substitute for a complete workflow design.

### Decision: one accepted program, one transaction, multiple read purposes

Keep the existing component store, authenticated original inputs, native
analysis/decoder/emitter and atomic root publisher. Replace the *boundary between
these*, rather than accumulate command-specific eligible paths. The missing
shared contract is an **accepted-program view and regional output transaction**:
all normal semantic reducers, native full/scoped analysis, source rendering,
references and diff consume the same owner-qualified current definitions;
all semantic producers return owned replacements through the same transaction.
These are interfaces over current records, not another database, scanner, cache,
client protocol or persisted native graph. Existing certificates remain valid
only for their exact declared dependencies; admission never refreshes them by
changing a digest.

The desired ordinary path is:

`normal client → authenticated revision lease → typed definition delta → native
region transaction → immutable staging → compare/read-set commit → same saved
revision available to all normal readers`

The interface must carry concrete fields, not a permission boolean:
`RegionInput` binds canonical owner/root, source intervals and instruction IDs,
input/tool/schema identity, entry imports and queried present/absent keys.
`RegionResult` owns replacement source units, expression/declaration/use records,
source-site ownership, per-region storage/call contributions and new dependency
queries; optional diagnostics have an explicit availability state. Local native
ordinals are translated by existing semantic type/field identities, never persisted
as global meaning. The transaction carries read/write/absence sets and coupled
owner roots; the existing publisher alone decides whether that result can compose.
Full and scoped producers return the same typed bundle. Neither may infer a
pointee, namespace completeness or runtime lifetime from missing information.

Full discovery is an explicit producer for admission or genuinely broad changes,
not an alternate authoring workflow. Its output must obey that same transaction
contract. There must be no command that edits authoritative source through a
second writer, and no renderer that must reconstruct semantics first.

| State | Authority and lifetime |
| --- | --- |
| Original code/data/media; native tool; external assembler | Explicit authenticated input capability. Mutable mode retains its checks; approved explicit pinned mode leases enforceably sealed bytes. They are distinguishable contracts, never a silent default change. Original payloads do not enter the portable checkpoint. |
| Project identity, canonical owner/view mapping, authored definitions, accepted source/analysis decisions and scope/import/output ownership | Portable current root plus reachable immutable objects. Stable semantic identities (owner/section/coordinate/type/field/symbol), not local declaration order or repeated spelling. An accepted result carries its input/dependency provenance and engine/schema identity. It is current reusable analysis, not an opaque cache. |
| Positive and absent lookups, region imports, per-region shared-storage contributions, call boundary summaries | Portable accepted definitions where needed to reproduce/withdraw decisions without discovery. Absent, unknown, conflict and complete-empty are distinct. Runtime observations remain context-bound evidence, not global input assumptions. |
| Decoded instructions, graph/worklists, lookup indexes, Python objects, FFI arrays, native rendering programs | Disposable revision-owned derived resources. Borrow immutable pages; bounded active leases and idle eviction. Rebuild from current definitions and authenticated bytes. No serialized arena, journal or generated source needed. |
| Emitted files/assets, assembled components, verification receipts | Derived frozen artifacts, bound to exact input/tool/root/composition. They certify only their subject. Git is durable edit history; legacy journals are one-time import/audit inputs. |

Authored definitions and accepted outputs are not independently editable copies.
Only a producer transaction may replace the accepted materialization, together
with its dependency binding. Physical source names have one definition; nominal
names derive through semantic type/field identity from that definition. Legacy
policy spelling mirrors must become compatibility projections, not another saved
name authority. Code-entry/reachability intent remains separate from presentation
names; a reducer cannot decide they are equivalent merely because the same UI
command supplied them. This is a required producer migration, not a global text
substitution or a digest refresh.

A true cold reopen authenticates the root, schema/engine/input binding and selected
reachable records, then rebuilds cheap lookup state. It must not load every owner,
copy a portable whole document, emit source, run the planner or replay history.
A native upgrade needs an explicit compatibility decision/re-admission; changing
its stored hash does not establish semantic compatibility. Cross-host portability
means portable definitions plus owner-supplied matching originals/tools, not
portability of live handles or a requirement to copy private binaries into state.

### What actually happens now, and the boundary to replace

| Current code path | Observed ownership/work | Replacement obligation |
| --- | --- | --- |
| `restoration_mcp.create_server` / `restoration_current.execute` / `open_current`; disk `ProjectDefinitions` and `IndexedInputPlan` | Existing one-shot and stdio clients enter the same service. Revision opening authenticates originals/backend; mutable checks repeat by operation. Project/owner roots are indexed; views canonicalize to owners. | One revision lease object shared by consumers within an operation, with explicit latest vs frozen intent. Do not disguise cold admission as warm lookup or completion as current evidence. Preserve selected-path corruption checks and alias/overlay isolation. |
| `restoration_current_semantics.start → _save → _save_impl` | Dispatch has bounded job retention and immutable completion. Selected field path exists, but other changes materialize `current.document()`, translate policy/DTOs, reconcile accepted CFG, project canonical source and rederive proofs. Canonical output has an explicit family allowlist. | One reducer produces a typed delta and read/write/absence contract. The same accepted-program view supplies native inputs. No command-specific second semantic state or whole-owner materialization merely to adapt output formats. Broad work remains visible and asynchronous. |
| `definition_type_scopes.window`, `source_symbol_program.save_selected_field`, `selected`, `project/resolved`; `source_definition_records.prepare_program` | Python JSON/list copies, ctypes packing and native JSON capture/parse still bridge selected and full programs differently. Source-routes and canonical symbolic forms are not yet generally interchangeable. | Native-owned source records reference canonical identities. A producer returns complete owned units/declarations/expressions/references plus imports/summary delta. Readers resolve names from definitions. A full-document adapter is migration/diagnostic fallback, not an ordinary stitching step. |
| `definition_region_storage`, native typed transfer/join; `definition_callable_imports.save_coupled` | Closed absolute-cell regions are supported. One-hop canonical caller propagation publishes a project bundle but reconciles whole affected owners. Unknown alias/call/SCC scope remains limited. | Re-evaluate a certified complete region/SCC from authenticated boundary inputs; atomically replace its outputs and its summary contribution. Join contributions using existing transfer/join, enqueue external consumers only when joined results change. Widen on unknown closure. Do not use incidental origins/refcounts as must-result provenance. |
| `ScopedComponentUpdate.stage/commit`, `_PublicationProof`, `publish_bundle`, `OwnerIndex.changed`, `MetadataMap.changed` | One publisher stages reachable immutable objects off lock, checks exact HEAD/dependencies, authenticates bytes and publishes one root. Request-local logical proof reuse exists. Objects still incur serialization/fsync costs; total metadata work has remaining growth. | Keep this writer. Compute one exact transaction write set, preserve disjoint changes on current HEAD without rerunning the semantic job, refuse true conflicts. One project root publishes all dependent owners and coupled inverse. No new batch store or weaker durability barrier. |
| `definition_source_diff.compare`, normal source/reference views, `source_resource` and native emitter | Selected readers exist; some incoming/namespace/exact-metadata queries still require complete traversal. Export leases native source DTOs and authenticates full frozen output input. | Views read the same program records and ownership map; diff uses authoritative changed-record roots and admitted extents, never guessed routine labels. Full render/diagnostics are explicitly separate jobs. Composition of views is optional only after this shared interface, not an optimization architecture. |
| `DiskSet._assemble_members`, source-package validation, `restoration_verification` and Copperline | Independent assembler/component/media proof and context-bound machine probes remain separate from edits. Probe scratch lifetime and native teardown controls exist. | Retain complete closure/tool/placement binding. Routine proof may assemble affected whole components and reuse unchanged exact certificates; omission/staleness must refuse. Full frozen independent media proof remains admission/migration/release oracle, not an edit prerequisite. Pandora CPU/DMA tools remain specialist-only. |

### Data movement, allocation and CPU locality

This is not solved by a project cache-hit ratio. The accepted-program interface
must permit bounded **borrowed, typed slices** through decoder → transfer/join →
source planner → emitter, rather than Python document → canonical JSON → parsed
lists → ctypes → native JSON → parsed lists for each local edit. Begin with the
existing ABI and producer ownership; remove a bridge only when its callers use
the shared interface. An unmeasured binary-format/language rewrite is not chosen.

Hot native control records should be traversed as contiguous stable-ID arrays;
source coordinates remain original coordinates, not dense whole-member presence
arrays for selected regions. Keep cold spelling, diagnostics and asset metadata
out of repeatedly copied transfer state. Use operation/region arenas and reusable
scratch with explicit success/failure lifetime, not per-cell heap allocations.
Mutable transfer scratch must never alias retained input/output or loop snapshots.
The hot view should expose numeric family/record IDs and contiguous borrowed
ranges, keeping Python UI dictionaries and string formatting at the response
boundary; that is an interface objective, not a measured cache-miss improvement.
Original/tool admission buffers and executed image handles have explicit owners:
mutable validation still streams/reads the actual consumed input at its required
boundary, while an explicitly sealed capability shares one image lease. Repeated
per-request byte buffers, JSON/ctypes arrays and pending result bundles must be
included in peak accounting, not just the 32 MiB idle pool.
Import/export records must express allocation failure/ownership before any
compaction that makes existing infallible value copies unsafe.

The current active-state copy cut is kept. The rejected compact adapter is not
revived: its lower reservation also added copies/allocations and broke shallow
loop-snapshot ownership. First complete native state read/store/snapshot boundaries
where they serve the shared region transaction. Right-sized storage is a later
layout choice evaluated against saturation, not a prerequisite or another trial
this checkpoint. Charge retained **capacity**, including native policy tables,
not live element counts. Frozen readers can exceed idle limits while leased;
release must reclaim unique ownership without invalidating them.

Evidence and limits, not forecasts:

* [Native locality receipt](validation/restore-native-state-locality.json):
  11 nodes reserved 852,720 bytes; active-copy work fell 3,101,504 → 557,888 bytes.
  [Compact comparison](validation/restore-compact-state-comparison.json) was
  rejected: tail allocations and adapter copies defeated a safe adoption.
* [Selected canonical receipt](validation/restore-canonical-selected-field-v1.json):
  a two-node selected edit uses 159 tracked native allocations and ~874 KB
  cumulative requests. That is not native peak/RSS, Python allocation count or
  proof of compact layout. Whole-owner fallback remains substantially larger.
* [Request snapshot receipt](validation/restore-request-index-snapshot-v1.json):
  ~3,200 duplicate frame dispatches removed, **authentication/parse/traversal
  counts unchanged**; durable medians 218/215 ms, total usability 312/309 ms.
  It demonstrates shared request lifetime reuse, not architectural completion.
* Earlier steady publication [accounting](validation/restore-publication-required-write-set-v1.json): 49 required objects/51 syncs; 131–160 ms commit.
  Do not infer unreachable writes or remove barriers. The batch trial was rejected.
* Hardware cache-miss profiles and comprehensive allocator counts are unavailable.
  Existing work counters, isolated RSS/libc/native ownership and capacity tests
  cover different quantities. No cache-locality or total peak reduction is proved.


The tested-stack audit scope also includes components that are not edit-loop
optimizations. No new measurements were run for this architecture checkpoint:

| Layer / exact path | Measured or exercised status; design disposition |
| --- | --- |
| Input/metadata: `definition_input_index.py`, `definition_project_index.py`, `definition_group_index.py`, `definition_resources.py`, sealed input/tool modules | Actual selected bytes/visits, resource capacity, corruption, locks and ownership have focused receipts. Keep immutable roots and existing publisher; do not introduce lookup-only truth. Remaining parsed/routing growth is open. |
| Decoder: `src/m68k_decode_ir.c`, generated KB/tables, `_pin_decoder` | Native identity and selected decode work are exercised. Keep instruction semantics generated from the KB, one decoder for full/scoped paths. No claim to have measured decoder cache misses or all decode forms. |
| Analysis/dataflow: `src/m68k_analysis_render_lookup.c`, `m68k_typed_state_packet.h`, region/call contributions | Scoped visits, packet-copy/request/owned bytes and negative controls are measured for supported public scopes. Complete fixed-point recomputation is retained as oracle/fallback; consolidate input/output boundaries before changing node layout. All ISA/transfer semantics remain shared. |
| Python/native bridge and persistence: `definition_checkpoint.reconcile_artifact`, `source_symbol_program`, `source_definition_records`, `ScopedComponentUpdate` | Whole document/JSON/ctypes conversion and selected alternatives are source-confirmed; native allocation counts do not count Python churn. Make one borrowed typed interface and atomic output replacement; quantify Python/native serialization separately before promising savings. |
| Rendering/assembly: native source emitter, `source_package.py`, `c_backend.assemble_platform_source_path_with_c_backend`, `DiskSet._assemble_members`, external vasm | Exact source/assets and independent assembled bytes are exercised on pinned subjects. Keep the single emitter and independent assembler. Per-phase export work/capacity is measured in earlier receipts; assembler allocator/cache efficiency is **not audited quantitatively**. It stays off ordinary save. |
| Simulation/runtime: `src/m68k_simulator.c` and generated tables; `restoration_verification.run_probe` / Copperline | Simulator unit/oracle suites and machine-probe workflow establish different scopes. Do not infer full CPU correctness or allocator/cache efficiency from Restore probe success. Runtime processes are explicitly bounded jobs with invocation scratch cleanup; accepted observations are context-bound. Pandora CPU/DMA specialists stay intact. |


### Foreground, propagation and publication law

A foreground view holds an immutable revision lease. Analysis builds a private
candidate from that revision and an explicit read set. Unrelated saves may advance
HEAD; they do not invalidate semantic work unless a positive/negative dependency
changes. At commit, compose unchanged cells into current HEAD; preserve independent
annotations and semantic owners without discarding/restarting the job. True
conflict returns changed identities and a refresh/retry route. Shared-storage
summary changes, alias escape and newly reached code can enlarge the work cone;
that is a reported broad job, not a busy refusal called dependency detection.

Publication owns one authoritative root and never exposes partially updated
callee/caller owners. Immutable object durability precedes HEAD replacement.
Logical proof reuse is request-bound to exact parent, read/write set and guard
inputs; it does not excuse final authentication. Mutable source/tool contracts
retain the known check-to-publication limitations/costs and same-size/mmap refusal
controls. Explicit sealed authority is a separate approved option, not a metadata
shortcut. Independent verification/export leases an old frozen revision while
foreground work proceeds; neither a completed job nor an old proof claims latest
HEAD currency.

### One first vertical slice and stop conditions

Do **not** add another edit lane. Reuse the existing public region/outside-reader
subsystem and mixed-session witnesses through the normal live entry. The first
slice must change semantic bindings and retract outputs, **not** demonstrate only
the already-green names-only field operation:

1. Define one accepted-program input/output interface over existing component
   roots and native source records, covering the admitted mixed producer grammar:
   instructions, nominal declarations and non-instruction physical expressions.
   Include complete-empty versus unknown producer coverage. First pin executable
   failure if a selected operation calls whole-document projection to stitch output.
2. Route both full and selected producer output through it and the existing
   `ScopedComponentUpdate`; retain the same source identities/proofs and output
   ownership. In one canonical admitted subsystem, a real supported type/layout
   change must create then withdraw a dependent operand, including the closed
   outside reader, alongside code rename and disjoint annotation. Both orders,
   exact inverse and restart must use one admission/root model. Keep the existing
   source-routes arm as a temporary oracle, not another authoring mode. Unknown
   effects explicitly widen/refuse; no fake proof refresh. This remains a bounded
   representative slice, not the complete replacement.
3. References, bounded source and changed-row diff consume that same view. Prove
   exact equality to full native source/reference output and the existing clean
   semantic oracle after reopen. Measure the *complete useful session*, not each
   subcommand that happens to pass 250 ms.
4. Then extend the same regional transaction to the declared-call fixture and
   coupled canonical owners. Unknown/escape and two-producer shared-output
   cases must retract/rejoin correctly; one-hop cross-owner propagation must remain
   atomic. Do not add application-specific overrides or silently certify old callers.

If the native ABI cannot return a complete owned output bundle without full
projection, that is the first implementation blocker to fix. If producer coverage
or namespace proof is incomplete, retain conservative analysis; a faster lookup
or composed response does not close the slice. No source-routing format experiment,
new cache, API lane or native allocation trial is authorized by this design.

### Architecture acceptance and retirement checklist

Use the existing normal harness and frozen v26 requirements. Do not rewrite old
red baselines or use this table to grant coverage. New interface controls belong
in the existing mixed/session/scale families before implementation, not a new runner.

| Gate / implementation order | Discriminating evidence and retirement condition |
| --- | --- |
| **A. Portable one-program admission** | Current checkpoint reopens in a clean process without journal, generated output, native arena or prior revisions. Wrong same-size originals, schema/engine changes and omitted producer coverage refuse. Encoding-only migration has no authored delta. Keep legacy readers only until supported migrations and actual callers pass; no history replay on open. |
| **B. Shared producer/reader interface** | Extend `test_restore_unified_source_session.py` and existing mixed universe tests: full and selected outputs/definitions/references exact after both operation orders, reopen and inverse. Forbid `document()/project()/resolved()` whole-owner adaptation in certified local work. Corrupt/omitted consumed unit, absent producer and namespace collision negatives must fail. Then remove those normal-path adapters/allowlists for covered callers, not the migration reader. |
| **C. Complete semantic invalidation** | Existing region loop/outside-reader/shared-output/call fixtures: add/replace/remove, negative queries, unknown writes, aliases, loops and changed call imports against clean full oracle. Retract one region while another supports the same symbolic output. Canonical owner/linked/overlay and stale caller certificate controls. Unclosed SCCs remain visible broad fallback, not qualified bounded work. |
| **D. Fixed-touch complete work** | Existing 0/64 raw code/type cohorts plus independent owner/media/chunk/link scaling. Count decode/graph visits, every parsed/hashed/written byte, materialized rows, native allocation calls/requested/owned/peak and lock I/O. No whole-owner preparation, hidden asynchronous scan or unrelated owner traversal for a certified local edit. Existing exact routing/parser work reds stay red; no padding or counter exclusion. |
| **E. Sustained lifetime and locality** | Existing held-reader/eviction/byte-pressure cases plus distinct revision sessions: active vs idle unique capacity, native/Python ownership, failure teardown, RSS/high-water and allocation/copy counts. Old output exact through eviction; safe release and plateau. CPU-cache effects only if actually measured; no inference from contiguous arrays or passing tests alone. |
| **F. Concurrent durable session** | Deterministic gated propagation with real foreground browse/annotation and independent semantic save, no whole-job discard/retry; actual overlapping dependency must refuse/recompute explicitly. Selective inverse in either order, fresh reopen, crash at object/manifest/HEAD and corruption controls. Required fsync/authentication/locked HEAD remain. |
| **G. Useful latency** | Preserve cold open budget (3 s after authentication, also report full startup/admission), foreground 250 ms and bounded semantic/export 5 s gates. Additionally report complete bounded save-to-both-real-views against the 250 ms goal; currently open. Same admitted fixture per size; multiple steady samples/spread, fresh process and explicit authority mode, no reused-arm publication artifacts. Broad completion and observation cost separate. |
| **H. Frozen independent correctness** | Existing emitter/package/assets and native/vasm/component/media controls: exact file/path inventory, asset spans/hashes, opaque bytes, omitted/stale component proofs, placement/relocation/tool closure. One full frozen oracle at a coherent milestone, component proofs for routine affected work; proof never certifies newer HEAD. Machine preflight fails fast; unavailable inputs are unexecuted. |
| **I. One workflow retirement** | Review actual callers before deletion. `definition_edit_session` has live imports (`definition_record_view`, `CurrentDefinitions` methods); move reusable logic under the shared model before retiring its competing command surface. Remove normal journal/recompute paths only after migration/compatibility gates, retain explicit analysis/oracle engines. `source-routes-v2` and canonical-symbol forms must not remain separate writable modes: migrate to one complete producer model, keep versioned historical read compatibility. No default switch until full retained coverage, public integrated qualification, real-media pilot and review gates pass. |

Kept: canonical stable identities and accepted source records; sparse selected
solver, sound region contributions, negative-dependency guards, single atomic
publisher, bounded leased resources, explicit input authority, one emitter and
independent oracles. Replaced at the shared boundary: whole-document stitching,
repeated policy/source representations, producer-specific normal adapters and
competing authoring surfaces. Deferred: parked composed-inspect patch, new routing
geometry/batch formats, compact-state adapter, incoming-index work and latency
micro-tuning. Open broad/SCC, parser/routing, mutable authority, retained-operation,
disk/migration and full replacement gates are not waived. No production/default,
main/target, private media, pilot, merge or Pandora change.

### First accepted-region vertical slice — after c2105329

**Implemented, narrowly qualified; overall replacement remains red.** The normal
live CLI session now uses one canonical admitted raw owner for a real entry-type
withdrawal/rejoin, shared-cell contribution replacement, outside-reader field
retraction/creation, code rename, concurrent unrelated annotation, a competing
semantic conflict, fresh-process reopen and exact inverse. This changes a nominal
entry interpretation and actual dependent operands; it is not a label-only edit
or a claim that custom-struct geometry edits are now bounded. No private game,
emulator, default, target or production workflow was changed. Composed inspect
remains parked.

`AcceptedRegionInput` / `AcceptedRegionResult` in `source_definition_records.py`
are consumed by both full region admission and the ordinary selected producer via
`definition_region_storage.evaluate`. They bind canonical owner, authenticated
original size/engine/context, contiguous original-coordinate source, before/after
policies/roles and explicit type-only imports. The existing native solver and join
remain the only inference implementation. Result construction requires all source
sites and a complete contribution; absent, unknown, known and conflicting imports
remain distinct. It carries borrowed source buffers, never an arena to serialize.
`AcceptedProgramInput` feeds the same native canonical capture from full and
selected source production. One `ScopedComponentUpdate` publishes source units,
expression uses, model rows, policy and the complete replacement contribution.

Retraction exposed a representation requirement: source-expression references
cannot use shifting emission ordinals. Explicit canonical admission now produces
`accepted-source-symbols-v3`: stable IDs on the existing primary expression rows,
with bounded complete-empty reservations on existing owned source-site descriptors
(four operand slots per admitted field-query site). There is no reverse index or
second store. The full native hydration maps stable IDs to its temporary array
ordinals; only that ABI view is renumbered. Missing IDs, foreign namespaces and
incomplete results refuse. Old v2 stays readable and is not upgraded by lookup;
explicit re-admission rederives proof inputs and preserves exact emitted output.
Older format writes retain their version on conservative full reconciliation.
Canonical source-diff compatibility is still explicitly unsupported, not silently
counted as an authored delta or certified by ignoring fields.

The intended normal-entry red was `canonical edit requires wider producer
admission`. Earlier fixture preflight reds were not product progress: the reused
assembly's existing records/receiver/candidate extents were not all declared, its
WORD used the obsolete `data_unit` spelling, and appended declarations were not
in the existing reducer's canonical address order. Their exact assembly extents
are now declared and ordered before admission; no original bytes, producer guard,
alias or unknown-tail refusal was relaxed.

#### Ownership / layout ledger

| Actual storage | Owner and lifetime; copy/allocation contract |
| --- | --- |
| Original bytes / native image | Existing authenticated current/input lease. Raw bytes borrowed synchronously by native solve; **zero original-copy bytes** in both measured regions. Mutable final authentication and publication HEAD checks remain. No payload enters checkpoint records. |
| Selected instruction DTO array plus symbol/use arrays | `AcceptedRegionInput` owns the ctypes keepalive; transferred to its result through projection/commit, then released. One existing native slot-resolution call binds the slice in place. The normal region caller no longer runs `_units → selected(single row) → JSON → ctypes` for each instruction. No native per-instruction allocation/JSON conversion at this input boundary. Python record packing/allocation still exists and is not counted as C allocator work. |
| Entry register/type-import arrays; two policy files | Region call owns borrowed ctypes arrays until return; policy files are invocation temporary files removed on success/refusal. Known imports remain type-only, with memory/stack/platform unknown flags; no invented concrete pointee. Actual input policy serialization is 8,900 bytes across the two regions. |
| Native graph/decode/lookup/fact/storage arenas | Existing native call owns and destroys them, including error exits. Reported graph ownership: 861,080 / 240,920 bytes for writer/reader; typed-state capacity 741,664 / 202,272, live state 134,224 / 36,384. These are reported arena/state values, **not total native peak**. Hot transfer uses existing arrays/arena scratch and active-state copy; no per-cell heap design added. |
| Canonical producer arrays | Native capture owns six bulk arrays per synchronous call and frees them before return. Four before/after captures request 62,372 / 62,312 / 18,724 / 18,664 array bytes. Maximum reported bulk-array request is 62,372; not summed as simultaneous live ownership. Native copies are required by the current const-input/mutable-interning ABI. |
| Native JSON / Python outputs | Native output freed in `finally` after parsing; Python result lives through transaction. Region JSON totals 13,520 bytes; canonical capture JSON 21,014 bytes. Remaining per-instruction native **output** serialization and Python JSON/ctypes bridges are real allocation work, not declared optimized away. This is the next shared ABI retirement boundary, not permission for another serializer. |
| Primary objects / index nodes / root | Existing immutable staging and atomic publisher; no alternate writer. Cumulative canonical serialization, actual write bytes/fsyncs, hash/parse and lock work remain in the receipt. Logical definition copies are ~51.7 KB; no whole-owner document/projection is used by the certified semantic save. |
| Process memory | Actual server/test-process RSS, libc live and HWM before/after are retained. They include admission, pools and test infrastructure; no isolated exact native peak or Python allocation count is available. Hardware cache counters were not collected. Contiguous buffers and lower request counts do not prove cache locality or total memory efficiency. |

The executable limits hold the affected set at an 11-node writer plus 3-node reader,
not at a percentage of the original. At 0/64 unrelated routines and independently
0/64 unrelated storage words: exactly 14 affected nodes/source rows, zero unrelated
rows/nodes, zero dense lookup-extent bytes, whole-worker **516 C allocation requests
/ 4,109,331 requested bytes**, identical at all three points. The preceding same
semantic slice used 580 / 4,174,810; the typed borrowed-array boundary removes the
per-instruction preparation conversion. Tests preserve the former upper bounds
and require the whole-worker reduction, not only the solver-stage count. Logical
state copies total1,651,536 bytes; body/parser allocation is still substantial.
Gated, heavily observed session times are **not** unprofiled latency benchmarks.

Total metadata work is **not flat**: 0→64 code still changes worker authentication
805,838→823,273 bytes, parsing267,573→288,118 and index visits8680→8845. Storage
likewise adds parsed metadata. The existing routing/parser gate remains red;
native/source boundedness cannot hide that work or close250ms/whole-workflow goals.

#### Proof, compatibility and retirement status

* The ten focused current-slice checks pass in 84.79 s: real normal stdio client,
  both independent scale axes, deterministic disjoint-save overlap without semantic
  retry, explicit same-input conflict, clean full source/model oracle, fresh reopen,
  exact inverse, omitted bundle/owner controls and explicit old-format admission.
  Existing selected scalar and outgoing-reference consumers pass on the shared
  producer. One frozen public raw subject passed native and independent vasm byte
  equality during the substantive source milestone; it does not certify later HEADs.
* Ordinary raw/disk call controls exposed stale native identifier contributions in
  their old region writer. It now adopts the native instruction **and contribution**
  together using the existing classifier contract. Their first semantic/source,
  clean reopen and inverse checks pass before their allocation assertion.
  Their frozen counter assertions remain **red** (observed 354 / 3,792,386 versus
  expected 350 / 3,777,920). This discrepancy is not waived or called an efficiency
  win; later statements beyond that failed gate were unexecuted.
* **Retired in this slice:** duplicate direct native-symbol-capture setup in full
  `project` and selected producer; per-instruction serialize/repack adapter from
  the normal canonical region caller; redundant command-family refusal and duplicate
  field preflight in `_save_impl`. Shared typed producers/read sets now determine
  the scope. Point inspection still legitimately uses its single-record reader.
* **Keep pending explicit exits:** full-document adapters for genuinely broad or
  unadmitted scopes, old-format compatibility readers/writes until reviewed migration,
  ordinary source-routes writers until retained families use the shared model,
  canonical diff and other producer classes, arbitrary call/SCC/alias effects, exact
  total metadata work and native/process peak qualification. No second permanent
  workbench is established, and no unsupported entry is granted bounded permission.

Reproduction/pins, resource rows, frozen proof and process accounting:
`validation/restore-accepted-region-slice-v1.json`. No native rebuild or full
integrated suite ran. Focused fixture/admission/observer repairs and the known-red
legacy controls are recorded separately from the current-slice result; source and
byte oracles stayed outside the ordinary save path.

### Accepted-region representation/lifetime cut — after baea3877

**Native canonical handoff qualified; total resource/retirement gate remains red.**
The public live session still exercises entry-type withdrawal/rejoin, an actual
outside-reader operand, rename, independent note, genuine semantic conflict,
restart and exact inverse through the same normal client and atomic publisher.
No command, authority, permanent cache, writer or analysis engine was added.
The architecture above remains the target; composed inspect stays parked.

The intended red forbids `source_symbol_program._selected_native` during the
normal region removal. Before this cut it fails after the solve: native named
source JSON was parsed, its instruction/expression records repacked into ctypes,
and before/after native canonical capture serialized them again. The replacement
passes authenticated physical/nominal imports into the existing region call.
The native solver's live output feeds the **same** canonical capture used by full
source production, before its arenas/arrays die. Only portable canonical output
crosses back to the publisher. `routine_source_plan` and `region_bundle_globals`
are the shared actual producers for the named and canonical consumers; there is
no translated instruction engine or Python expression scanner. Exact baseline
source/use checks, complete-empty source-site replacement, negative dependencies,
unknown imports, contribution join/retraction and locked publication guards stay.
Missing declaration imports refuse in the native consumer rather than inventing
numeric or symbolic meaning.

| Boundary / actual storage | Ownership and disposition |
| --- | --- |
| Authenticated originals/tool and primary source/policy/import records | Existing immutable revision/read set plus unchanged mutable final authentication. Native borrows original bytes. Selected inputs still resolve accepted records against the owner/engine. No original payload or native cache enters saved definitions. |
| ctypes instruction and import arrays | Region input owns them **only through the synchronous native call**; result no longer retains redundant input arrays through projection/publication. One bulk allocation per input family; no per-instruction native JSON round trip. FFI byte accounting now includes the global/declaration/label imports as well as instruction/register/cell arrays. Python packing allocations remain uncounted by the C allocator. |
| Decode/lookup/typed solver state | Same native owner/destructors and unknown/alias guards. Two complete solves validate before/after; typed-state logical copies remain **1,651,536 bytes**, with writer/reader capacity741,664/202,272 and live134,224/36,384. These are capacity/live-state fields, not native peak. This cut does not claim the 4 MB solver reservation is compact. |
| Projected instructions | One native contiguous affected-region buffer; writer52,976 bytes, reader14,448. Freed on success/refusal in the region call. A planned-record assignment remains per source site; not described as zero-copy or measured hardware locality. No per-site heap buffer is introduced. |
| Canonical capture | Existing six temporary arrays and const-input/mutable-interning contract, four before/after captures. Identity/spelling has one durable definition; no new authority. Capture still makes copies; changing that ABI is not smuggled into this slice. |
| Portable output | Only the final native result is parsed. Native named instruction/globals JSON and Python→ctypes reconstruction are absent from this normal canonical branch. Whole result is23,475 bytes, **including**21,014 bytes of canonical programs; prior separate results totalled34,534. Do not add the nested programs twice. Native result is freed in `finally`; Python output lives through one component transaction. |
| Indexed staging / durability | Same authenticated roots, read-set proof, immutable staging and publisher. Publication writes and syncs did not disappear: fixed0/64 code still writes57,273/59,347 index bytes and94/96 index file syncs in the observed worker. Input authentication is not waived or moved out of observability. |

At0/64 unrelated routines and independently0/64 storage words, whole-worker native
requests fall **516→448** and requested bytes **4,109,331→4,108,845**, identical at
all three points. The new ceilings are lower, not raised. This is a removed
transformation and68 fewer requests, **not a meaningful requested-byte reduction**.
Exact native capacities and copies remain in the receipt. Process RSS/libc-live/HWM
are measured before/after, but include server/admission/pool/observer lifetimes
across cohorts; no isolated native peak, Python allocator count or hardware cache
profile was obtained. Those limitations block a claim of complete locality or
memory efficiency.

A broader same-engine128-node comparison preserves exact canonical records,
storage, visits, capacities and state copies against the removed round trip:
2,913→2,326 requests,31,385,630→31,404,482 requested bytes. The new616,448-byte
contiguous output buffer explains a real space tradeoff; no allocator threshold
was padded to hide it. Single observed stage clocks52.3→25.8ms protect against an
obvious throughput regression but are not a repeated latency qualification.
The14-node comparison likewise has exact output but slightly higher requested
bytes. The ordinary selected scalar/outgoing consumers pass unchanged.

**Explicit red controls:** `region_total_work_violations` requires actual worker
instrumentation and compares authentication, parsing and index lookups; its
missing-observer/growth negatives pass, while the real three-cohort matrix exits1.
0→64 code still hashes805,838→823,273 bytes, parses267,573→288,118, and performs
8,878→9,043 index lookups. Hash/parse/write work is unchanged from the prior slice;
lookup attempts increase198 at both sizes because source imports are collected
before solving, including empty reservation lookups. No flat-total-work or250ms
claim follows from fewer native requests.

The original raw **and disk** call controls retain their350/3,777,920 ceilings and
still fail at354/3,792,386. Added exact accounting proves current requests are204
writer +144 reader +6 join, bytes2,710,341 +1,073,645 +8,400. Thus current allocations
are completely attributed, but the historical four-request/14,466-byte discrepancy
is not waived as an efficiency gain. Source change, clean comparison, reopen and
first inverse precede the failing assertion; later controls remain unexecuted.

**Retired:** the region caller's `_selected_native` serialize/repack/recapture path,
per-instruction named output serialization in the canonical native branch, and
input-array retention after native return. **Retained with exit criteria:** named
output serves exercised ordinary noncanonical raw/disk and one-time full admission;
retire only after their shared canonical producer/migration gate passes. The
`_selected_native` helper still has an actual scalar-field consumer and untimed
oracle caller, so deleting it would be false retirement. Full metadata routing,
broad fallback, remaining producer families, alias/SCC and default/disk/migration
gates remain open. No original/target/default/Pandora change or pilot occurred.

Evidence and exact reproduction commands: `validation/restore-accepted-region-handoff-v1.json`.
11 focused checks pass77.66s with one final frozen public raw native/vasm oracle;
2 existing consumers pass alongside2 preserved red allocation controls24.46s.
One small observer/FFI accounting followup passes2 checks11.13s without another
frozen rebuild; it changes no source or native image. Two necessary native build
steps took roughly22s and10s (log file timestamps), then no unchanged rebuild.
The new broader fixture initially lacked SECTION/ORG; that setup failure was
repaired separately and is not a product red/green. No integrated or full disk
suite loop ran. The independent byte proof certifies its exact frozen revision,
not a later HEAD or complete semantic coverage.

### One publication-owned input/output set — after94f1cabf

**Shared ownership boundary replaced; strict total-work and default-route gates
remain red.** This is not another allocator or codec change. The same ordinary
region live session and raw/disk scalar callers expose component-file hashing,
JSON decoding, index traversal, durability and final checks together. Native
engine1b46826b is unchanged; no native compilation or new authority/admission
format was needed. Admission/full snapshot verification still authenticate their
complete subject. Ordinary publication uses only its consumed/constructed set and
selected authenticated index paths; inherited references remain bound by their
immutable roots and existing positive/negative dependency proofs.

The decisive baseline fails raw and disk: one object can be read/hash-checked up
to five times before the final guard. `_put` rereads its own durable canonical
output; `ObjectAccess.authenticate` then scans overlapping consumed/written sets,
staged metadata does so again, and `before_publish` independently checks the same
files. Additionally `_put` eagerly parses all non-index output solely to warm the
JSON pool. These are ownership/lifecycle duplications, not inference requirements.

`OperationFrame.produced` now borrows exact **writer-constructed canonical bytes**
after the existing write/fsync/rename/directory protocol. Input snapshots still
receive their original authentication before use. `ObjectAccess.bind_publication`
checks descriptor/owner/read-set binding, bringing missing snapshots through the
existing authenticated reader. It does not reread an already-owned file just to
create a second authentication set. The same final operation guard still reads
**every consumed and constructed backing file**, validates bytes and tools under
the publication lock after child/root durability and before HEAD replacement.
Constructed bytes are pending output, never current evidence or a cross-request
cache. Real consumers validate/decode on demand. There is no new disk format or
second publisher. Unframed callers retain immediate authentication.

The14-node live case,0→64 unrelated routines:

| Actual work | Before0 /64 | After0 /64 |
| --- | --- | --- |
| Component/index file hash bytes |805,838 /823,273|552,114 /565,367|
| JSON bytes actually decoded |267,573 /288,118|228,962 /249,498|
| Index lookup attempts, including request-local hits |8,878 /9,043|8,878 /9,043|
| Index file bytes written |57,273 /59,347|57,273 /59,347|
| Index file syncs |94 /96|94 /96|

At0 unrelated state, initial file hashing falls481,091→227,367 bytes while the
**final guard remains exactly324,747 bytes over559 objects**. This is not a
removed final check. The two fixture instances' object identities are not claimed
to be identical; source/semantic oracles and the exact current read set are the
proof. Canonical construction/serialization stays199,516 bytes; in-memory digest
construction was not moved out of measurement to manufacture a file-read saving.
105,221 constructed bytes are recorded separately from actual file hashes. Native
requests remain448 /4,108,845 and typed-state copies unchanged. Process live/RSS/HWM
are retained, not relabelled as native peak or hardware-cache efficiency.

**Exact remaining code-growth attribution in the same session:** symbol-program
selected paths add3,500 initial +3,500 final hash bytes,2 dependency-index objects
add2,069 +2,069, and2 newly staged index objects add2,074 final bytes. Small selected
expression/declaration/recipe/header integer changes account for the balance.
Lookup growth165 is77 symbol-program,62 dependency rows and26 staging/unassigned
calls. No unrelated source payload was opened by the certified region lane.
Of20,536 extra decoded bytes,11,330 are different cache-miss behavior for
**identical selected object hashes**,9,206 are changed selected records/ancestors.
Thus this is neither a flat-work pass nor evidence that parsing additional
unrelated instructions is necessary. Variable authenticated ancestors and bounded
pool eviction remain real work; no geometry, padding or cache-only fix is adopted.

The default raw/disk scalar route is a separate, larger **open blocker**, not
credit from the canonical lane. Its0→64 unrelated-code samples still hash
260,159→530,158 bytes (raw) and268,558→538,555 (disk), despite eliminating duplicate
file authentication. Both have one initial read at most and one real final check
per object. Default raw growth includes141,502 label-family hash bytes and124,312
index bytes; it still relies on the old complete label/control representation.
Retiring that scan requires the existing versioned primary dependency identities
and source ownership to be admitted/unified with preserved proof identities, then
normal-route migration/compatibility qualification. It cannot be waived by this
request-frame change or a silent default promotion. Mutable tool reads still
measure14,462,456 bytes under the live publication lock; raw originals have no
dedicated byte counter here, and are not claimed to cost zero. Original-mutation
refusal and unchanged authentication code remain tested.

| Audit item / exact callers | Disposition and closing evidence |
| --- | --- |
| `ScopedComponentUpdate.commit`: consumed/staged forced scans; `_put`: forced readback and eager decoded-pool warming | **Replaced/removed on normal route.** Red raw/disk witness→green, actual per-file initial/final/constructed accounting reconciles to all measured hash/parse bytes. Outputs decode only when consumed. Same fsync/barriers and final guard. |
| `definition_callable_imports.publish_bundle`, `CurrentDefinitions.update_review_note` | **Duplicate normal authentication adapters retired.** Existing real canonical caller/callee and portable note lifecycle deliberately failed against immediate-scan use, then pass through shared binding. Coupled result preserves a concurrent caller note, checks actual dependent operand/scoped diff and stale component receipts, assembles affected components, exact inverse and fresh reopen. Whole affected-owner semantic work is still broad. |
| `ObjectAccess.authenticate`, `CurrentDefinitions.authenticate_objects` | **Keep explicitly:** unframed direct verification and full admission/frozen validation or uncertified wider work. No live normal caller uses `ObjectAccess.authenticate`; its only internal caller is the unframed binding fallback. Remove only after the direct API/full-proof callers have an equivalent lifecycle, not merely because ordinary tests do not use them. |
| Canonical selected index depth/headers and decoded-pool pressure | **Open:** exact total-metadata red still fails. Selected-source and parser resource ownership are evidenced; no new index or warm-only acceptance. |
| Default label/control materialization, disk/migration, publication latency | **Open:** exposed by raw/disk0/64 witness. Complete source ownership and migration gates required before retiring the representation/default scan. Single observed lock clocks do not qualify250ms. |

Focused proof:15 safety/live checks pass102.30s; after removing eager decode,
12 focused checks pass88.06s. Ten observer/sum/missing-guard controls pass7.48s.
The real note/coupled session passes alongside the2 **unchanged historical
allocation reds** in46.50s. Their354/3,792,386 versus350/3,777,920 ceilings are
unaltered; source/reopen/first-inverse checks still precede their failed assertion.
Late same-size mutation of consumed **and written** files refuses before publication
on raw/disk; real parent conflict/disjoint composition and simulated unsynced-child
loss/restart controls pass. No barriers were removed or deferred. No integrated
suite, frozen full-media repetition, private media, defaults, targets, pilot or
merge. Existing revision-bound independent byte oracles remain distinct from the
new component verification and full clean source comparisons.

Compact pins, raw/disk and region rows, attribution, clocks and iteration overhead:
`validation/restore-publication-owned-set-v1.json`. The underlying primary storage
encoding is unchanged; no saved project needs re-admission for this resource
lifecycle change. Restart/migration still obey existing schema/engine rules.

### Admitted owner label/control routing — after e3817679

**One admitted class qualified on raw and canonical disk; wider root/control
replacement and the original metadata gates remain RED.** The class is existing
authored code-name replacement plus nominal entry-type remove/add with complete
region/outside-reader retraction/rejoin. It is not new label creation/deletion,
arbitrary control roots, aliases/call/SCC widening or a default promotion.
Admission uses the existing explicit native capture/import and primary routing
migration once. Normal stdio sessions need no second admission. The disk `state`
source-routing surface/default remains unqualified; this checkpoint does not
silently change it.

The initial normal-entry test passes raw and refuses the identical admitted disk
owner at a raw-only check. Three storage-shape exclusions have been replaced by
`require_accepted_owner` and the same `ProjectDefinitions.require_owner_binding`
used by ordinary open: canonical store/owner, original size/hash and input revision,
load/entry context and qualified unprefixed runtime-absolute coordinates. The
source program still owns a complete `self` / `source-global` namespace; symbol
IDs, declarations, uses and imported region cells retain the existing contracts.
No synthetic relocation, translated resolver or second writable state is used.
The project's existing publisher handles linked views and isolated same-address
owners; unchanged owners remain exact across these edits.

Two actual representation boundaries also had to retire:

* The existing typed label codec supplies optional defaults. On disk, its output
  padded **untouched** literal claims with null fields, defeating the exact
  one-claim proof. The shared scoped reducer now keeps each semantically unchanged
  accepted row using equality from that same typed codec. It preserves raw row
  identity, not a field whitelist or spelling substitution. The target claim's
  complete projected provenance still has to match. A certified code rename now
  passes the exact partition proof before creating the existing request-bound
  publication certificate; failure explicitly requires wider reconciliation,
  instead of silently entering full-source validation.
* An exact accepted-v3 inverse previously enumerated all groups and hydrated the
  source document. `ScopedComponentUpdate.restore` now follows primary changed
  paths. The source validator admits that complete inverse only if every primary
  difference, except notes/comments, equals the authenticated prior checkpoint,
  with the same owner/input/engine and valid source header. Actual introduced
  object references still enter the existing authentication set/final guard.
  Partial/composed/legacy changes keep the normal wider proof; this does not
  bless a guessed selective inverse or erase an independent annotation.

The guarded working session covers browse/references, rename, nominal-type loss
and rejoin, actual outside-reader operands, concurrent note, accepted competing
semantic edit and explicit stale publisher conflict, fresh restart and inverse.
Whole-document/capture calls are executable failures throughout those edits and
rollbacks. The note survives the three semantic/name inverses before its own
inverse restores the exact original root/source. A same-address foreign owner
context and an incomplete inverse do not acquire permission. Full clean analysis
agrees. Disk's legacy named-source oracle now uses the **same existing complete,
bijective symbol/expression-ID normalization as raw**, including missing/ambiguous
owner checks; no fact or source field is dropped.

| Qualified ordinary remove work | Raw0 /64 routines | Disk0 /64 routines /64 other owners |
| --- | --- | --- |
| Affected /unrelated native nodes and source rows |14 /0 at both|14 /0 at all three|
| Native requests /requested bytes |448 /4,108,845 at both|448 /4,108,845 at all three|
| Component/index hash bytes |552,114 /565,367|569,191 /582,444 /569,193|
| JSON bytes decoded |228,962 /249,498|239,308 /278,925 /242,476|
| Index lookup attempts |8,878 /9,043|8,903 /9,068 /8,903|
| Enumerated metadata keys |16 /16|16 /16 /16|

Actual owner admission clocks are3.87/21.66s raw and3.84/18.09/6.55s disk.
The long64-owner test also exports/reopens the whole project for untimed correctness;
that is not a claim of160 seconds ordinary admission or edit latency. Selected
index ancestry, decoding cache pressure, media/tool authentication, durability and
process memory remain separate in the receipt. **No250ms or flat-total-work claim.**
The unchanged original strict region control still fails hash/parse/index equality
on code growth; owner growth still fails hash/parse equality. The unchanged original
21-interaction label/control matrix was run once and remains red for all seven
add/edit/rename/delete/seed families. The architecturally justified affected-set
bound does not replace those assertions.

#### Concrete wider-producer blocker, not an accepted fallback

Adding a new entry at already accepted helper24 exposes a genuine full-reference
mismatch in `definition_checkpoint.reconcile_artifact(control=True)` /
`src/m68k_analysis_facts_v2.c::definition_control_reconcile`:

* 92 versus93 facts: the full producer requires the fallthrough fact24→28
(kind1, reason5, evidence4, runtime address4124), which reconciliation omits.
* 19 versus16 label requests: reconciliation retains three extra requests at42.

These are complete row-multiset differences, not order/ID noise. Unchanged source
and exact assembled bytes cannot certify them. The normal wider-entry acceptance
tests and the direct native-producer/clean oracle remain **red**. A separate safety
control proves canonical entry-root changes now refuse before publishing partial
facts and preserve HEAD/source across restart. Runtime-view and noncanonical/default
routing were not silently reclassified. The next coherent native cut must replace
complete current root/edge/label-request contributions through the existing seeding
and reachability logic, then pass add/retract/clean parity before removing this
refusal. Blindly switching to fresh discovery could discard accepted authored
source definitions and is not a solution proved here.

#### Retirement / remaining proof

| Path | Disposition |
| --- | --- |
| Raw-only exclusion in code-name, canonical region and canonical dependency checks |**Replaced** with the existing canonical-owner identity contract; raw/disk share actual producers and publisher.|
| Names-only `validate_changes` full-document fallback |**Removed from the certified code-name route.** Exact partition proof/certificate or explicit wider refusal. Other producer classes remain unqualified.|
| Full group enumeration /source hydration for complete accepted inverse |**Replaced** by sparse primary delta and exact prior-root equivalence; mismatched/partial/legacy inverses retain existing validation.|
| Default literal writers, new label claims/loss, incomplete source grammar, old admission adapters |**Keep pending migration/coverage gates**, not a permanent second workflow. They remain visible in the original strict red matrix.|
| Accepted-control root reconciliation |**Blocked, not certified.** Exact missing fact/duplicate requests above, normal entry remains red, safe refusal separately green.|

Nine qualification cases pass160.63s including all five cohorts, owner/inverse
negatives, refusal safety and one frozen public media oracle. Main, overlay and
palette each pass native and independent vasm assembly; linked return_view is an
exact main-owner slice. Five existing namespace/selected-field/stale-object controls
pass32.33s. The two historical allocation tests are unchanged and still fail354
versus350 (3,792,386 versus3,777,920 bytes); later assertions remain unexecuted.
Fixture context/original-path repairs and the canonical/named oracle adapter were
proved separately from product changes. No native rebuild, integrated suite,
private media, F.O.F.T. pilot, default/main/target change or merge.

Pins, precise red/green commands, row-level wider counterexample and iteration
accounting: `validation/restore-owner-label-control-v1.json`.

### Complete current-root contribution replacement — after 5fded8fa

**The pinned wider-entry correctness blocker is closed for the supported raw and
canonical disk owner. This is broad affected-owner closure, not a bounded root
edit or a metadata/allocation gate pass.** The complete contribution is produced
by the same native initial seed, reachability fixed point, references, required
labels and data-complement pipeline. Prior accepted edges are validated as an
input ownership check, then withdrawn together. They no longer support the next
fixed point independently of the current roots. Previously decoded candidates
are reused; no history, remigration or second analysis implementation is invoked.

`definition_control_reconcile` and its queue's skip-already-accepted flag are
removed. That branch retained the wrong support and separately reconstructed
requests. Its missing fallthrough and three duplicate requests are not patched
or deduplicated. The full producer now supplies **93 facts /16 requests**, exactly
the fresh oracle's complete multisets, including every field and multiplicity.
The temporary canonical-root refusal is removed only for this qualified native
scope. The normal unproved-prior-edge test replaces the refusal-only test and
still proves unchanged HEAD/source after restart. Wrong/unknown edge provenance,
unrooted cycles, wrong original bytes and indirect control remain refusals.

The raw/disk normal lifecycle authors a helper name and note, adds an overlapping
entry, removes it, and rejoins it. The original caller still supports the helper;
facts change **93 →91 →93**, requests remain16 and all32 accepted instructions
remain. Each state matches a fresh full oracle, including fact/request multisets
and source metadata. Fresh reopen and all inverses restore the exact saved roots
and source. During gated broad analysis, foreground browse and a note complete;
the original analysis publishes without discard/retry and preserves that note.
A differently named competing entry wins and the stale publisher explicitly
conflicts. Raw and disk with64 unrelated owners both exercise that control.

Both observed broad transactions consume32 accepted instructions /100 code bytes,
materialize188 definition rows, replan35 source selections and use37 queue visits
and2,912 prior-provenance edge reads. Only the selected semantic owner enters the
native producer. This does **not** assert that disk authentication, index or
publication metadata work is independent of unrelated owners. Those original
strict controls remain open. Reconciliation builds zero listing rows, source-plan
text or preview text. A broad root rebuild now honestly permits the existing
read-proof pass; non-control reconciliation retains its no-discovery/read-proof
guard. The profile marks `whole_owner_root_rebuild=True`.

Ownership remains conventional: the imported fact arena is private to the native
call and is destroyed before reseeding; the decode candidates and acceptance
maps live for that same call; source capture owns the replacement handed to the
existing immutable component publisher. No per-root support cache or competing
writable representation was introduced. Whole-owner maps, materialization and
the prior-provenance traversal remain costs, not a locality improvement claim.

Final focused qualification: **15 pass,111.32s**. One frozen public disk revision
passes native plus independent vasm assembly for main, overlay and palette, exact
linked-view slicing, both complete media comparisons and opaque-byte preservation.
That byte proof does not certify runtime behavior or cross-owner semantics.
Independent controls run concurrently: three runtime-view/unknown-call cases pass;
the two unchanged historical allocation tests still fail **354 versus350 requests**
(3,792,386 versus3,777,920 requested bytes). Assertions after that ceiling remain
unexecuted. The original metadata/21-operation reds are retained from their pinned
receipt; no broad suite or threshold rewrite was used here.

| Retirement item | Disposition / remaining gate |
| --- | --- |
| Retained-edge control producer and queue flag | Removed; initial/reconcile share one complete producer. |
| Emergency wider-root refusal | Removed after complete raw/disk parity; unsupported native ownership still fails closed before publication. |
| Ordinary non-control accepted-CFG/selected-region producers | Keep: distinct justified scope, not replaced by broad discovery. |
| Whole-owner root closure and materialization | Explicit broad cost. Incremental root-region permission requires a separately proved boundary. |
| Original metadata and allocation reds, other label/control writers | Remain open; this correctness result does not retire their gates. |

Two native builds were needed (the final incremental build took9.48s). An initial
55.54s lifecycle run passed; a264.38s broader selection also repeated old cohorts
because a second `-k` overrode the intended filter. Its only four failures were
lost refusal diagnostics, restored without weakening tests. The final111.32s
qualification and40.97s independent controls used separate processes with stable
inputs. No per-edit build/render gate, integrated rerun, default/authority change,
private media, target publication or merge. Exact pins, commands and results:
`validation/restore-owner-root-contributions-v1.json`.

### Accepted control graph boundary — after 27f1c970

**A simpler shared native graph replacement is qualified; local root-output
publication is still RED.** `m68k_control_graph.{h,c}` derives one disposable
accepted graph from the authoritative native facts and accepted boundaries. Both
initial admission and current-root reconciliation use it for the qualified direct
owner. It is neither serialized state nor a second accepted-code store. The
existing original/tool/owner/revision binding and atomic publisher are unchanged.

The owner-qualified source coordinate is the stable node ID. A sorted contiguous
8-byte point array maps it to transient dense slots; CSR row starts are4 bytes,
edges are8 bytes (target slot plus exact fact occurrence), roots are16 bytes
(point, reason, exact fact occurrence). Root contributions remain explicit and
duplicates are retained. A selected root-set walk computes a union, so a loop
cannot support itself and withdrawing one root cannot erase another root's shared
node. Root membership is **control support**, not guessed ownership of merged
typed values or emitted operands. Canonical owner identity encloses the graph;
equal runtime/source addresses in another owner do not supply that binding.

| Buffer | Owner / lifetime / unavoidable work |
| --- | --- |
| Accepted point vector | Native call;8 bytes/node, filled from accepted candidates and sorted in place. Heapsort avoids hidden libc sort scratch. Freed after graph construction. |
| Graph slab | Native call; contiguous points/row starts/edges/roots, one allocation. Points are copied once; facts themselves are not copied into graph nodes. |
| Prefix-fill cursor | Construction only;4 bytes/node, one allocation/copy, freed before traversal. |
| Walk marks and queue | One reusable contiguous buffer;1+4 bytes/node plus alignment. No per-record or per-visit allocation. Still owner-sized and cleared per walk. |
| Original fact IR / decoder / source output | Existing native ownership. Graph stores integer indices, never pointers into a different revision. Graph and walk die before returning an artifact. Existing whole-owner source work remains. |

The supported path no longer allocates duplicate full-source acceptance maps to
clone/compare the prior proof, or scans every fact for each reached instruction.
It validates direct provenance, builds adjacency with three linear fact passes
and binary coordinate lookups, then follows actual edges. The initial producer
uses that same graph contract. `control_root_provenance_edge_reads` now counts
actual prior edges; **all graph qualification/build fact visits, binary lookups,
sort comparisons, initialization/copy bytes and allocation work are separately
reported**, rather than removing those costs from observation.

Numbers below sum the prior and newly produced graphs; peaks are maximum
simultaneous **requested buffer payload capacity /populated payload**, not malloc
bucket overhead, RSS or whole-native/process peak. Copy bytes mean explicit
`memcpy`; initialization means explicit `memset`, not all processor stores.
Unchanged post-result validation, typed analysis and source planning are outside
the graph ledger. No measured hardware-cache/locality or total allocator claim.

| Ordinary root request | Raw0 | Raw64 unrelated routines | Disk64 other owners | Raw64, connected topology |
| --- | --- | --- | --- | --- |
| Native graph builds /allocation requests |2 /8|2 /8|2 /8|2 /8|
| Nodes /edges visited |64 /59|576 /571|64 /59|706 /826|
| Graph fact visits /binary lookups |724 /2,056|6,356 /32,810|724 /2,056|8,412 /47,274|
| Sort comparisons |462|8,032|462|10,310|
| Requested bytes /capacity peak /live peak |2,552 /1,128 /1,124|23,544 /10,344 /10,340|2,552 /1,128 /1,124|29,376 /12,916 /12,916|
| Explicit copy /zero-initialization bytes |768 /328|6,912 /2,888|768 /328|8,472 /3,538|
| Whole-owner materialized rows /source replans |188 /35|1,660 /291|188 /35|2,113 /356|

The disk0 cohort exactly matches raw0 as well. Other-owner growth does not enter
the graph, but **same-owner unrelated growth still enters construction, traversal
and output materialization**. This is not a bounded update result. The primitive
selected-contribution controls visit three edges at both0/64 unrelated nodes
(including a duplicate edge); the deliberately connected root visits67 edges. Scratch
initialization and cold construction remain visible and are not credited as
affected-only work. The normal wide cohort replaces an existing wide root name;
it is not credit for removing that root.

The separate real connected-root removal reaches the important deeper boundary:
native analysis retracts65 connector instructions, preserves288 independently
rooted instructions, and matches the fresh full fact/request multisets. Then
`source_symbol_program.project` rejects the resulting non-instruction/
non-structured source body at its existing eligibility guard. HEAD, the note and
fresh-restart source remain exact. The executable test stays **RED**, and
publication/rejoin/inverse after that refusal are unexecuted. No raw-body producer
was guessed or grammar guard weakened to finish the test.

The first red normal-route ledger failed on missing graph instrumentation; a
catalog-adapter failure was repaired before accepting that baseline. Final focused
qualification is **30 pass,226.83s**, with complete fact/request multisets, source
oracles, overlapping-root remove/rejoin, names/notes, exact restart/inverse, real
disjoint/competing saves, owner and unknown-edge refusals, plus one independent
native/vasm whole-media oracle. Three runtime safety controls pass separately.
The root-output-locality test still fails (whole-owner hydration,188→1,660 rows),
and both historical allocation ceilings still fail354 versus350 requests;
3,792,386 versus3,777,920 requested bytes. The original metadata controls are
unchanged and remain open from their pinned receipts. No integrated rerun or
latency acceptance claim.

| Audit / retirement item | Disposition and next proof |
| --- | --- |
| Nested prior fact scan, duplicate proof maps | Removed for qualified direct owners; graph root/loop/unknown and full-oracle controls replace them. |
| Qualified source-sized reachability map /growing pointer-pair queue | Replaced with the shared compact graph. |
| `prune_unqualified_accepted_code` | Keep for broad admission of unqualified relocated/indirect/other-seed producers. Imported root updates fail closed, never fall through to it. Retire only after equivalent producer qualification. |
| Flat `M68kDefinitionIO` / `M68kDefinitionSink`, three-field `M68kLabelRequest` | **Blocks local publication.** Requests lack producing-site/region identity; typed source outputs and declarations are whole-owner bundles. A reachable node set is not sufficient retraction proof. |
| Whole-owner `_save_impl` / source projection | Keep correctness path, locality RED. Next cut must capture complete certified region output bundles and boundary imports/joins in the existing accepted program/publisher, including duplicate requests and shared support; no parallel graph authority or incidental refcount. |
| Canonical body eligibility at `source_symbol_program.project` | Real broad-loss RED above. Qualify the newly produced body through the existing canonical producer before permitting publication; do not silently use another representation. |

Focused work included one failed C compile (internal forward declaration), one
synthetic Fact-schema repair, and the same-engine broad-loss follow-up to observe
the native result before refusal. Five changed-input build attempts, four
successful; their wall clocks were not retained. The first scale pass took122.75s;
final qualification and the74.26s open-control run overlapped in separate
processes. A transient environment disconnect occurred **after** qualification;
retained outputs were recovered without rerunning it. No original media, policy/
default/main/target/Pandora change, pilot or merge. Pins, commands, counter scope,
all reds and iteration accounting: `validation/restore-accepted-control-graph-v1.json`.

### Owned capture and publication (following 900fccf4)

The next replacement boundary is an **output contribution**, not a reachable
node set. `M68kDefinitionIO` now captures a versioned complete native control
contribution for one owner region `[0,input_size)`. Facts and label requests keep
their occurrence order and multiplicity; overlapping roots are reconciled by the
same native collector used for admission. This is deliberately coarse ownership:
no per-root output attribution or bounded root-update permission is claimed.
Relocated/multi-section/symbol-bearing inputs cannot claim this complete contract.
Imported control requires the authenticated prior contribution, not inferred
ownership from matching counts alone.

`OwnedOutputReplacement` binds that contribution to canonical owner, original,
context and engine. Full output replaces facts, requests, spans, labels and
relative dispatches together with complete source-site coverage. Certified typed
regions use the same contract to preserve authenticated control roots **and row
order**, replace their complete instruction source sites, and publish one storage
contribution before the existing join. Boundary type imports retain explicit
absent/known/unknown/conflicting states; unmodeled memory, stack and platform
state stay unknown. A changed control contribution invalidates the regional
publication guard, while independent annotations do not.

Code loss may now replace previously admitted instruction intervals with numeric
bodies. This is not raw-tail admission: the prior instruction/numeric intervals
must cover every replaced byte. The existing native accepted-program/emitter
records prove that the new body has no hidden name/expression/alias consumers.
Other raw bodies, incomplete ownership and missing legacy ownership refuse before
publication. Code rejoin uses the ordinary data-row context. New rejoin evidence
may change only the source metadata hash; undo restores the exact prior revision.

The normal full canonical producer now hands its live accepted program directly
to the **same native canonical capture used by selected producers**. Globals are
borrowed for the call; one transient contiguous instruction-definition array is
freed after capture. Python keeps source outlines and canonical output, rather
than serializing named instruction DTOs then hydrating them back into C. The
publisher validates the proposed source and definition components together;
previously it incorrectly checked new source against old spans after code loss.

| Ownership / lifetime | Kept work / retirement |
| --- | --- |
| Native listing owns live source plan; canonical call borrows globals/section bytes | One transient instruction array plus capture arrays/JSON; request counters record allocations and serialized output. Not a zero-copy or hardware-cache claim. |
| Request owns prior/new control and source coverage | Full path still materializes the owner; unrelated same-owner growth remains RED. This contract makes the broad replacement safe, not local. |
| Regional request borrows current control header and immutable root/order identities | No fact/request payload hydration added to selected typed output; publication checks those exact identities. |
| Atomic component publisher owns proposed root and existing crash/authentication checks | Remains the only writer; no source-output shadow store. |
| Normal `source_symbol_program.project` named DTO repack | Removed from full canonical updates. Retained only for explicit admission/reference compatibility; no ordinary alternate writer. |
| Pre-projection `refresh_control_boundaries` on canonical full updates | Removed: canonical projection discarded those proofs and atomic publication independently derives final proofs. Noncanonical compatibility still requires its refresh. |

Qualification commands, actual results, independent media proof and iteration
repairs are recorded in `validation/restore-owned-output-v1.json`. Prior metadata,
root-locality and historical allocation ceilings remain independent open gates.
No default/authority change, target publication, private media or integrated rerun.

Final focused qualification: **16 pass in 362.25s**; disk loss/rejoin with the
single independent native/vasm media oracle **1 pass in 101.77s**. The strengthened
raw/disk regional occurrence checks **2 pass in 30.25s**, reusing their existing
fresh full oracle. These are overlapping focused process times, not one elapsed
latency benchmark. Full loss retracts65 instructions while retaining288; the
frozen disk matches all canonical components, linked placement and untouched
opaque media bytes. The disk job composes main/overlay foreground notes with
zero discarded/retried native work. Request/fact multiplicity, structured source,
fresh reopen, exact inverse and true conflict controls pass.

Open controls are still **3 failures in 48.73s** at their intended assertions:
root output hydrates1,660 rows, and raw/disk14-node selected output still makes354
allocation requests /3,792,386 requested bytes against the original350/
3,777,920 ceilings. No thresholds changed. The whole-owner direct handoff itself
also allocates and serializes: its0/64 counters are in the receipt, not credited
as a bounded root update. The next architectural dependency is selective owned
output production/retraction, not graph traversal or numeric-body grammar.

### Selected root transaction: normal-route blocker after 3aaa180a

`tests/test_restore_selected_root_contract.py` now pins the next vertical gate,
raw and canonical disk at 0/64 unrelated routines on the same admitted owner. It
adds an explicit root to the same already-reachable helper24, preserves an
authored outside-reader note, compares fresh full fact/request multisets and
structured source, restarts and undoes exactly **before** asserting scope. All
four cases fail at the intended `whole_owner_document_materialized is False`
assertion; none is an adapter failure, rejected edit or missing semantic effect.
The accepted instruction closure is unchanged in all four cases, yet native
inputs grow32→288 instructions,91→795 facts and16→144 requests. Whole-owner
materialization grows188→1,660 rows. The measured graph builds/traversals,
canonical capture, metadata/hash/parse, writes and process/pool memory are retained
in `validation/restore-selected-root-contract-v1.json`; these are not latency
qualification or isolated native peak measurements.

The primary cell experiment **rejects an unnecessary storage redesign for this
case**: exactly one fact cell changes and zero request cells change at both
sizes; no semantically unchanged cell is rewritten solely for global ordinals.
Global occurrence ordinals exist in the paged encoding, but that alone is not
proof they force growth on this operation. Existing immutable cells, metadata
roots and atomic publisher already express this observed small durable delta.
Do not install a second graph/index or rewrite the encoding to bypass the native
boundary below.

| Exact boundary | Current behavior / required exit |
| --- | --- |
| `restoration_current_semantics._save_impl` → `definition_checkpoint.reconcile_artifact` | `current.document()` + `symbols.resolved` hydrate the whole owner; all spans/facts become native arrays. Exit: authenticated selected input from existing source/control cells, with a certified closure and negative frontier. |
| `m68k_analysis_facts_v2.c:definition_control_prepare_replacement` | Validates every prior accepted node/edge, destroys all imported facts, zeros whole-section acceptance and runtime state, then `seed_current_owner` processes every current root. The selective routine solver preserves CFG; it cannot stand in for this code-creation/retraction producer. Exit: a selected control replacement mode in this same collector, bounded decode/presence plus authenticated external control/typed imports. |
| `M68kDefinitionIO` / `M68kDefinitionOutputOwnership` | Only one complete owner contribution `[0,size)` is certifiable. The new normal witness explicitly proves a relabelled `[24,30)` header refuses. A selected marker cannot be invented by the Python publisher. Exit: native complete region replacement output with exact source sites and external import identities, or explicit opaque/widening result. |
| `M68kLabelRequest` / `m68k_fact_ir_append_label_request` | Stores target section/offset/confidence only. Root, direct-control, traced-value, table and runtime-range producers call the same append function. Counts and a reachability graph do not identify which request occurrences a selected producer replaces. Exit: capture producer-region/source-site contributions at those existing append boundaries, retaining duplicates and explicit unknown producers. No post-hoc ownership guess/refcount. |
| Native accepted-program capture → `OwnedOutputReplacement.full` | Complete source coverage is correct, but the output contract cannot splice code/data or global declaration claims for a selected root. Exit: complete region source/claim output through the existing `AcceptedRegionResult` and same component publisher; preserve other contributions and propagate changed joins. |

The smallest coherent implementation is therefore **one native selected-control
input/output extension**, not a faster graph walk or a new writer. Keep original
coordinates and canonical owner/input/engine identity. Use existing cell keys for
selected spans, facts and canonical source; build disposable adjacency only from
that authenticated closure. Imports must carry unchanged external support and
absent/unknown typed state, and unknown control/alias escape must widen. Capture
full producer-region fact/request occurrences and complete body/declaration
contributions before replacing anything. Join shared outputs using region
contributions, never incidental origins. Admission and updates must use the same
collector. The current flat arrays may be derived transiently for native callers;
if exact regional contribution membership cannot be represented in existing
records, version **those primary records**, not a parallel lookup store. Such an
admission must obtain ownership from one explicit native capture, preserve old
read-only interchange, and remove the old normal full-output serializer once
both producers and all readers have parity. The existing count-only ownership
header cannot be silently promoted or blindly remigrated.

Exit evidence remains the four normal-route tests with unrelated input hydration
and solve prohibited, plus existing65-instruction broad loss, overlapping support,
concurrent disjoint/true-conflict, restart/inverse and byte oracle. Those safety
controls and the independent disk proof are unchanged from3aaa180a on the exact
same engine; they were not rerun merely to repeat a proof while the selected gate
is red. No fast-root permission was enabled and no safe broad branch was removed.
This checkpoint is **test-first/blocked at the native contract**, not a bounded
root implementation. Historical strict metadata and both allocation reds remain
open and unchanged. Two focused matrix runs (100.29s,107.24s) established the red
and then added cell/read-set/memory attribution; no native rebuild, admission
outside each fixture, full suite, media rerun, defaults or private inputs.

Matched instrumented semantic-job work (one sample per row, **not** an unprofiled
latency verdict; save clock includes normal CLI completion/readback):

| Cohort | Admission /save seconds | Hash /parse bytes | Hash bytes under lock | Index lookups | Native allocation requests /requested bytes |
| --- | --- | --- | --- | --- | --- |
| Raw0 |3.32 /1.36|1,577,868 /476,014|853,673|27,800|1,790 /18,001,009|
| Raw64 |17.88 /5.84|8,876,613 /2,752,943|4,810,306|176,406|11,070 /121,523,787|
| Disk0 |4.33 /1.49|1,585,188 /521,358|859,514|27,730|1,785 /17,919,069|
| Disk64 |18.03 /7.72|8,862,175 /3,184,694|4,805,268|176,336|11,070 /121,523,787|

Actual native canonical capture alone grows194,268→1,737,948 owned-array
requested bytes and24,247→214,749 serialized bytes. These are output/policy/
owner traversal costs, not unavoidable selected index ancestry. Mutable tool
validation remains14,477,944 bytes under lock; disk mutable-original validation
is also retained and reported separately. No authentication was bypassed to
isolate the semantic growth. Existing `document_definition_rows` observer also
counts six ownership-header dictionary fields per document; the correct native
input/materialization rows above come from the producer/profile, and that
observer caveat is explicit rather than reducing an old ceiling. Whole-process
RSS/high-water and allocator live, plus charged pool capacity/evictions, are
retained with their scope; no isolated native peak or hardware-cache measurement
is claimed. The measured retirement blocker is the **unselected native control
capture contract**; no persistent encoding change is justified by this cell test.

### Selected native control: first closed class after 368e0b04

**Normal raw and canonical disk sessions now use the selected collector for an
already independently reachable, nominally typed read-only leaf.** This is one
certified class, not general local code discovery/retraction. The existing
`_save_impl` selects this transaction before `current.document()`; it cannot
silently run the old whole-owner constructor for that class. The same native
root enqueue, decoder, fixed-point transfer, accepted-region source producer and
atomic component publisher produce and validate its inputs and outputs. The
existing full collector remains the explicit wider path for other classes.
No command, persisted authority, graph index, storage format or default changed.

The certified contract requires an authenticated source-zero runtime entry,
closed accepted boundary in a prefix of at most 4,096 bytes, at most 32 selected
instructions, one existing authored entry name and a nominal scalar-only record
input. Native independent-root reachability authenticates incoming direct edges
and entry **phase** separately from unknown register/memory values. Only scalar
MOVE-to-Dn and terminal RTS are currently admitted: aliases, updating/indexed/
PC/absolute addresses, memory writes, branches/calls, competing interpretations,
unknown scope and nonempty region request production widen. No unknown effect
is treated as empty. Source and dependency producers must reproduce the complete
current expression/use/observation preimage and the replacement; the identical
owned source slots are then retained. Changed source is not inferred by text.
Old whole-control permission identities are not refreshed: changed fact roots
may require a wider proof for a later, different semantic edit.

One phase-import bug was caught by the fresh oracle: importing unknown values
without proved established-entry lineage lost a duplicate fallthrough support.
The fix imports the phase proved by the runtime-bound independent-root walk,
through the ordinary queue. It does not synthesize the missing fact. Region
capture now supplies the exact four-before/six-after fact occurrences, complete
empty request contribution, unchanged two-instruction source and boundary model.
Unknown/unphased/missing-edge and genuinely absent nominal inputs exercise the
explicit wider collector; fact/request and source oracles, inverse and fresh
reopen still pass. Selected add/remove/rejoin preserves independent support and
foreground notes; a concurrent real name edit refuses without losing either
accepted foreground change. Same-size original mutation during preparation
refuses publication.

| Buffer / ownership | Actual lifetime, work and remaining cost |
| --- | --- |
| Original section | Borrowed authenticated owner bytes by both native producers; no full raw memcpy in the new wrapper. Existing final mutable original/tool checks and HEAD lock remain. |
| Prefix inputs / graph | Request-local primary records packed as two 25-fact /9-span inputs (4,800 /216 bytes total). Disposable stable original-coordinate graph has9 nodes/8 edges; selected queue executes2 nodes and no outside item. Presence arrays request60 bytes for this prefix. Native free paths destroy graph/walk, queue and arenas on success/refusal. |
| Typed accepted source | Existing `AcceptedRegionInput` on2 nodes,4 visits; no whole-owner source producer. Per-call source allocator152 requests/943,746 bytes; solve serialization4,527 bytes. Each of the two canonical captures additionally requests13,076 owned-array bytes and serializes1,840 bytes; total job counters include that handoff. Input FFI/import counters remain in the receipt. Source/declaration/use slots are reused only after exact native preimage/replacement equality and selected positive/negative descriptor checks. |
| Native control output | Two ordinary-queue projections, each38 allocation requests/296,398 bytes. Request-local output copied across the existing callback/JSON boundaries then freed. No retained native artifact or competing graph. Total normal-job native requests are266 /1,573,348 bytes at all four cohorts. These are explicit allocator requests, **not** owned capacity, isolated peak, libc/Python allocations or cache misses. |
| Primary fact page | One existing immutable cell changes; zero request cells. The page still copies/serializes93→797 rows (34,410→296,995 JSON bytes) and its adjacent span page is parsed. This is real unrelated payload work, **not** index depth. No new encoding is justified or claimed in this cut. |
| Commit / retention | Same `ObjectAccess`, selected source proof and `ScopedComponentUpdate`/project publisher. Existing consumed/new-object authentication, precise imports, namespace negatives, stale-root checks, fsync/publication and immutable old revision rules remain. No second normal writer. Non-tail occurrence deletion refuses explicitly rather than renumbering every owner output. |

All four original normal-route reds now pass with whole-owner document hydration
and legacy reconciliation made executable failures. Native inputs, solve and
capture are flat at 0/64, in raw and disk. **Strict metadata locality remains
RED**: actual primary materialization125→1,085 rows, semantic-job authenticated
bytes445,352→1,310,307 raw (460,595→1,314,672 disk), parsed bytes149,002→483,278
raw (194,459→486,269 disk). Global root-policy/type metadata and coordinate-page
siblings remain dependencies; do not call this no-unrelated-payload work.
An initial zero row count was an observer error (`observe_rows` disabled), fixed
before this checkpoint, with a nonzero positive control. The old <=16-row gate
is preserved and fails at the intended assertion. Both independent historical
14-node allocation controls also remain354 versus350 requests,3,792,386 versus
3,777,920 requested bytes; no ceiling or scoring was changed.

The selected-support oracle explicitly compares **multisets** for facts,
requests and labels (every scalar field and duplicate), while spans, dispatches,
ownership and structured source remain exact. Default legacy comparisons remain
ordered. The prior disk failure was discovery-vector ordering after preserving
stable existing ordinals, not a missing fact or changed winner. Negative controls
catch omitted duplicates, changed source fields and changed spans. Reversing the
actual persisted fact/request/label vectors produces the identical emitted
package; one final native/vasm disk proof covers all canonical components,
linked placement and opaque media bytes, independently of ordinary save. No
certificate or metadata identity was relabelled to pass the oracle.

| Audit / retirement item | Current disposition / exit |
| --- | --- |
| Whole-owner `_save_impl` → `dc.reconcile_artifact` for the certified leaf | Superseded by selected native input/output plus the existing publisher; normal test prohibits the old constructor. Keep full collector for actual broader closure and oracle/admission. |
| Prefix control imports | Qualified for the bounded independent-entry class above. Multiple/opaque entry phases, arbitrary SCCs, changed calls/shared writes and request-producing roots remain wider; never extend permission from count equality. |
| Existing primary fact/span pages and global root/type policy | **Open strict metadata gate** with actual row/hash/parse/write evidence above. Selected source construction is removed, unrelated page serialization is not. |
| Non-tail support removal / later old control proofs | Explicit refusal or wider proof; no hidden ordinal rewrite or proof digest refresh. General contribution-slot/retraction qualification remains. |
| Discovery-vector order in selected clean comparison | Classified by exact structured output plus real emitter permutation and independent byte proof; semantic multiplicity is mandatory. Legacy ordered compatibility oracle remains available. |
| Historical native allocation ceilings and full replacement/cutover | Open, unchanged. No hardware-cache counters or isolated native peak available; whole-process/pool memory scope is retained in the receipt. |

Focused results and reproducible commands are in
`validation/restore-selected-native-control-v1.json`. Iteration included native
ABI/diagnostic compile repairs, metadata-codec/test-context repairs and the
phase/multiplicity correctness failure before the first green; these were not
media-verification runs. Ten source-changing build attempts were made during
implementation, with timings not retained. Final paired+byte checks125.85s;
independent native/vasm proof1.88s within that process. Broader safety subset12
pass179.15s, including actual65-instruction loss/rejoin. Observer repair required
one focused paired rerun87.07s; no second disk oracle or integrated suite. These
processes overlapped and are not comparable unprofiled latency benchmarks.

### Affected native-control rows and publication (after 2b58a93d)

**The affected-row contract now spans native admission, ordinary capture,
primary records and the existing atomic publisher.** The eligible instruction
class and the4,096-byte/32-instruction limits did not change. This replaces a
representation/lifecycle boundary; it adds no opcode lane, command, cache,
shadow graph, authority mode or second writer.

The125→1,085 observed rows had concrete consumers: `_rows` opened the single
legacy fact page91→795 and span page32→288 before filtering a prefix; two selected
source rows supplied the actual source producer. Publication deep-copied that
whole fact page to edit global ordinals. The prefix native walk also repeatedly
reproved entry phase. One changed cell did not imply a small payload. The
shared replacement is versioned **primary** `native-control-site-v1` cells,
keyed by canonical section/source coordinate under the existing owner root.
They hold complete native contributions at that site, with stable
producer-kind/source/evidence plus occurrence IDs; not discovery-vector global
ordinals. Confidence/value changes still change authenticated payloads. IDs
are storage identity, **not** a guessed support/refcount or permission to retain
a merged must-result. Native complete before/after output still owns replacement.

`import_current` and the existing broader `prepare_update` share native boundary
production. The same collector/queue validates independent runtime-entry
lineage and its complete external fact/span read set once, then stores an
`accepted-control-boundary-v1` definition in the existing routine component.
Its binding includes original, engine, context, canonical member and existing
disk-owner binding. No allocator profile/native arena is persisted. Ordinary
capture authenticates that exact boundary and external primary identities,
consumes only the old owned sites, and rechecks the actual incoming instruction
with the existing decoder. Register/memory values stay unknown; this is modeled
entry phase, not a runtime witness or global pointee. Missing/unknown, changed
or omitted imports widen explicitly. External objects are freshly hashed without
parsing unrelated rows and remain in final publication authentication; a
same-size consumed-object corruption after preparation refuses publication.

The publisher initially still enumerated the new map to derive its old logical
fingerprint: **41→297 keys**. A normal-route red makes that expansion an executable
failure. The new native-site schema instead binds the existing authenticated
primary index root and header. Legacy groups keep their original expanded
identity. The owning admission/producer constructs the root, and the same
verifier checks it; no post-save index or refreshed old proof digest. The cold
full audit still authenticates all children. The migration control uses the
actual legacy encoder/native admission, confirms exact old/frozen readback,
requires explicit new admission for the new boundary, rejects the old logical
permission against it, and checks full object authentication plus fresh
save/reopen/inverse. The new format's cold reader rejects malformed producer
IDs, wrong site ownership and incomplete counts.

| Ownership/lifetime boundary | Actual replacement and limits |
| --- | --- |
| Full native output → primary facts/spans | Both full/admission and broader updates use the same site encoder, including data/runtime facts and65-instruction code→data→code output. Old ordinal records remain a migration/read compatibility input and unadmitted fallback, not the writer for new native-site records. |
| External phase proof | Native-produced accepted definition plus exact fact/span references. Ordinary guard checks current references, owner/input/engine and positive/negative state; final existing authentication covers consumed bytes. No hidden replay of the old graph. |
| Selected native buffers | Two4-fact/2-span inputs,768/48 packed bytes in total. Two owned instructions execute;3 candidates decode including the incoming call. No outside queue work or repeated prefix graph. Existing prefix presence storage is still60 bytes here; no cutoff tuning or general sparse-allocation claim. |
| Source output | Existing selected solver/canonical capture reproduces complete operands, expressions, uses and observations before retaining identical slots. Complete-empty region request output is required; global request occurrences stay unchanged. Nonempty/unknown request ownership still widens. |
| Site output → publisher | Complete site replacement writes6 rows/2,620 bytes at both sizes. It removes global ordinal surgery and the non-tail removal refusal: an earlier root can retract after a later different root has published, preserving that later root. Unknown/unowned extra site contributions refuse/widen. |
| Primary index / proof identity | Existing immutable index and one publisher; normalization at admission and sparse changed ancestors on save. New primary-root identity avoids full control-map serialization. Legacy identity semantics are preserved; proofs are rederived at explicit admission. |
| Retention / native ownership | Native queues, walks, arenas and callback output remain request-owned/freed on success/refusal. Raw input is borrowed. No retained native arena or complete revision/output copy was added. Native requests258 /1,572,668 bytes are flat; capacity/isolated peak/cache misses are not inferred from that number. |

Final normal-route matched instrumented samples (unrelated routines in the same
canonical owner; admission separate, **not** median/unprofiled latency verdicts):

| Cohort | Admission /save seconds | Materialized rows | Hash /parse bytes | Hash under lock | Index enumeration |
| --- | --- | --- | --- | --- | --- |
| Raw0 |3.83 /0.663|8|412,347 /172,930|220,932|6|
| Raw64 |20.55 /0.717|8|475,446 /203,526|261,383|6|
| Disk0 |4.15 /0.752|8|427,780 /183,309|230,828|6|
| Disk64 |24.41 /0.746|8|480,001 /209,272|265,840|6|

The original strict <=16-row assertion now passes with **8**, not zero, and the
four cases forbid whole-owner `document()`/legacy native reconciliation. Phase
imports hash14 external objects/9,940 bytes without materializing their rows.
Original page publication was93→797 rows/34,410→296,995 bytes. Initial new primary
storage is larger/more granular: facts35→291 cells/39,723→348,331 bytes, spans32→288
cells/3,617→32,801 bytes; full admission/export are explicit traversals. These
cold costs are not hidden initialization. Root normalization additionally removes
selected publication's full map scan, with no new format/geometry search.

**Remaining reds are explicit.** Total hash/parse/serialization and index-lookup
bytes still grow: global root-policy/type bindings and authenticated routing
work are not all localized by this cut. Full mutable native/media checks remain,
including the tool image under the lock. The250 ms/whole-work gates are not
qualified by these~0.7s observed CLI save/readback samples. Historical14-node
allocation tests still fail354 versus350 requests (3,792,386 versus3,777,920 bytes).
Canonical14-node live type withdrawal/rejoin, rename, annotation and exact inverse
pass in raw/disk, also with64 unrelated canonical owners, without whole-owner
hydration:448 requests/4,108,845 bytes remain their separate qualified bound.
Arbitrary control SCCs/calls/shared writes/request-producing roots and later
stale whole-control permissions still require the existing conservative broader
path. No primitive ID is offered as general provenance.

The broader65-instruction loss/rejoin, overlapping support, actual foreground
annotation/real namespace conflict, original mutation, consumed-object
corruption, stale/missing proof, independent reopen and exact inverse pass. All21
selected-contract cases are green on the completed representation via focused
runs. One final frozen native/vasm comparison is byte-exact for all canonical
components, linked placement and opaque media. The clean oracle now selects
multiset comparison by the **new primary schema**, checking every field and
duplicate; legacy ordinal input retains ordered comparison. One existing disk
adapter failed on discovery order only (all other source/definition fields
matched); its focused rerun passes. The actual emitter permutation and byte
oracle remain unchanged, not weakened.

Retired for admitted native sites: prefix payload scan on save, full-page
`deepcopy`/ordinal replacement/non-tail guard, and expanded logical control-map
fingerprinting. Retain old record decoding for frozen/migration inputs and the
full native collector for genuinely broader/unproved closure. Overall default/
cutover/retirement, exact total-metadata and allocation gates remain open.
Hardware-cache counters and isolated native/Python allocation peak remain
unavailable; the receipt retains whole-process/pool memory with that limitation.

Process accounting: one changed-native build,16.03s; no unchanged-native rebuild.
The initial new contract red took3.82s. A missing admission hook (proofs live in
staged groups, not the flat DTO) caused one5.88s refusal before repair. The
publication expansion red took5.58s. Focused guard runs, the early193.79s broader
subset (11pass/1ordering-adapter failure), its10.33s focused correction, final
151.71s paired/frozen run,114.95s broad/open-control run and125.89s final guards
are independently accounted in `validation/restore-native-control-sites-v1.json`.
An early byte proof completed before the remaining fingerprint scan was exposed;
it is superseded. Final frozen proof1.80s. No per-edit rebuild/verification,
integrated suite, private original, authority/default/main/target/Pandora change,
pilot or merge. The useful frozen checks and mutable safety remain in place.

Fresh caller review: `definition_routine_inputs._document_component_call_subject`
still reconstructs legacy layouts through `_group_identity`; it is **not** a
new-native-site portable subject provider. Keep that adapter for its real legacy
callers. The existing `source_symbol_program.install_program` barrier already
refuses active call/record/expression views before canonical admission, so those
inputs cannot silently acquire the new layout. A focused real derived v4 call
context confirms the earlier refusal and unchanged HEAD/document; the legacy
portable-subject positive also passes (2tests,1.67s). The first test expected a
later import refusal and failed at this earlier guard (1.18s); that was a test
expectation correction, not a product fix. **Keep this scope unqualified** until
one shared portable accepted-definition input provider and normal save/reopen/
inverse oracle replace the old reconstruction; do not lift the guard by
refreshing a digest or adding a shadow physical-layout table. No production
change was needed for this finding.

### Active call-context integration boundary (open; after d06575e0)

`tests/test_accepted_call_boundary.py` now reaches the actual normal raw and
canonical-disk type-edit refusal with an active v4 context. The strict expected
failure is paired with a positive setup/refusal control, so invalid metadata,
wrong disk context, or a non-instruction locator cannot count as the intended
red. A deterministically held semantic job permits normal browse and an unrelated
comment; fresh process reopen observes the comment and the unchanged contextual
field, and undo restores the exact prior revision. This is foreground safety
during an unsupported job, **not** successful semantic composition.

One shared `source_definition_records.AcceptedCallBoundary` supplies portable
semantic inputs to the existing native transfer and validates the same boundary
on full-document admission. It binds member/original/engine/context, accepted
producer instructions, consumer extent, nominal roots, optional checked entry
cells and the existing four call-policy families. Missing inputs remain unknown.
There are no physical component descriptors, generated source, native arena or
new persisted proof in this input value. The existing v4 subject is still checked
unchanged; the provider's reproducible input hash is **not** publication authority.

The actual call producer previously serialized only custom structs. It now
receives the accepted function summaries too, through the same native policy
parser/solver. The intermediate-call control proves an explicit identity result
preserves the nominal A0 input, clobbering retracts it, and an absent/unknown call
requires wider analysis. Same-size wrong bytes, changed engine/owner, omitted
producer head and existing stale negative dependencies retain refusal. No native
source or engine rebuild was needed. The duplicated contiguous-boundary validator
and types-only preparation at this caller are replaced; legacy proof readers
remain necessary and have not been relabelled as current primary-record proofs.

The five-row 0/64 raw/disk preparation sample **fails bounded work**. Authenticated
object bytes grow about0.78→4.40MB and index lookups1138→5988; raw native requests
51/613449bytes→67/776709bytes, disk51/613449→66/743933. The portable input copies
whole policy families: seeded entries5→69. Instrumented preparation is about
0.22→0.72s raw and0.23→0.70s disk, while the native call itself is~2–3ms. Admission
is2.83→17.77s raw and4.27→19.82s disk. These are preparation observations, not normal
successful-save or250ms qualifications. Tool authentication is separately counted
(eight validations/~116MB in these instrumented requests), not excluded.

Ownership/lifetime: the input owns one synchronous portable deep copy and its
temporary serialized hash input; `_native_call` owns instruction/register arrays,
a full raw FFI buffer, temporary policy JSON and returned JSON. All native output
buffers are freed in `finally`; no input/result survives as a native cache. Counts
above are native allocator requests, not Python allocations, live capacity, peak
or hardware-cache measurements. Those latter measurements remain unavailable in
this focused witness. Site-granular accepted storage does not make the call
preflight local: `_call_units`→`_control_preflight` still enumerates complete label,
fact, seed and summary families. Do not enable this as a bounded lane.

Concrete remaining publication blocker: `source_routine_inputs` still owns
baseline/current instruction copies and expression-view restoration state.
`source_symbol_program.install_program`, `definition_type_scopes.capture/save`
and normal `restoration_current_semantics._save_impl` intentionally reject that
competing ownership. A real consumer containing a BSR independently proves that
the legacy routine projection cannot publish outside-reader outputs even when
the new call input is established. The next coherent replacement must install
the call request as an accepted region boundary, rederive its effective inputs
and dependent readers through `AcceptedRegionInput`, and atomically replace the
complete region/source/summary contribution bundle. It must certify the call
preflight read set including negative control/alias lookups; neither a v5 digest
nor conversion of legacy page identities supplies that missing contract.

Retirement gates: remove legacy `base_units/current_units`, expression-view
restoration and `_document_component_call_subject` reconstruction only when that
normal raw/disk lifecycle, actual retraction, stale caller conflict, clean oracle
and coupled inverse pass. The new lifecycle remains red; root/type/rename
integration and outside-reader publication are not claimed. No final byte/media
oracle is spent on this refused partial path; the previous frozen byte proof
stands for its previous scope. No integrated qualification, private media,
default/authority/target/Pandora change, pilot or merge.

### Ordinary accepted call-context publication (after 4ee68276)

The pinned lifecycle red is now green for readonly register-context regions in
normal raw and canonical disk sessions. The existing reducer rederives the call
boundary and uses `AcceptedRegionInput` in the ordinary capture/publisher. A
change to the intervening gate withdraws the callee's actual named field; a
change to the callee's declared register effect withdraws the outside caller's
field. Restoring either rejoins it. Fresh full semantic/source and fact/request
multiset comparisons, withdrawn-state process restart, overlapping conflict,
concurrent annotation, canonical rename, root edit and coupled exact inverses
pass at 0/64 unrelated routines. This is not cross-canonical-owner propagation.

A stronger test exposed a real native error: a complete provided root cleared
A0 to unknown, then instruction transfer reapplied the global seed and emitted
the stale field. `typed_flow_instruction_input` now lets the complete provider
own root entry state; ordinary full analysis and interior assertions retain
their semantics. The direct unknown-root test failed on the old engine and
passes on engine `2ebe950eb657459348e4a87e4a9b35622418612d6cba47d33c71f5741832687e`.
A separate missing-baseline-import control refuses rather than drops an
unrepresented source dependency.

Retired for this proven class: legacy baseline/current instruction copies,
expression-view restoration ownership, and the partial identifier contract are
removed by the same checked component transaction when canonical source takes
over. The v4 reader is migration-only; its writer cannot edit the new accepted
region definition. Semantic-only reconciliation no longer requests the native
control capture callback alongside already fixed contributions; actual control
changes still capture the complete fact/request bundle. No second writer or
renderer was added. Names-only selected rename deliberately widens for active
contexts until its complete name-bearing output certificate can be replaced.
Observed entry cells, mixed/overlapping or upstream contexts, noncanonical
runtime aliases, writes, missing entry imports and uncertain storage/call closure
remain refused. No unknown memory effect becomes an empty effect.

[Focused receipt](validation/restore-accepted-context-publication-v1.json):
90 passed /4 deselected in186.53s on the changed engine, including the frozen
independent native/vasm disk oracle; final strengthened eight lifecycle cases
passed in139.91s. The last fail-closed import guard additionally passed its
three-case control in16.55s. The frozen receipt binds its exact frozen revision,
not arbitrary later revisions. Main, overlay, data owner, linked placement and
opaque bytes compare exactly. The stronger final proof supersedes two earlier
24-byte/old-engine proofs spent during this slice; no per-edit rebuild ran.

**Work and latency stay red.** Final instrumented 0/64 raw durable completion is
1.75→7.60s, current usable readback1.91→7.73s; disk1.67→6.74s and1.81→6.89s.
Foreground acknowledgement is0.15–0.17s, not durable/current evidence. Complete
accepted instructions grow9→137 and materialized rows45→621. The concrete next
interface is selected call/entry imports and negative dependencies from accepted
region rows: `definition_type_scopes.capture` currently rejects active contexts
and the pointer-bearing namespace. Consequently normal preparation still uses
`current.document()`/`symbols.resolved`, full typed/source capture and canonical
projection. `_context_subject` and the four policy-family copies remain explicit
owner-wide work. Replacing these requires a complete imported source/unknown
storage boundary, not dropping freshness checks or adding a context save lane.

Native requests/copy rows/serialized wire and borrowed FFI capacity are recorded;
Python allocator totals, actual native live/high-water and hardware-cache data
were not established. Both unchanged historical14-node allocation controls still
fail354 versus350 requests. An additional legacy routine-suite run stopped after
12 passes at its private `_loaded` facade identity assertion; `_successor` is
unchanged from the base and shared resources intentionally do not copy a facade's
whole inventory. Classify that assertion as stale, leave the test untouched and
remaining cases unexecuted; do not claim full compatibility. One changed-native
build, focused feedback and no integrated rerun. Mutable authentication, full
replacement, default/private-media/pilot and all other existing red gates remain.

### Selected accepted-entry consumption (after 0c363fd8)

This cut removes whole-owner preparation for the **canonical scalar field
spelling** operation after accepted-entry admission. It does not qualify a
changed callee effect, pointer layout, alias/storage meaning, or general call
closure as bounded. The existing normal type reducer, `AcceptedRegionInput`
and atomic publisher are shared by ordinary and active-entry routines. The
normal selected type-save loop no longer rebases and copies instructions/raw
bytes through `window`; that helper remains for admission/compatibility only.
Existing concurrency instrumentation now gates the real shared region solve,
with its assertions unchanged, rather than the retired normal adapter.

The boundary is stored in existing routine/type components. It imports the
accepted entry's type-only roles, complete-empty readonly contribution and
exact source-context definition. Full control/call dependency identities and
negative entry/type relationships remain checked. Missing or changed imports,
unknown writes and unclosed storage queries widen/refuse. No concrete pointee,
alias lifetime or empty call-memory effect is inferred. A field spelling does
not change pointer meaning: the callee is re-evaluated locally, and its outside
reader follows the same canonical nominal definition/use IDs. Both actual
rendered operands change; unchanged semantic instruction evidence and all
admitted proof objects remain exact. Meaning-changing edits retain broad work.

The v2 context certificate binds native canonical identities/reference
multiplicity rather than a duplicate field spelling. Native alphabetical symbol
order is normalized by identity before hashing; a rename across SIZEOF's order
is a real control. v1 retains its original name-sensitive verification reader
and requires fresh ordinary adoption, not relabelling its digest. No input or
output data/asset bytes are added to checkpoints. The named region result now
uses the existing native nominal-declaration producer as well as its expression
producer; missing declarations previously made canonical publication refuse.
There is no second solver, source scanner, writer or persistent cache.

Ownership/layout ledger: accepted source cells and policy/type definitions stay
owned by the immutable component root. The native handoff borrows selected named
instruction DTOs, an exact entry proof and selected scalar type rows. Preparation
still reads the whole policy keys identified by the separate red gate below. One
synchronous region call owns FFI arrays, policy JSON and native before/after
state/scratch; `finally` frees returned native text. Canonical before/after
capture owns two affected-set arrays, then only the one definition/type delta is
published. Existing ancestor indexes, namespace absence and final byte/HEAD
checks remain. No native arena survives the request. Counts distinguish
allocator requests, arena ownership, live/capacity, copied and serialized bytes;
none is asserted to be process peak or hardware-cache evidence.

The initial four normal raw/disk 0/64 checks passed in44.95s, with document and
whole-symbol resolution made executable failures. Each selected solve used
3 instructions/6 visits,159 allocation requests/1,064,062 requested bytes,
202,272 node-state capacity/36,384 live bytes,291,072 logical copy bytes and
1,888 policy wire bytes. Uninstrumented CLI request-to-durable observations were
0.38–0.49s and two-view usable readback0.61–0.72s; these are single observations,
not a250ms or repeated-median qualification. Instrumented final observations and
the frozen oracle are recorded separately in the receipt.

**The requested complete work gate remains red.** A separate expected-red
normal test (only an actual family-read refusal receives that classification) forbids whole policy-family materialization, independently of the
now-working selected source path. Existing canonical policy-key binding still
reads/hashes the complete custom-struct and register-seed values; callable
preflight reads the complete function-summary value. Those representations and
full-key header hashes cannot yet supply selected positive/negative call/entry
inputs without reading the family. The logical boundary must move with those
primary definitions and header binding; an additional lookup cache or skipping
validation would not close it. Index/metadata total work, cold/admission,
250ms, mutable tool authentication and broader call-effect saves stay separately
red. The two historical allocation assertions remain unchanged and now observe
360 versus350 requests (previously354); the extra six requests produce the newly
complete nominal declarations. No threshold was raised.

Focused controls include fresh readback and exact undo, held old proof identity,
wrong/missing inputs, source/semantic oracle comparison, concurrent annotation
without discard/retry and a real changed-caller conflict. The existing upstream
and outside-reader withdrawal/rejoin and genuinely broader root edit remain
controls, not bounded-coverage credit. The stale legacy `_loaded` facade
assertion from the prior checkpoint stays separately classified; it was not
silently repaired or claimed as compatibility coverage. No integrated run,
private media, F.O.F.T., default/authority/target/Pandora change or merge.

Final [receipt](validation/restore-selected-entry-consumption-v1.json):22 passed,
4 explicitly expected-red policy cases,4 preparation-only cases deselected,
281.33s;16 ordinary type-scope tests passed in41.93s. The final missing-entry and
actual-family-read controls passed3/expected-red2 in34.88s; a missing entry leaves
HEAD unchanged and refuses both the selected permission and the incomplete
ordinary ownership. A subsequent resource-assertion check passed in9.33s.
The selected raw worker authenticates333,130→489,607 object bytes, parses
150,378→240,118 bytes and visits6,536→11,994 index nodes at 0/64. These are real
remaining growth, not bounded-work credit. Its complete native worker allocation
count is213 at both sizes;159 belongs to the region call alone. Instrumented
raw durable/usable clocks are0.624/0.855→0.770/1.081s; disk0.709/1.004→0.647/0.913s.
Mutable native authentication remains14,501,872 bytes under lock; disk additionally
reads/hashes1,802,240 original media bytes there. No250ms claim is made.

One selected frozen state was independently native/vasm/media exact (receipt
`ff4c20e6756d98e7796c9262954b3046302d7d91a9a95a662ff3c8e4b7da9ebb`,
engine`128ec6deb6f47faec2b56b50a2d18ab80fe4c4aeab7106a06d76f5eb8e93bec6`).
The certificate retains its exact revision; later fail-closed Python absence
checks do not turn it into a receipt for another revision or rerun the byte
oracle. One changed-native build, no unchanged rebuild, no integrated run.
Process/fixture repair costs are itemized in the same receipt. The remaining
primary-family and total-index work are blockers, not deferred acceptance wins.
The final four-cohort policy control prepares its browse evidence before gating
the actual `interpret` request; all four refuse the full function-summary read
(34.37s). Unexpected fixture failures are not classified as expected red. The
frozen verification's separate request wall time was not retained by the case;
that observer is corrected for future runs without repeating a byte proof just
for a stopwatch. No current gate is closed by that instrumentation change.

### Primary policy/entry authority (after 241d83fd)

The unchanged four `test_selected_context_no_whole_policy_family_materialization`
raw/disk 0/64 controls now pass. The prior pinned result was four actual
family-read refusals. This closes that gate, **not call-effect boundedness or
the total metadata/allocation/latency gates**. The selected region remains the
previous three-instruction readonly contribution; no new leaf eligibility was
introduced. Real upstream/outside-reader effect withdrawal/rejoin remains a
separate broad correctness control.

`definition_policy_records.py` replaces whole-family primary values for types,
register inputs, callable definitions and code entries with versioned keyed
records in the existing authenticated owner/chunk index. Type name, section +
entry + register, and callable ID are definition identities. Section/target,
reverse-type and catalog-ID routes reference that same row object in the same
root; consuming a route checks it against its primary row. Code-entry rank
preserves occurrence multiplicity; cold projections preserve native priority
and nominal type ordinals. There is no second policy authority, order array,
native cache or extra admission option. Existing admission creates this encoding;
the existing metadata migration command converts saved definitions once.

The source-program header binds these primary roots, rather than duplicated
full-family value hashes. Full/native/export DTOs are checked cold projections,
not saved writable policy copies. Scoped entry certificates bind actual native
call lookups, selected register/root ranges, type geometry and transitive type
dependencies, including absent entries. Spelling is separate from type geometry;
the source/namespace guard still binds actual spelling and absence. Native
`complete_for_retraction:false` is not promoted to call-effect completeness.
Unknown/unrepresented lookups widen. Other control, byte and ownership guards
remain conservative. Generic callable import resolution, region call/seed
replacement, scalar reconciliation and anchored references use the shared
reader; old full projections remain for genuine broad/native consumers.

Normal selected scalar/register writers no longer reconstruct legacy ordered
families. Pre-keyed inputs require explicit admission or the existing broad
producer. Legacy inline/indexed readers remain only for reopen/migration, with
full historical traversal and exact binding checks; they are not bounded-work
credit. Migration preserves the old semantic certificates byte-for-byte. They
remain stale when their old dependencies differ, rather than being resealed.
Legacy readers retire only after saved-project migration/cutover qualification.

Ownership: an operation borrows immutable selected row/index objects, supplies
selected policy lists to the existing reducer/solver, and publishes changed rows
and ancestor roots through the one component publisher. Aliases add routing
metadata but share payload objects. The representative admitted owner has three
type objects (1,186 bytes), four register objects (608 bytes), two callable
objects (3,744 bytes); their 4/12/4 routes are an introduced cost. Native arrays,
allocator capacities and lifetimes are unchanged. Export must use fresh reads,
not the interactive facade's borrowed payloads: a new same-size corrupted-row
test first reproduced a missed refusal, then passed after fixing that boundary.
No hardware-cache or process-peak improvement is claimed.

The focused receipt records 22 shared-reader/type checks, ten selected-region/
family/concurrency checks, two independent-callable composition checks, four
legacy/migration/interruption checks, and final dependency/corruption checks.
Two historical allocation controls still fail at **360 versus 350** after their
source/clean/reopen/undo assertions pass; their ceiling is unchanged. Six of
the requests previously added by complete nominal declaration production remain
necessary output work; this Python representation change adds no native solver
allocations. The existing actual effect lifecycle raw/disk 0/64 controls passed
separately, including removal/rejoin, changed caller conflict and broader root
work. No full compatibility/integrated qualification is claimed.

The final instrumented selected worker still grows at raw 0/64:
401,362→563,775 authenticated object bytes, 200,064→300,487 parsed JSON bytes,
9,340→14,461 index lookups. This is **more absolute metadata work than the prior
receipt**, despite removing full-family materialization and enabling precise
independent-callable composition. Dependency and namespace/control verification
remain repeated; index ancestry and surviving global control identities are not
bounded by this cut. Single instrumented CLI durable/usable observations were
0.68/1.01→1.20/1.61 seconds raw and 0.93/1.29→0.76/1.09 disk. Parallel focused
checks ran during those observations; these are neither matched medians nor a
250ms qualification. Explicit encoding migration was about 0.18s raw /0.27s disk
in one earlier observation, without discovery or proof resealing. Initial active
context adoption remains broad and scales with unrelated source.

One changed synthetic disk revision was independently native/vasm/media exact;
the receipt pins its exact frozen revision, not subsequent HEAD. Later fresh-read
and legacy-reader fixes do not alter that revision's source or native engine.
There was no native rebuild, unchanged-byte proof loop, integrated run, new
authority/default, private media, target/Pandora change, pilot or merge.
Details, introduced costs, timings and iteration overhead:
[primary policy receipt](validation/restore-primary-policy-authority-v1.json).

### Changed call effects: owned region work (after 0ffaa295)

**The original active-context work gate remains red.** The new normal-entry
`test_normal_effect_withdrawal_rejoin_uses_affected_regions` preserves four
raw/disk 0/64 failures *after* actual upstream/downstream withdrawal, rejoin,
clean semantic comparison, fresh reopen and exact inverse pass. Each effect
materializes two owner documents. Raw materialized rows grow45→621, authenticated
object bytes803KB→2.84MB and native allocator requests830→2,780 on the first
withdrawal. `_save_impl` constructs the baseline; generic source validation
constructs it again (`source_symbol_program._overlay`). The full source capture,
`project_contexts`, v2 global control/label subject and scope capture remain
whole-owner work. These are not credited as bounded or silently excluded.

The decisive boundary is now executable. That fixture's declared memory/escape
effect is unknown, and active admission owns the callee but not a complete caller
source contribution. The native region solver refuses the unknown call effect.
A separate native control with **explicit complete** candidate effects solves
the real five-node caller, but still refuses publication because its expression
reservations were never admitted. Zero coordinates omitted by native sparse
records are now handled by the existing ownership/reservation consumers; they
do not grant missing ownership. The control leaves HEAD unchanged. No declared
unknown is converted to an empty effect, no runtime/global pointer is invented.

One coherent supported cut is implemented in the existing declared-call/storage
cone, not a context-specific command: `test_normal_call_result_withdrawal_rejoins_owned_storage_cone`
uses real ordinary raw/disk operations at 0/64 unrelated routines. A complete
register kill withdraws both the caller's and outside reader's field operand;
an authored same-register ABI `identity_input` result rejoins them; removing
that result retracts them again. Each state matches the clean full native oracle
and survives reopen/exact undo. This extends semantic coverage beyond the former
kill/preserve-only guard, without changing the solver or emitter.

`accepted-region-source-storage-v3` holds region coordinates, canonical owner,
stable keyed policy selectors and authenticated positive/**absent** read sets.
It replaces persisted copies of type, register and callable families in writer,
reader and control recipes. `region_definition` produces that contract at
admission; `region_input` consumes the same definitions for call edits, register
input edits and outside readers. Guards validate the read set without rebuilding
policy DTOs. Direct callable entries **inside** the region are negative lookup
dependencies as well as actual call targets. Absent/null/empty definitions bind
their exact representation; they are not a call-effect no-op.

The existing solver replaces the **whole** certified region contribution,
preserving unknown versus absent cell states; the existing join combines all
retained producers. A changed joined summary recomputes its admitted readers.
Source bodies, expressions, references and converged model rows publish through
the one component publisher. A changed destination set widens: an old reader
list cannot certify a new cell. Memory/escape effects, cross-register aliases,
unresolved calls and unclosed queries keep the broad path. Actual disjoint
foreground saves compose with no discarded/retried job; overlapping input saves
conflict. A foreign-reader control revealed a stale guard-disable assertion:
the unchanged shared input constructor also refuses a foreign owner. The test
now requires that defense in depth, while retaining the project-binding false
scope control and normal guarded fallback.

The full producer now uses the same scope capture/admission for ordinary and
canonical current owners. Fresh broad output is bound once to the primary
roots, with source-site reservations, so a legacy fallback does not force the
next ordinary edit broad again. The duplicate normal pre-projection refresh and
its helper are removed; its preimage/withdrawal test exercises common capture.
Legacy v1/v2 records remain readable but cannot be silently promoted to v3.
An incoming-type safety test now checks the freshly withdrawn owner and real
incoming relationship, rather than demanding the obsolete stale-proof message.
These test repairs retain actual source, inverse and refusal assertions.

Ownership/layout ledger: operation-owned small DTO dictionaries borrow immutable
selected row objects; reducers replace candidate keys without copying the whole
before policy. One contiguous FFI instruction/register/import array per affected
region lives through its synchronous solve. C owns its graph/states, two-phase
lookups and serialization scratch; returned native text is freed before atomic
publication. Python retains only the portable result and consumed/write set
until commit. No native arena or policy copy is persisted. The selected result
sample has14 nodes/60 visits,371 state-copy calls/2,286,464 logical copied bytes
(12,507,152 maximum-state copy capacity),943,936 node-state capacity/174,688 live
bytes,67,904 borrowed FFI bytes,9,275 policy wire bytes and15,122 output JSON bytes.
These are sums/request counters, **not measured process peak or cache misses**.
No per-cell heap cache or second graph/store was added; no cache-locality win is
claimed without hardware measurements.

Same existing kill operation: retained v2 evidence copied about68KB of definition
JSON; v3 copies56KB. Native work is unchanged at360 requests/3,803,076 requested
bytes. New key/absence proofs cost more index work: raw0 authenticated object
bytes448KB→459KB and lookups4,351→8,461 (retained baseline; not matched latency).
At0/64, current raw withdraw hash bytes459KB→484KB and parsed bytes308KB→324KB;
definition-copy bytes56,170→56,177. Source rows and native inputs remain14;
**total metadata/strict byte-work is still red**, including index ancestry and
global control-root validation. The unrelated-storage control also preserves
14 nodes, source/oracle/undo equality and the same allocation failure.

Measured foreground dispatch was0.126–0.199s, durable completion0.558–0.952s,
usable current readback0.844–1.240s across the four instrumented cohorts. These
are individual observations, not medians or a250ms qualification. The semantic
job holds the writer lock for publication/read-set/HEAD checks, not propagation;
one raw sample held it87ms with75µs wait. Full mutable native authentication
still reads14,501,872 bytes under lock; disk also authenticates1,802,240 media
bytes. No authority check was weakened. The350-allocation and3,800,000-byte
ceilings remain unchanged and red (360 and3,802,154 in the register control).

One frozen **result-rejoin** synthetic disk revision was independently assembled
and media-exact in0.439s, receipt
`8fdc09829dcb0aed728d199125bc51894a4d296df3176689b22104c40c6bcead`.
Later full-admission/consumer fixes do not change that frozen state or engine.
No repeated media proof, native rebuild, integrated matrix, private media, pilot,
default/authority/target/Pandora change or merge. The next active-context cut is
complete caller/source-site ownership plus region-bound context imports/subjects
shared by full and selected producers; opaque effects still require sound wider
closure. Allocation, total-work and latency remain separate open gates.
Focused results and process costs:
[effect-region receipt](validation/restore-effect-region-work-v1.json).

## Shared active-entry/source-site ownership (after 95707202)

[Focused receipt, exact engine, operation counters and process costs](validation/restore-active-source-ownership-v1.json).
This closes a shared ownership/import seam, **not the active-effect bounded-save
or replacement gate**. No new command, authority, writer, cache or instruction
special case was added.

Full admission and complete rederivation now reserve every accepted instruction
source site, including offset zero and complete-empty expression slots. Actual
instruction extent is authenticated with each cell. Raw tails and other producer
kinds acquire no ownership. The old observed-kind-11 heuristic, quadratic empty
insertion and rereading newly written cells are removed. Selected region capture
uses these same cells. It preserves accepted physical target expressions through
both native phases and recomputes nominal expressions; before expressions,
instruction definitions and reference occurrences must agree exactly. An omitted
physical call expression, missing cell, mixed/unknown import or changed extent
refuses. No rendered spelling is scanned or substituted.

`AcceptedCallBoundary` now consumes one versioned owner/entry definition through
both full and selected readers. Its selected policy keys include negative
lookups, stable caller/call-site/callee coordinates and canonical disk ownership.
The current reader requires the definition actually stored in this revision,
checks native lookup coverage and uses the existing canonical slot resolver.
Omitted/replaced definitions and same-address wrong owners refuse. Admission
still derives inputs with the existing transfer; no unknown effect becomes an
empty contribution. Older input views remain read/migration inputs, not new
regional publication permission.

Two integration mistakes were caught and fixed rather than bypassed. Normal
selected field save still expected page buckets and global expression ordinals;
it now uses the same site ownership and stable row IDs, including exact use and
empty-slot publication read sets. That obsolete normal adapter is removed.
Export omitted native lookup records needed by this accepted input contract;
the existing indexed reader now supplies only the required selected lookup
contributions to its isolated snapshot, freshly parsed there. Missing reports
or the final call lookup still refuse; unrelated optional reports are not added
to emitter inputs. A separate sparse-zero consumer failed, then passed after
source-coordinate zero stopped being treated as absent.

| Measured layer | Before | Current / qualification |
| --- | --- | --- |
| Three-row entry input, 0 / 64 unrelated routines | 49 / 53 native allocation requests; 466,630 / 499,462 requested bytes | 51 / 51 requests; 470,914 / 470,914 bytes, raw and disk. New absolute no-regression controls remain **red**, without raising either ceiling. |
| Original input handoff | Python whole-byte buffer plus native section copy; dense lookup | Same synchronous byte lease and selected lookup as regions; zero original copies. Full original/tool authentication remains. |
| Current input FFI | Named reconstruction unavailable on canonical bodies | One borrowed 14,448-byte instruction array plus selected symbol/use arrays. One affected-input deepcopy; no complete policy-family borrow. |
| Admission metadata | Typed-hit sites only | 9 / 137 complete sites, 2,314 / 35,972 serialized descriptor bytes. This owner-wide admission/rederive cost is explicit; it is not ordinary bounded work. |
| Active effect withdrawal/rejoin | Whole-owner preparation | Still two documents per save; actual raw/disk 0/64 work and latency controls remain **red**. |

The native arenas are measured owned block capacities, not used-state bytes or
process peak: object 16,488; decode 12,680; lookup 42,376; graph 163,400 bytes at
both entry-input sizes. Native allocation requests include resolver/solve/output;
Python object counts and total live/peak, and hardware cache misses were not
measured. The flat scoped input is not a claim of globally efficient saves.
Mutable native authentication still reads 14,502,384 bytes under the publication
lock, with 1,802,240 media bytes additionally on disk. No check was relaxed.

Final focused controls: source-site/use guards, simultaneous annotation and real
caller conflict, raw/disk restart/inverse and sparse-zero cases pass; the same
run retains its 51-versus-49 allocation red. Existing caller/storage/outside-reader
add/retract/rejoin, unknown memory/escape and same-address overlay controls pass
(5), while the unchanged broader 350-allocation control remains red at 360.
The 0/64 ordinary lifecycle/oracle run preserves its four whole-owner work reds;
its selected-field regression was repaired and checked separately, not erased
from the receipt. Other metadata, copy/allocation, 250 ms, cold/default/disk,
retained-operation and integrated gates are not requalified here.

One frozen synthetic disk revision `7004dfee8b893801d2a438851e755eabad4ca953d460b5cec313784a8f3d5bd3`
was independently assembled by native and vasm, including linked placement,
overlay, data owner and untouched media: exact receipt
`12bf2af5a2e2d1337f8647f878754551cafa96bf2002e8f294ce890e77ca1ecd`,
0.570 s, engine `1b9d150560e227f53a1414ab00947e8aa0663deea88ad34ca48ec2247e0fecb5`.
The later stronger publication read sets do not change that frozen output.
The first attempted oracle refused at input validation and did not assemble;
it is recorded as a repaired integration failure, not another successful proof.

**Remaining shared boundary:** `capture_entry_inputs` owns the readonly callee
source/name interpretation but does not admit the complete caller plus its
entry-reader contribution recipe. `save` still refuses that overlapping
`source_routine_inputs` ownership; `_context_subject` still hashes all owner
control/label bodies and `_context_output` still captures the owner namespace. The next cut must replace this with one certified
region-bound entry import/subject and atomically retract/rejoin the caller and
all affected entry-reader outputs using the existing publisher. It must retain
unknown memory/escape widening. Do not fix this by refreshing a digest, removing
the refusal, or certifying a native candidate as a saved result. Legacy
full-family call preparation stays only for callers whose migration/retirement
parity is not yet proved; it has not acquired a second normal authoring route.

Two necessary native translation-unit rebuilds took about 8.8 and 9.0 s. Focused
iteration and adapter repairs are separated from the one 342 s lifecycle/work
cohort in the receipt; that cohort was not rerun for each fix. No full integrated
or compatibility rerun, private media, pilot, default/authority/main/target change,
Pandora change or merge occurred.

## Active-effect closure prerequisite (after fc6c1f23)

[Test-only executable blocker receipt](validation/restore-active-effect-closure-blocker-v1.json).
**No implementation or performance gate closed in this checkpoint.** Production
code and engine are unchanged. The original four raw/disk 0/64 work assertions
and every ceiling remain red. They now pin the real imported effects before
running the actual saves; the fixture is not strengthened to make closure true.

The causal distinction is executable:

- Call site 4 targets 28 with explicit empty memory/escape effects. Call site 8
  targets 18 with valid but **unknown memory and unknown escape effects**.
  Native lookup records agree; their `complete_for_retraction=false` is not
  upgraded into permission.
- The contextual callee [18,28) has a complete readonly source/storage
  contribution and passes canonical expression/reference comparison. This is
  not a callable ABI effect certificate. Its declared unknown effects remain
  unchanged before and after every ordinary withdrawal/rejoin.
- With the actual accepted policy, complete source sites and the same solver,
  caller [0,18) refuses independently of `_context_subject` or `_context_output`.
  The ordinary writer first reports `call target not admitted` for gate edits
  or `complete caller/import ownership not admitted` for consumer edits. Adding
  those records alone would encounter the independent native refusal.
- All 16 normal effect saves still agree with the clean full oracle; fresh
  reopen and exact inverse run before the four unchanged whole-owner failures.
  The four disjoint-foreground/real-conflict/refusal controls pass. This is
  **4 failed work gates / 4 passed controls in 161.66 s**, not acceptance green.

The native boundary is concrete. At `m68k_analysis_render_lookup.c`'s call
transfer, an unknown/invalid memory or escape partition forgets memory cells
and sets `M68kRegionStorage.unknown_effect`. Alias, hardware and implicit-stack
writes can set the same bit. `m68k_analysis_render_lookup_solve_routine` then
refuses before returning a region bundle. `M68kRegionStorage` retains cells and
that one bit; its join ORs the bit. `M68kRoutineInputs` has entry, exit and storage
channels, but no complete imported effect-domain/reader-closure contract.
`AcceptedRegionResult` and `OwnedOutputReplacement.region` correctly refuse an
incomplete contribution. Equating two flags, ignoring the refusal, or inferring
an empty callable partition from the readonly contextual body would be unsound.
Configured unknown contracts must not silently be replaced with inferred ones.

The smallest coherent redesign is therefore in the **shared native region
import/export boundary**, not another subject-hash format or index cache. Full
and selected producers need the same owner/region-qualified effect contribution:
explicit absent/known/unknown domains, modeled input dependencies (including
misses, pointer origins and aliases), and complete source-site outputs. Unknown
must retain its domain and invalidation meaning, not become an empty cell set;
write/kill order must remain representable. A complete reader/escape closure
must either be proved, conservatively widened, or refused. The present optional
memory-access observation is explicitly only a site, not that complete read set.
An equality claim for opaque effects needs actual modeled-input/output proof.

Only after that boundary exists can the existing publisher atomically replace
caller and entry-reader contributions and use their certified control, namespace
and policy inputs for local context subjects/output proofs. Keep the decoder,
transfer, solver, canonical source records and atomic publisher. Do not build a
second analyzer or policy store. Versioned admission must derive the new records
from actual native output; changing old proof digests is not migration. Retire
the full-owner context helpers/reconstruction for a class only when the same
normal lifecycle, retraction/rejoin, clean oracle, conflict and inverse tests
qualify it. Unresolved escape/memory cases retain explicit wider analysis.

Measured worker costs confirm the open gate: raw 0/64 materializes 45/621 rows,
issues 832/2,772 instrumented C allocation requests (6,100,552/26,906,752 requested
bytes on the first withdrawal), and hashes 874,325/3,118,535 object bytes in the
semantic job. The corresponding disk requests are 832/2,769. These are existing
worker-thread counters, not Python allocation counts or live/peak capacity.
The matched raw timing supplement separates foreground acceptance, durable
completion and both current views; all remain above their budgets. No speedup
is claimed. Metadata, mutable authentication, native allocation and latency
reds remain independent of the closure finding.

One unnecessary allocation-probe follow-up took 73.63 s: it sampled the
coordinator thread even though counters are thread-local. Those zero readings
are discarded. The existing harness already measured the real worker. The new
small observer guard rejects missing, unqualified, enabled-but-zero and duplicate
job data; it passes, and validates all 24 captured saves without another fixture
rerun. The initial discriminating witness took 17.25 s; a throwaway probe 4.90 s.
There was no native build, integrated run or additional media run. The fc6c1f23
independent frozen-byte receipt remains applicable to unchanged production code
and engine. No source authority, default, main/target, private media, pilot,
Pandora or merge change occurred.

### Native region effect contract: implemented; active-context work still red

`restore-native-region-effects-v1.json` pins the implementation after 8511fced.
Ordinary full and selected transfer now construct/export the same modeled
call-memory operation. Unknown memory and escape remain separate unknown
partitions, with canonical-cell kills; they never become empty effects or a
runtime purity claim. Changed domains invalidate memory/escape readers even
when the combined barrier happens to match. Missing calls, generated/nonempty
unclosed effects, alias/partial/hardware/stack writes remain wider. Exact known
cell destinations still use the existing native cell join, including unknown
stored values. The ordinary transfer executes writes/kills in CFG order; the
sorted effect records are definitions, not a replay program.

Ownership/layout ledger:

- Original bytes, selected instruction records and keyed policy inputs remain
  authenticated by the existing owner/revision lease and borrowed synchronously.
- A 24-byte scalar effect row identifies section/site/domain/actual operand and
  target/width. One contiguous arena vector per phase lives until the paired
  native result is serialized; no per-row allocation or retained native pointer.
  The two-row example uses 48 bytes, reserves 96, and actually owns 4,200 arena
  bytes **per phase**. Capacity is not used bytes or process peak.
- Portable current definitions retain only semantic rows in the existing
  `region_storage` contribution (644 bytes in the normal writer example).
  No separate store/index/cache or new writer exists. The existing publisher
  authenticates its imported before-record and atomically publishes after-record,
  caller source and outside-reader replacement. Missing/changed imports widen.
  Old records need checked native admission; proof digests are not refreshed.
- Native JSON/FFI and Python result lifetimes end at the existing request/commit
  boundaries. Allocation requests, arena ownership and serialization are measured;
  Python/libc allocation totals, whole-process peak and hardware cache behavior
  are not established here. There is no locality or speedup claim.

The final engine `7435e08041e2878726d027903ce9067d530dc349248f8987bde29e0f4108899c`
passes 20 focused controls (65.42 s): domain absence/unknown/change, real modeled
write/kill order against clean source, aliases, atomic normal raw/disk caller and
reader withdrawal into an unknown cell state, omitted accepted effects, fresh
reopen/exact inverse, concurrent note composition, true conflict, active-context
safe broader work, and wrong bytes/engine. One frozen independent native+vasm
oracle passed for Main/overlay/palette and all synthetic media/opaque bytes
(0.560 s). The new worker witness measures 394 C requests / 3,845,936 requested
bytes; durable raw/disk samples are 0.937/1.153 s, not a 250 ms qualification.

**Still open:** the unchanged four active-context 0/64 work assertions all fail
after clean semantic/reopen/inverse checks: two whole-owner documents per save.
That batch is separately pinned to intermediate engine `749d4436…`, not relabeled
as final-engine timing. Native paired opaque equality is not publication
permission. `AcceptedRegionResult`, `_closed_call_contract`, and the complete
cell join still refuse unclosed effects. A sound active save additionally needs
region-bound caller/entry-reader contributions and context input/output proofs;
current `_context_subject`/`_context_output` still bind whole-owner state. This
is an open implementation boundary, **not** a claim of semantic impossibility.
The current complete-cell recipes cannot encode the opaque domain as empty.
Actual changed/unbounded aliases must retain wider analysis. Do not retire those
whole-owner helpers or enable a bounded active lane before that contract passes
its original tests.

Retirement: the duplicate inline native call-memory block is replaced by the
shared constructor/consumer. No other normal producer/writer is retired. The
historical absolute allocation assertion also remains red (386 vs 350 in its
matched original test); no resource ceiling changed. Six adjacent root tests
stop at `definition_control_regions.save`'s selected-root policy-binding check
before their ownership assertions; qualification remains open. An independent
source compatibility assertion expects an emitter refusal but hits the namespace
admission guard first; it is not credited as an emitter test or weakened here.
The receipt distinguishes all these from the 20 passing effect controls.

Iteration accounting: three changed-source native builds, no unchanged rebuild;
new thin fixture repairs took roughly 4–6 s per failed iteration (out-of-range
seeds and trailing DS.B that emitted no raw storage). Initial focused controls
passed in 28.95 s. The over-broad adjacent ownership checks cost 177.55 s while
the original gates cost 167.08 s in parallel; do not repeat those during this
native contract iteration. One intermediate-engine oracle cost 0.662 s and was
not reused as final proof. No integrated suite, Copperline run, private media,
F.O.F.T. pilot, authority/default, main/target, Pandora or merge change.

### Active opaque caller/reader contribution lifecycle (after dd267886)

**Gate changed:** the original four ordinary active-context raw/disk 0/64
withdrawal/rejoin assertions now pass without `current.document()`, whole-symbol
resolution or policy-family copies. The same existing producer and atomic root
replace caller instructions, expressions, uses and dependency multisets together
with the readonly entry reader and its current input/output proof. Unknown
memory/escape remains an authenticated **incomplete** contribution, not a
complete-empty storage join or a claim of runtime purity. The original effects
and work ceilings are unchanged. Receipt:
`docs/validation/restore-active-opaque-lifecycle-v1.json`.

Closure is deliberately certified: one canonical caller and readonly entry
reader, accepted direct target heads, complete typed/control dependencies,
unchanged opaque-domain operator and ABI inputs, no storage cells or imported
cell queries, no recursive/indirect/foreign or outside return reader. A changed
opaque domain, input, alias result, missing target or external caller widens
through the existing broad analyzer. Configured unknowns stay unknown even if
the combined memory-kill operator would happen to be unchanged. A domain change
is not equality merely because both executions erase the same current cells.
Native role export already refuses array/cursor flattening; observed entry
memory and unproved concrete pointees are not admitted by this contract.

Ownership/layout and lifecycle:

- Original bytes and selected body/head records are borrowed from the existing
  authenticated owner. A small FFI instruction array supplies accepted callee
  heads to both native phases; it lives only through the synchronous call.
  The shared decoder verifies those heads against original bytes. They supply
  control identity, **not** callee body, purity or memory effects. No target body
  nodes are solved or emitted. Region presence still bounds the actual outputs.
- The existing 24-byte contiguous effect vector is retained in the same region
  contribution. The caller/entry membership is portable current definition;
  instruction bodies and global outputs are not copied into that membership.
  Missing ownership cannot be repaired by accepting opaque equality alone.
- Context schema v3 binds an admitted control basis, positive/negative keyed
  inputs and native-owned source slots. Unique qualified callable identities
  permit author-ID/ordinal moves without dropping ABI ordering. Shared unused
  declarations and labels are not falsely assigned to a context. Native source
  identity retains field geometry, pointer-origin meaning and multiplicity.
- Current save reuses selected before/after inputs, recomputes the caller and
  reader with the existing transfer, then replaces their complete owned model
  rows, source and proof in the one transaction. Empty owned cells remain owned
  so subsequent rejoin cannot retain stale expressions or observations.
  Concurrent comments compose; a changed callable, owner, input or namespace
  dependency refuses. Final mutable byte/tool checks and HEAD checks remain.

Retirement: the eligible normal active save no longer invokes the owner-wide
`_context_subject` / `_context_output` reconstruction. Those implementations
remain explicitly for v1/v2 portable read/migration and full admission/reference
work; fresh migration re-runs the actual producer, never updates a proof digest
in place. The old direct legacy view writer still refuses accepted-region
schemas. No second writer, store, cache, command or effect resolver was added.
The staged-primary reader now consumes actual new primary order through the
existing policy reader, instead of rebuilding a replacement-in-place DTO whose
ordinal could differ after remove/add.

Root triage: matched Python baseline 8511fced at the same pre-change native
engine reproduced the selected-root binding failure (8.61 s), so it was not
caused by dd267886's native effect rows. `definition_control_regions.save` now
validates the authoritative keyed root binding; legacy field-digest validation
is retained for old encoding. All six original ownership/root cases pass at
final engine, reaching their unchanged assertions. Interchange additionally
found a genuine new malformed head-record regression; schema/owner/input
binding was corrected in the producer, not waived by the reader. Both legacy
context versions require fresh normal adoption and exact inverse.

**Resource and qualification limits remain:** native active-save work is flat
at 624 instrumented C requests / 4,047,919 requested bytes in the original
0/64 matrix, with eight owned body instructions and no unrelated native nodes.
These are allocator requests, not native capacity, live/peak memory, all Python
allocations or measured cache misses. No locality/250 ms claim follows.
Authenticated metadata still grows; mutable tool authentication remains under
the publication guard. Historical known-storage allocation control still fails
**386 vs 350** after source/clean-oracle/inverse assertions. Strict metadata,
latency, broader memory/alias/SCC and full replacement gates are not closed.
The independent frozen active disk proof checks native+vasm assembly and all
synthetic media/opaque bytes separately from semantic coverage and edit timing;
it does not establish cross-owner semantic completeness.

Iteration accounting: two native builds for actual ABI/validation changes;
none for unchanged engine. Thin save probes cost roughly 4 s per iteration.
The first final-core group passed in 123.08 s; subsequent six-case final-core
qualification cost 104.23 s after the producer-record correction. The six-root
plus migration group cost 193.42 s and exposed the one malformed-record failure;
its focused correction passed in 7.69 s. Final boundary/migration/byte controls
passed in 107.19 s. A new outside-reader negative initially failed before its
assertion because the assembly fixture lacked an authored source label; that
fixture-only repair then reached and passed the intended broad-refusal check
in 7.52 s. No repeated integrated suite, Copperline preparation, private media,
F.O.F.T., default/authority, target/main, Pandora or merge changes. Detailed
final runs, timings and exact engine identity are in the receipt.

Final unchanged four-case work matrix plus raw/disk conflict controls: **6 pass
in 120.06 s**, engine `a2114809d9a0ea2c0844ae13d0fd7a5dc237f47026c0ad075141657f6aca7671`.
Median foreground/durable/usable seconds respectively: raw0
0.352/1.094/1.380, raw64 0.340/1.147/1.415; disk0 0.435/1.257/1.596,
disk64 0.411/1.304/1.631. Instrumented clocks include real current source and
reference readback; no background completion is called current evidence.
The frozen active disk oracle costs 0.501 s separately and verifies native and
vasm tools, placements, linked view and both complete synthetic media hashes.

### Proposed records versus published roots (after d677bab7)

The shared live-session trace found no redundant same-object hash/parse inside
one active save: 526 consumed objects had one initial authenticated read, 134
were constructed in that operation, and all 660 were checked once at the final
publication boundary. Native tool authentication ran once on binding and once
at final publication. These are different safety lifetimes, not removable
repeated admission. The mutable path contract still requires the final checks;
a previously authenticated digest or an unchanged timestamp cannot replace them.
Source bytes are immutable Python values within an operation; the executed
sealed native image is process-owned; their mutable aliases are rechecked where
current evidence/publication requires them. No cross-request trust was added.

The avoidable ownership boundary was elsewhere: region proof binding called
`groups.changed(changes)` twice, then `PreparedUpdate.stage` built the actual
published root. Proofs need the proposed PRIMARY records, not either temporary
owner-root identity. Those temporary roots added durable index pages and final
authentication dependencies without becoming visible revisions.

**Replacement:** selected region binding, primary admission and explicit policy
encoding migration now borrow a `ChainMap(delta, authenticated_parent)` while
binding positive/negative dependencies. It is one request-owned view of the
existing records, not an index, cache or persistent authority. It allocates one
small view over the affected dictionary, does not enumerate/copy the parent,
and retains no payload beyond the operation. Mutations of the owned delta are
visible while subsequent reader proofs are bound. The existing publisher alone
constructs the final owner root, with its unchanged child/name durability,
locked HEAD/conflict check and full input/tool/object authentication. No barrier
was skipped; the eliminated objects are not needed by any published root.
The two normal speculative root constructions and the admission/migration
root-as-projection adapters are removed, with no alternate writer or API.

`test_active_transaction_materializes_only_its_final_owner_root` is a normal
raw/disk 0/64 red/green: original source/reopen/inverse assertions run before
requiring exactly one actual owner-root construction. The frozen d677bab7
baseline fails all four at three roots (62.86 s), not at an adapter or missing
fixture. Its first raw withdrawal measured 18,749 index lookups, 637,121 hash
bytes, 264,931 parsed bytes, 115 new index objects and 135 file / 41 directory
syncs. First candidate raw witness: 18,633 lookups, 624,284 hash bytes, 260,453
parsed bytes, 99 new index objects and 119 / 39 syncs. This is a modest measured
structural reduction, not a claim that total work is bounded or within budget.
The full paired counts and foreground/durable/current-readback clocks are in
`docs/validation/restore-active-transaction-lifetime-v1.json`.

The remaining traversal has source-confirmed owners: native source symbol
imports, owned-use projection, declaration imports, policy positive/negative
lookup validation, and publication guards all follow the existing immutable
indexes. In the traced save the leading individual call chains include 638
entry-register alias lookups, 560 symbol remap/import lookups, 520 owned-use
lookups and 440 source-import lookups. Replacing these with a second map or
retaining a warm result would not prove their semantic read set. Total metadata
and unrelated-growth tests therefore stay red; this pass does not retune trie
geometry or exclude any measured path.

Memory/copy ledger: the same paired native solves remain. The traced 5-node
caller reserves 337,120 state bytes versus 60,640 live, and copies 521,504
logical typed-state bytes; the 3-node reader reserves 202,272 versus 36,384 live
and copies 291,072 bytes. Decode arenas are 12,680 bytes per native bundle;
borrowed instruction/source/head buffers live through the synchronous native
call. Prefix before/after input solves are additional actual work. These
capacities/requests and logical copies are not process peak, Python allocator
counts or measured hardware cache misses. No allocator/copy optimization or
locality claim was made. The historical 386/350 native assertion remains open.

Safety and qualification: ordinary active saves are gated through mutation of
same-size originals and consumed object bytes, or interruption after staging;
reopen must retain the old root. Disjoint annotation and true callable conflict
controls use the real region solver and publisher. The shared request-resource
suite retains wrong identity/store, size, corruption, restart/operation and held
reader controls. The mutable-tool mmap witness still completes its mutation,
concurrent browse, refusal and restart/inverse checks, then fails at the intended
14,521,728 under-lock byte gate; no metadata-only authority substitution exists.
The original four locality/lifecycle and six normal root/ownership assertions
remain unchanged. Independent frozen output is separate from semantic timing.
There is no native source change or native rebuild in this pass.

Pinned focused qualification, unchanged engine `a2114809…`: the new four-size
publication gate plus six active mutation/abort and four disjoint/conflict
controls pass **14/14 in 157.43 s**. Original four lifecycle and six normal
root/ownership controls plus their unit control pass **11/11 in 311.81 s**,
including complete fact/request/source agreement and independent frozen disk
assembly/media proof. Primary migration/frozen borrowed-policy controls pass
**4/4 in 18.35 s**, without proof refresh. Resource controls pass **25/25**;
the same grouped run deliberately remains red for mutable tool bytes after its
mmap/restart/inverse controls (18.65 s). The known-storage control reaches exact
source/full-oracle/inverse and still fails **386 vs 350** (8.53 s).

Process accounting: one disposable causal trace cost 6.10 s; the first red
single case cost 10.54 s and the four-cohort frozen baseline 62.86 s. One first
positive case cost 9.70 s before the coherent focused qualification. No fixture
or observer repair, native compile, new media admission policy or integrated
suite was needed. Public fixture admission is outside save/readback clocks;
its individual cost was not separately instrumented here. The final focused
runs overlapped, so wall times are retained without a causal stopwatch-speedup
claim. The candidate disk64 withdrawal sample is **slower** under that overlap
(1.947 s durable / 2.287 s usable); nothing is hidden or credited as 250 ms.
The final original lifecycle clocks and all scalar work counts remain in the
receipt. This closes speculative root materialization, not the wider live-session
latency, total metadata growth or native memory-structure gates.

### Shared selected native input/read-set handoff (after 2729ecee)

**Implementation, not a new producer:** `SelectedSourceInputs` collects the
existing accepted source-site and stable-use IDs, symbol definitions/namespace
aliases, physical label owners and nominal declaration claims in dependency
rounds. One operation-owned set serves caller, accepted entry prefix and reader;
it binds their contiguous native arrays with the existing slot resolver once.
`AcceptedRegionInput`, `AcceptedCallBoundary` and `region_output` consume that
same preimage. No per-call-chain memo table, persistent derived store, output
cache, new command or authority was added.

Primary policy/entry inputs use `checked_selection`: validate exact positive
keys and complete negative/prefix sets, construct each primary once, and check
all encountered alias/ordinal claims with the existing row codec. Native values
and the proof check now come from that one read, rather than checking rows and
then independently rebuilding the selected values. Publication still rechecks
current positive/negative dependencies and final backing bytes. Full admission
continues to use the same primary key/alias semantics and native producer; a
fresh full semantic/source oracle checks the selected output.

The input object owns borrowed immutable Python records plus bulk FFI buffers,
not a native analysis arena. The representative transaction has nine input
instructions (eight owned output instructions and one read-only target head),
eight complete expression-site reservations, 49 use/absence slots, eight symbols
and six declarations. Backing FFI capacity is **48,996 bytes**. Contiguous
instruction slices for caller, prefix and reader are buffer views; the two
noncontiguous target heads require a **9,632-byte** copy. Globals use bulk
arrays/views. The one native symbol binding replaces 24 row-specific resolver /
JSON adapters in the old save; there is no row JSON re-encoding in the new
handoff. Python/ctypes temporary allocation counts and process peak are not
measured by these native counters. Hardware cache behavior was not measured.

The operation owns this object through reconciliation and commit. It borrows
current records without mutating them. `AcceptedRegionResult` retains it only
until canonical output reconciliation finishes; published jobs retain scalar
work counts, not the object/FFI arrays. Current readback is independently
revision/input/tool-authenticated and does not treat a historical completion as
current evidence. No constructor or retained arena was moved to a hidden phase.
C policy parsing, paired before/after region solves/captures and prefix flow
solves remain actual native work; temporary policy serialization and result
JSON are still measured, not declared eliminated.

**Retired:** `region_source_imports` and its per-declaration/per-expression
`selected()` adapter are removed. The omission-control test now removes a real
FFI physical expression from `SelectedSourceInputs.globals`; it must still fail
owned-baseline reconciliation. `bind_instruction_slice` remains for independent
call-input probes/readers without a region transaction; normal admitted active
saves use the shared input object instead. Full emission and independent
selected queries still need their existing native resolver, so `selected()`
itself is not stale and is not deleted. No persistent encoding changed and no
second admission/migration is required by this handoff.

**Red-first total-work gate remains RED.** New normal-entry
`test_selected_native_inputs_total_metadata_at_fixed_touch` compares raw and
canonical disk, 0/64 unrelated routines, after clearing retained resource pages
before each save. It includes real source readback, independent clean analysis,
fresh process reopen and exact inverse before assertions. The pinned baseline
fails at 24 row adapters. Candidate passes zero adapters / one native binding /
eight output-site reservations, then fails the unchanged exact total-work
assertion. Example raw complete save plus current readback:

| Work | Baseline 0/64 | Candidate 0/64 |
| --- | ---: | ---: |
| Index lookups | 19,559 / 21,221 | 12,024 / 13,228 |
| Object hash bytes | 1,129,519 / 1,197,585 | 1,129,519 / 1,197,585 |
| Parsed object bytes | 590,077 / 626,652 | 590,077 / 626,652 |
| Constructed object bytes | 117,379 / 122,579 | 117,379 / 122,579 |

These are actual complete-operation counters, not an assertion that the
remaining reads are free. The first worker save drops roughly 18.6k to 11.1k
lookups and 631 to 491 observed native requests; original paired lifecycle
variants retain their own actual counts in the receipt. Unique authenticated
object reads, new object writes and their durability barriers do **not** fall.
The historical known-storage 386/350 test remains separately red, not rewritten
to give this active-input improvement credit.

Remaining total-work frontier, source-confirmed from the same raw 0/64 observer:
policy read-set prefix proofs add 12,862 object-hash bytes, symbol routing
12,610, label routing 6,206, expression routing 4,138 and call lookup provenance
prefix routing 4,136. Source selection adds 2,072. These are authenticated index
ancestors / primary headers, not a whole-owner source payload scan. New-write
routing adds about 5,200 constructed bytes. No routing geometry, padding,
exclusion or weakened guard was introduced to force exact equality.

**Ordinal boundary remains explicit:** declarations still have globally ordered
claims in the current portable encoding. Their primary nominal type/field keys
select exact declaration records, but locating a kind-2 use requires authentic
prefix counts from the existing order. Collection does this once, not per
field. `declaration_prefix_rows` reports the *logical ordinal weight* (9/73),
not 73 payload records visited; unrelated declaration payloads are not loaded.
A future truly ordinal-independent input contract must change that authoritative
claim/reader boundary with versioned admission and full-emitter parity; it
cannot invent row IDs or maintain a shadow lookup. This pass does not pretend
that input batching resolves that representation or the exact routing bound.

Mutable originals/tool paths retain their separate custody contract. Initial
operation admission and final publication authentication are distinct safety
lifetimes. Same-size selected symbol corruption after handoff must refuse at
publication despite already-bound FFI data; original/object mutation, omitted
physical output, wrong policy/namespace claims, real callable conflicts and
concurrent unrelated notes remain controls. Unresolved effects/aliases still
widen/refuse. 250 ms clocks, mutable tool bytes under the lock, the allocation
ceiling, broader semantics/default/disk qualification and the original strict
metadata reds remain independent open gates.

Qualification / resource limits: the final native engine remains
`a2114809d9a0ea2c0844ae13d0fd7a5dc237f47026c0ad075141657f6aca7671`;
there was no native build. The unchanged four raw/disk 0/64 lifecycle/locality
cases pass, as do the raw root regression and native+vasm frozen disk oracle.
The current owned-input omission control reaches its actual source-baseline
refusal, then the same test fails at a separate **51 versus 49** provider
allocation budget. A detached unchanged 2729ecee Python baseline, using this
exact engine, reproduces 51/49 after all its original safety/omission checks
(8.00 s). This is retained as a pre-existing red, not assigned to the new
handoff or relaxed. The historical known-storage test likewise still reaches
exact source/full-oracle/inverse before 386/350.

All seven policy/alias, disjoint-note and true-call-conflict controls pass.
The frozen guard cohort passes twelve correctness/mutation/unknown-boundary
controls and remains red only for the two intended strict total-work cases.
After final compatibility review, loaded-Python checks were retained at input
slice/global consumption and regional output, matching the removed adapters'
checks. A final focused raw/disk cold-work/symbol-custody plus byte cohort passes
its three correctness/byte checks and remains red for exact total metadata.
No mutable source/tool/current-evidence contract was silently narrowed.

Representative first lifecycle save: observed native requests are **484** and
3,916,759 requested bytes at both raw/disk sizes (prior 624 / 4,047,919).
This includes the new binding's **one C request / 2,208 bytes**, reported as
`native_input_allocator`; it is not hidden outside the ordinary work interval.
FFI capacity is now retained for the transaction instead of allocating smaller
independent arrays at each consumer. It reduces repeated construction but may
raise instantaneous input-buffer residency; process peak was not measured.
Paired solver arenas/typed-state copies remain unchanged. Prefix routines still
hash their supplied raw bytes at their explicit API boundary. Mutable input
custody and native/tool final authentication remain separate work, not described
as duplicated checks that this patch removed.

The paired lifecycle median foreground/durable/current-usable clocks are raw0
0.426/1.166/1.513 s, raw64 0.345/1.048/1.349 s, disk0
0.449/1.209/1.555 s, disk64 0.455/1.159/1.470 s. These are instrumented live
requests, not a 250 ms pass or a statistically controlled speedup claim. The
final independently frozen active disk proof costs 0.559 s separately.

Iteration accounting: a missing temporary cohort directory initially stopped
one test before the intended assertion (1.12 s); the fixture-only repair then
produced both genuine baseline reds (57.59 s). One thin code64 trace cost
24.16 s, first positive 9.85 s, policy/concurrency controls 64.53 s. An avoidable
orchestration error edited guarded source during an 82.76 s qualification:
three cases completed, three correctly refused changed loaded implementation.
Those refusals were not counted as product defects or parity passes. The
frozen lifecycle/omission/byte/root cohort cost 131.36 s (six pass, the matched
pre-existing 51/49 budget red). Frozen work/guard cohort cost 159.04 s (twelve
pass, two strict-work reds); final compatibility-guard/custody/byte cohort
79.04 s (three pass, two strict-work reds). No integrated matrix, allocator
trial, engine rebuild, private inputs, default/authority/main/target, Pandora,
F.O.F.T. pilot or merge change occurred. Detailed source pins, per-phase work,
remaining frontier and failure classification are in
`docs/validation/restore-selected-native-inputs-v1.json`.

### Declaration identity / emission-order boundary (after 57d0a87d)

The portable current v3 symbol program now admits the checked
`source-declaration-claims-v1` contract. Kind-2 uses identify their declaration
by an owner-relative claim: physical section/offset for source exports, or the
existing accepted nominal type/field identity. Nominal symbol definitions carry
that same claim instead of a global declaration emission ordinal. Names are
still held in the one symbol definition, and canonical owner/revision binding
still fences equal coordinates and names in different owners. Type-table
precedence remains semantic; this does **not** claim arbitrary type insertion
can retain the same accepted type ID.

This replaces the selected reader's `order_keys` / descriptor-prefix ordinal
accumulation and the selected field writer's ordinal use lookup. Both use the
same primary symbol/use objects, authenticated roots and publisher. The full
emitter translates claims to transient array positions in its existing ABI;
selected production builds positions only for its selected declarations. No
secondary lookup authority, persistent map, native feature or cache was added.
The existing source-symbol domain has a distinct claim-key branch; its natural
compressed routing remains in the existing index. No padded/fixed-depth trial
or counter exclusion was introduced.

| Audit / retirement finding | Disposition and qualification |
| --- | --- |
| Global declaration-order prefix in `SelectedSourceInputs.__init__` | Removed. Six declaration imports now report zero prefix rows at both sizes, replacing the old logical 9/73 weight. This was metadata/ordinal work, not 73 declaration payload reads. |
| Numeric declaration uses in `save_selected_field` | Removed from admitted authoring. The checked profile is required; missing/older source contracts retain explicit widening. Shared `selected` and full `resolve` consume the same claims. |
| Legacy numeric declaration encoding | Keep full read and explicit one-time v3 conversion through existing `migrate_current_definitions`. Migration checks before/after native-resolved source equality and preserves logical proof records. Older v1/v2 source contracts require their own admission; they are not relabelled or interpreted as v3. Retire numeric compatibility only after saved-project migration/cutover qualification. |
| Remaining point/prefix/index ancestor growth | **Open shared layout issue.** Correct identity no longer requires a declaration prefix, but variable sibling/header records and authenticated prefix-proof/ancestor publication still grow. This cut does not solve generic storage layout or exact total-work equality. No route-specific cache or fourth geometry experiment is warranted by this result. |
| Nominal type-table IDs / other source IDs | Keep existing authority/precedence. A global stable nominal-ID redesign would require shared producer/proof migration; declaration sequence alone is now emission-only. |

Test-first: the native capture contract fails on 57d0a87d (no identity profile).
The initial nominal-only proposal was insufficient: real kind-2 uses include
physical export declarations too. The final contract admits both existing
producer kinds and refuses missing, wrong, ambiguous or incompatible claims.
The 10-case contract passes, including removal/reinsertion/reversal of actual
export/declaration order, full-emitter parity with the legacy representation,
assembled bytes, a deliberately omitted consumer that the oracle detects,
equal names/claims across distinct owners, and raw/disk normal migration plus
selected save/fresh reopen/exact inverse. A final migration guard cohort passes
four cases, including explicit v1/v2 non-admission. The two raw/disk mutation
controls pass. Raw/disk concurrent foreground annotations and true changed-call
conflicts pass (four cases); the existing selected-field no-materialization and namespace-collision
controls also pass (two cases, 20.12 s). The one independently frozen native+vasm disk
proof passes, costing 0.569 s separately. No engine build occurred.

The clean-source comparator initially stopped at its obsolete mandatory
`declaration_ordinal` field. It now normalizes either encoding by the checked
claim contract for its untimed comparison, keeps the full graph and has an
omitted-use negative control. It does not normalize away a source delta or
refresh any saved proof. Wrong-input and same-size consumed-object mutation
still refuse at final publication. Complete phase counters remain in the
receipt; the strict total-work assertion is unchanged and **red**.

| Ordinary effect withdrawal + current readback | 57d0a87d 0 / 64 | This cut 0 / 64 |
| --- | ---: | ---: |
| Raw authenticated object bytes | 1,129,519 / 1,197,585 | 1,139,381 / 1,205,177 |
| Raw parsed object bytes | 590,077 / 626,652 | 594,798 / 630,241 |
| Raw index lookups | 12,024 / 13,228 | 12,043 / 13,235 |
| Raw constructed bytes | 117,379 / 122,579 | 117,433 / 122,633 |
| Disk authenticated object bytes | 1,277,462 / 1,345,541 | 1,287,324 / 1,353,133 |
| Disk parsed object bytes | 675,593 / 712,174 | 680,314 / 715,763 |

The removed ordinal dependency reduces raw growth by 2,270 hash bytes / 1,132
parsed bytes / 12 lookups, but longer claim records add fixed work: +9,862 hash
bytes at size zero and +54 constructed bytes. This is a correctness/identity
replacement, **not an overall work or speed win**. Remaining raw hash growth is
65,796 bytes; worker observations still attribute 12,862 bytes to policy prefix
proofs and 4,136 to callable lookup provenance, alongside selected/index and
new ancestor records. Index writes remain 99/104 objects, 56,164/61,334 bytes
(raw), 104/109 and 59,449/64,619 (disk). The shared routing/proof/publication
layout must address those together rather than interpreting the remaining
variation as declaration semantics.

The native FFI buffer capacity remains 48,996 bytes; scatter copies remain
9,632 bytes; there is one slot-resolution call and no row JSON round trip.
Full capture/migration temporarily copies the complete program and builds an
emission-position map; ordinary selected input does neither. In the measured
public migration the program grows 4,956 to 5,286 serialized bytes; initial
raw/disk migration costs about 0.49/0.66 s under instrumentation. These are
explicit one-time costs, not hidden normal-open work. Whole-process live/peak,
Python allocator counts and CPU cache events were not measured here. The
historical 386/350 and 51/49 allocation reds remain pinned and unrelaxed.

Instrumented raw durable/current-usable samples are 1.039/1.370 s (0) and
1.357/1.790 s (64); the exact disk clocks are in the receipt. They are isolated
observations, not medians or a 250 ms qualification. Mutable native-tool final
authentication remains 14,521,728 bytes under lock; disk media authentication
also remains. No source custody or current-evidence promise changed.

Iteration accounting is preserved with each run's elapsed time. The first
work run stopped at the comparator, and extra owner controls required test
fixture normalization/type-identity repairs; these are recorded as observer
repairs, not product failures or passes. The final contract costs 28.67 s,
legacy guard 20.54 s, strict work/custody 74.65 s (two intended reds/two passes),
and concurrency/frozen proof 47.23 s (five passes). No integrated suite,
private media, F.O.F.T. pilot, default/authority, target, main or merge changes.
The receipt is `docs/validation/restore-declaration-claims-v1.json`, with exact
source hashes, unchanged engine identity, full phase counters, migration costs,
reproduction commands and explicit remaining gates. The final migration-only
v1/v2 guard was qualified separately; it does not change the already checked
v3 solver/emitter/export path.

### Common immutable routing / proofs / publication (after b4d95a98)

This cut treats the primary tree, application proof walk and atomic batch writer
as one subsystem. Point proofs bind an exact leaf or authenticated absence.
Policy prefix proofs bind the complete matching set, including an empty set;
they still check row/alias identity and authored ordering. A changed ancestor
hash does not by itself invalidate an unrelated semantic edit: the existing
publisher rechecks the actual positive/negative/prefix dependencies, composes
disjoint changes and refuses a real conflict. Unknown effects remain unknown.
No proof has been replaced with a cache hit or an unchecked root fingerprint.

Three layout choices were considered. A higher-fanout page can reduce depth but
multiplies selected cold read width: 256 SHA-256 child slots require 8,192 bytes
before wire encoding, versus 512 for 16 slots. That is a capacity bound, not a
runtime experiment or a claim that fewer levels would win. A new packed batch
store or fixed-depth key geometry was not reopened: earlier rejected receipts
remain evidence, and neither solves the existing proof contract without more
reader/admission complexity or fixed work. The retained candidate uses the
current compressed routes and final-node batch planner, with **one compact page
representation for all maps and one authenticated prefix item traversal**.
It improves the complete ordinary-operation metadata counters, not just a
cheaper worker substage. It does not satisfy exact scale equality.

Every current branch is a contiguous 16 × 32-byte digest vector. The existing
compact JSON wire is 699 bytes, replacing the 1,035-byte expanded-hex wire for
generic pages. This is the same fanout, full hashes and actual empty-child
identities, not padding, truncated hashes, a larger cache or different routing
cutoffs. Typed coordinate and literal UTF-8 keys keep their order, floor,
absence and fallback meaning. A prefix walk now returns its authenticated leaf
value directly; the discarded-value/root-relookup path is gone. Unselected or
empty child identities are not converted into temporary hex strings. The
publisher still writes the union of changed paths once, normalizes before
writing, and persists only reachable final objects.

| Ownership / lifetime | Actual representation and remaining copies |
| --- | --- |
| Decoded input page | One immutable 512-byte `bytes` vector in the existing root-qualified operation frame, plus its node tuple. No heap object per child. Raw authenticated input bytes remain retained for the final guard. |
| Selected child | One selected digest-to-filename conversion. Prefix completeness still visits every matching leaf and relevant boundary; it never skips a required negative. |
| Changed page | Existing transaction-local `_EditNode` overlay for touched nodes, one 512-byte scratch copy and immutable result; unchanged sibling payloads are not opened. Base64/JSON encoding and exact output bytes are still real allocations. |
| Durable publication | Existing staged immutable object writer, file syncs, grouped directory syncs and one authoritative HEAD. No barrier was removed or moved, no second store or writer was added. |
| Old revision / eviction | The existing immutable reader/resource lifetime remains; old page data normalize to the same binary working layout. Active leases and frozen roots are not rewritten by migration. |

The executable buffer witness measures a decoded page at **545 owned Python
bytes**, its current node tuple at **72 bytes**, and the equivalent previous
hex payload at **1,065 bytes** on this Python 3.14 worker. These are object
capacities, not process RSS or whole-allocator measurements. The real raw worker
allocates 181/205 decoded page payloads at 0/64, totalling 98,645/111,725 owned
payload bytes; disk records 187/211 and 101,915/114,995. Their growth remains
visible. Native requests remain **491 / 3,955,175 requested bytes**, matching
the exact parent operation. Whole Python allocations, live/peak process memory
and CPU cache misses are unmeasured; compact storage is not itself cache-miss
proof. The historical 386/350 and 51/49 red ceilings remain unrelaxed.

| Full ordinary save + current readback | b4d95a98 0 / 64 | Current 0 / 64 |
| --- | ---: | ---: |
| Raw object authentication bytes | 1,139,381 / 1,205,177 | 911,453 / 956,067 |
| Raw parsed object bytes | 594,798 / 630,241 | 458,007 / 482,022 |
| Raw index lookups | 12,043 / 13,235 | 11,482 / 12,658 |
| Raw constructed object bytes | 117,433 / 122,633 | 101,290 / 104,809 |
| Disk object authentication bytes | 1,287,324 / 1,353,133 | 1,022,409 / 1,067,036 |
| Disk parsed object bytes | 680,314 / 715,763 | 520,333 / 544,354 |

Raw index writes fall from 56,164/61,334 to **40,008/43,498 bytes**; disk from
59,449/64,619 to **42,285/45,775**. Objects remain 99/104 (raw) and 104/109
(disk): this is no claim of fewer barriers. The extra five reachable ancestors
and other real routing/proof/descriptor work still grow with unrelated code.
The unchanged strict test reaches full clean-source/reopen/inverse controls,
then fails its exact equality assertion on raw and disk. No threshold, counter
category, fixture extent or measured phase was removed.

This is **not a 20% whole-request authentication or latency win**. Measured
native-tool reads remain **159,739,008 bytes per complete operation**, plus
10,813,440 media hash bytes on disk. Tool authentication under the exclusive
writer lock remains 14,521,728 bytes. Thus the raw0 measured object+native+media
sum falls only 160,878,389→160,650,461 bytes, despite the material metadata and
working-layout reduction. All phase counters are retained. Instrumented durable
and current-usable samples range roughly 1.0–1.63 and 1.29–1.98 s, respectively;
parallel qualification affects clocks, so these are not controlled speedups or
a 250 ms pass. Native arenas, tool custody and CLI costs were not redesigned.

An initial same-format adoption exposed a real compatibility defect: legacy
hex roots could save, but selective inverse returned identical content with a
different revision identity. That approach was rejected. Current factories now
publish `definition-key-runs-v2` / `definition-source-records-v2`; **v1 is
read-only**. Relabelling an old hex root as v2 refuses on authenticated access
or publication. The existing explicit metadata admission converts maps once,
using one shared raw/disk `migration_groups` helper and the existing publisher.
Disk migration also upgrades canonical owner, input relationship/assembly and
callable roots atomically. Semantic proof payloads are not refreshed; an old
root-bound permission must refuse or widen if its dependencies no longer bind.
No scans were added to normal reopen or moved to a hidden background phase.

The public migration witness proves old read/export, pre-migration write
refusal, explicit conversion, identical complete package, disjoint annotation
composition, restart and exact selective inverse. Raw cross-layout source diff
is explicitly an unbounded encoding-compatibility comparison with no authored
delta. Disk history comparison still conservatively refuses across a changed
input-root binding; exact old/new package equality is checked independently.
That refusal remains a limitation, not a qualified fast historical comparison.
The measured migration costs 0.288 s raw / 0.425 s disk under instrumentation,
with 327,658/454,514 object authentication bytes and 46,134/67,885 constructed
bytes. Existing real/private projects and sealed-authority cross-codec migration
were not exercised; broader legacy-project/cutover qualification remains open.

| Audit / retirement path | Disposition |
| --- | --- |
| `_put(..., compact=...)` and hex normal page writer | Removed. One v2 writer for generic, typed, owner and relationship trees; no eligible-class exception lane. |
| `MetadataMap.prefix_items` yield-key / `self[key]` replay | Removed. Existing primary traversal returns the authenticated pair with the same absence proof. |
| Raw and disk duplicated owner metadata reconstruction | Replaced by `definition_metadata_migration.migration_groups`, used only by explicit admission. |
| V1, earlier page/binary readers | Keep read-only until saved-project migration and cutover gates pass. No old normal writer remains. |
| Growing route/proof depth and final ancestor writes | Open: 24 additional decoded worker pages and five additional durable index objects remain. Genuine prefix matches must remain complete; unrelated siblings are not semantic effects. A future common routing design must beat absolute costs without fixed-depth inflation or another authority. |
| Bulk mutable/tool authentication, C arenas, allocation ceilings | Open and unchanged. This patch does not waive custody or mislabel these costs as eliminated. |

Red-first compact-layout and duplicate-prefix-read tests fail on b4d95a98.
The final storage cohort has 61 passes plus two added migration observer failures:
a truthy empty references container, and the intentional disk ownership refusal.
The corrected focused migration/proof cohort passes four cases; the explicit
version/eviction/resource cohort passes 28. Eight normal semantic controls pass,
including positive/negative policy predicates, useful concurrent annotation,
real call conflict, outside-reader widening and one independently frozen
native+vasm exact synthetic-disk oracle (0.540 s). Fifteen focused retirement,
declaration and changed-opaque-effect controls pass. The strict-work cohort has
two actual work reds and two consumed-symbol mutation passes. No native engine
build or integrated matrix was run; engine a2114809… is unchanged.

Iteration accounting includes the initial missed publisher layout-flag caller,
legacy test-inspector corrections, old-node inverse counterexample, and fixture
export/open argument repairs. They are not hidden as passes. Focused storage
qualification costs 62.26 s, strict work 79.07 s, semantic/concurrency/byte
89.50 s, final migration 25.92 s and retirement 31.74 s. The source, engine,
per-phase counters, comparison categories, source-pin caveat (later history-only
classification), limits and exact reproduction commands are in
`docs/validation/restore-common-routing-v2.json`. No private input, target,
Pandora, production default, main, F.O.F.T. pilot or merge change occurred.


Final migration ownership review found the existing disposable
`routine_attribution_index` also needs a v2 root. Explicit admission now rebuilds
that projection from accepted extent definitions, preserving coordinates and
checking its complete contents; it does not let a later structural edit fail
on an overlooked read-only index. No semantic proof payload is refreshed.
The complete migration/interruption/policy-proof follow-up passes five cases
(26.56 s). Full conversion lives in a lazy, authenticated cold module,
`definition_metadata_migration.py`, outside the hot group codec. Normal open,
read/save and export do not import or execute it. Existing operation frames and
the one publisher protect its reads through HEAD; direct admission uses the
same lifetime. Cold migration plus interruption passes three cases (15.80 s),
and a normal-entry same-size changed cold-code binding refuses before HEAD
publication (3.08 s). No loaded framework or media file was modified by that
synthetic guard test. This follow-up changes admission/history handling only;
the already measured ordinary v2 path and frozen emitted output are unchanged.

### Shared input custody: explicit raw native lease (c61ad5cb successor)

The normal mutable operation's eleven complete native-path checks serve multiple
safety lifetimes: request admission, background preparation/publication and two
independently requested current views. An immutable executed image already exists,
but that alone does not discharge the mutable alias contract. A previous request's
hash, watcher or pathname metadata cannot safely grant the next request authority
(the in-place mmap counterexample remains a control).

The existing kernel-sealed native authority now also binds an explicitly opted-in
raw current owner. `state tool_authority=sealed_native_v1 expected_revision=...`
authenticates the configured tool and actual execution image before publishing a
versioned owner root; `mutable` is the explicit inverse. Ordinary mutable owners
retain their previous checking. Disk owners keep the existing combined sealed
media/tool contract. No new writer, decoder, solver, asset store or execution image
is introduced. The raw original remains mutable and authenticated on each current
operation; this slice deliberately does not claim raw-original custody.

| Owner / lifetime | Representation and obligation |
| --- | --- |
| Saved definition revision | V3 outer manifest contains native SHA/size/kind only; no input payload. V2 mutable owners remain readable/writable. Old tooling refuses V3 instead of silently dropping its contract. |
| Actual native execution | Existing loaded, kernel-sealed image/FD, shared by the existing loader; pin admission independently hashes its bytes. Pinning adds a descriptor/proof, not another 14.5 MB image. |
| Request/preparation/publication | Existing operation frame binds exact root-qualified custody, checks seals, execution identity and configured binding through final publication. Consumed originals/objects retain full checks. |
| Current readback | Same explicit root binding, independently authenticated selected definitions/originals; a historical completion is still not current evidence. |
| Restart / transfer | Authenticate supplied original and native bytes anew; missing/wrong native bytes refuse. A different engine needs reviewed re-admission. No process cache is portable authority. |
| Changed native alias while leased | Same-path byte edits do not alter the approved executed image. Unpin/restart must authenticate the alias and refuse changed bytes. Resolved-path/symlink substitution still refuses. |

Retirement: project-only native binding in semantic preparation is replaced by the
shared current-owner binding; existing publisher/export/view consumers carry it.
No mutable validator is retired: it is the required default and unsupported-host
fallback. No implicit admission is allowed. Wider reanalysis and explicit metadata
migration must preserve the authority descriptor rather than refresh its identity.

The paired public raw 0/64-routine witness includes real call-effect withdrawal,
independent current source views, clean analysis, exact inverse and restart. It
retains full raw-original currency. Existing disk authority tests retain actual
mmap/replacement, interrupted admission, conflict/disjoint foreground, frozen
independent assembly/media and exact receipt controls. Measurements and final
source pins are in `docs/validation/restore-input-custody-v1.json`.

Open gates remain strict routing/metadata growth, allocation ceilings, 250 ms
usable workflow and general mutable-path bulk authentication. This is an explicit
owned-tool slice, not a default switch or general fast mutable guarantee. Native
memory high-water/cache-miss changes are not claimed; no new native allocation
layout or engine build is part of this change.

### Regional solve epochs: one synchronous node workspace (after ff1c381f)

The ordinary active save performs a before/after solve for the caller, an
accepted call-prefix solve for each entry-reader boundary, and a before/after
solve for its reader. Four canonical source captures check/replace both owned
contributions. The old caller effect partition and nominal expressions are not
an authenticated fixed-point packet: they cannot supply all must-joins, misses,
source lookups and input-dependent effect observations. This change therefore
retains both epochs and all captures. Reusing rendered old source as if it were
the old solver state would discard a safety proof; that shortcut is rejected.

The shared native region handoff now owns one exact-sized contiguous node buffer
across its two epochs. Each graph borrows it exclusively, resets all live fields,
and returns it before its lookup/graph arena is destroyed. No policy, successor,
origin or value is reused. The second epoch reuses capacity only. The buffer is
freed on every success/refusal; it cannot outlive the synchronous call, attach to
a listing or become checkpoint authority. Both producers still use the existing
solver, transfer, joins, emitter and atomic publisher.

| Actual storage | Owner / lifetime and traffic |
| --- | --- |
| Original Python bytes and accepted instruction/entry arrays | Existing current revision and synchronous FFI borrower. No new original copy or admission route. |
| Decode/object/fact arenas | Existing selected native call; coordinates and authenticated call-target instructions unchanged. |
| `M68kRoutineNodeWorkspace.nodes` | One contiguous `N * sizeof(M68kRenderTypedFlowNode)` requested payload; native call owns/frees it, epochs borrow exclusively. No per-cell/per-visit allocation or retained cache. |
| Typed input/output packets | Same by-value node representation, preserving loop snapshots. Reset touches the common prefix and three counts; constructors must initialize each newly live slot. Inactive tails are unspecified and unobservable. |
| Platform/control fields | Fully reset each epoch; no reuse of old scalar/hardware results. Edges, roots and lookup pointers are reconstructed under the candidate policy. |
| Old typed-access rows and effect partition | Existing bounded before-result copies retained until source comparison/candidate transfer finishes. They are still required; no unproved import substitutes for the old solve. |
| Graph/lookup scratch and canonical output arrays | Existing arena/request lifetimes. Peak graph **capacity** includes arena high-water before rewinds; retained owned requests, live typed bytes and allocator request totals are separate. |

Retired normal transformations: repeated per-epoch node-buffer allocation and
whole inactive typed-tail zeroing in node construction/reset. There is one node
layout and one transfer; the default graph allocator uses the same initializer.
No semantic seed, unknown-effect or publication guard is relaxed. Native engine
identity changes require fresh reviewed admission; old roots are not relabelled.

Limits: node reservation remains 77,520 bytes per instruction, including two
33,712-byte typed packets. The existing counter-loop retention code snapshots
nodes by value; right-sizing those packets requires a shared snapshot/value
interface change, not pointer substitution. This slice removes repeated requests
and initialization traffic but does not claim to solve dense live capacity.
Graph payload high-water is measured; it is not whole-process allocator peak or
hardware-cache evidence. Prefix solves, four captures, strict routing growth,
absolute allocation ceilings and 250 ms usability remain independent gates.
The public 0/64 raw pinned-tool and disk sealed-media/tool witnesses use the same
ordinary operation; mutable safety/widening tests remain separate controls.

Final engine `346382d5…`: the pinned raw/sealed disk 0/64 cohort passes all four
cases, with flat 481 native requests / 3,323,857 requested bytes for the same
eight owned instructions plus one authenticated call-target record. Parent raw0
was 491 / 3,955,183. The first cut saved 14 requests; complete clear/high-water
accounting adds four requests / 5,160 bytes, included in the final totals. Typed
copy traffic remains 134 calls / 812,576 live bytes; no semantic solve was omitted.
Across the two sequential bundles, live typed state is 97,024 bytes against
539,392 reserved bytes. Counted reset stores are 679,168 bytes against 3,775,744
bytes for full-capacity clears at those same reset sites. Graph payload capacity
high-water is 444,800 bytes for the five-node caller and 270,160 for the three-node
reader; these sequential peaks must not be summed or called process peak.

Three unobserved normal-server/CLI cycles per cohort give durable medians
0.481–0.715 s and usable medians 0.637–0.909 s, stopping after both current views.
Foreground medians are 0.195–0.225 s; this does not qualify the complete 250 ms workflow. The earlier 07c225e0 disk64 foreground median of 0.251 s remains separately recorded. These include
actual CLI requests/status polling, not a transport substitution. Server-process
CPU is recorded separately and excludes CLI-child CPU. No matched before/after
latency win or hardware cache claim is made.

Safety/locality controls pass 23 cases, including an eleven-node loop/outside
reader with independent code/storage growth, poisoned tails and 0/1/31/32 live
cell bounds, by-value loop snapshot preservation, missing/wrong-thread allocation
counter negatives, mutable unknown/alias widening, concurrent annotations and
real conflicts. One independent frozen native/vasm disk oracle passes. Unchanged
historical controls remain red: 374 versus 350 requests for fourteen nodes
(previously 386), and 51 versus 49 for the call-prefix provider. No thresholds,
source guards or fallback classification changed.

The test-first baseline failed on actual 3,955,183-byte repeated allocation cost.
One disk fixture repair removed an unintended member selector from a project-wide
admission request; its production refusal remains intact. Final four-case timing
qualification took 72.74 s; the independent safety and bounds/byte cohorts took
118.64 s and 31.82 s. Native iterations included one failed missing-include build
and four successful builds for workspace, initialization accounting, corrected
arena high-water accounting and the reviewed stack-slot initialization fix. There was no unchanged-engine build or integrated
matrix run. Full pins, counters, red observations, focused commands and limits are
in `docs/validation/restore-regional-workspace-v1.json`. Private media, targets,
Pandora, defaults, main, pilot and merge remain untouched.

Review found that the existing new-stack-slot constructor did not clear an absent
`memory_base`, although the update branch did. A focused test compiles the actual
transfer translation unit and demonstrates stale inactive memory-base revival;
the constructor now clears that field explicitly before publishing the slot.
Two initial test values were not useful native payloads and failed before the
intended assertion; the corrected control fails on the actual stale field. The
focused red/green costs 7.88/8.07 s after those test setup repairs. This is a
pre-existing counted-tail hazard made mandatory to close by sparse resets.

The preceding 07c225e0 results are preserved as superseded evidence. After this
real correctness fix, fresh fixtures on 346382d5 repeat the four cohorts and 23
safety checks, and one final frozen proof; no old-engine proof is presented as
current. There were two frozen oracle executions in total, one superseded by the
fix. The eleven-node loop cohort protects semantic/work behavior under unrelated
growth; matched before/after throughput and isolated process allocator peak for
that broader cohort were not measured. No cache-miss claim is made.

### Snapshot/value cut: compact batch rejected (after 06d514cf)

A tested snapshot/restore prototype removed by-value maximum packets from the
counter-loop retention and incremental-SCC before-image call sites. One owned,
aligned allocation held a stable-ID directory and live typed-cell records;
control/platform values were complete, graph identity was checked, every restore
destination was validated before writes, and nested owners did not alias. Dense
saturation naturally admitted a direct const view. It used the existing transfer
and joins, not another analyzer. No per-cell allocation or hidden heap sort was
used. The trial integration is **removed**, not another normal lane. The rejected
implementation exists only under `tests/fixtures/native_snapshot/` as executable
evidence; production readers/writers and the native binary are restored exactly
to 06d514cf / engine `346382d5…`.

The candidate passes live-capacity/ownership tests, including all 125 combinations
of 0/1/8/31/32 cell counts, poisoned inactive tails, nested capture/restore, wrong
graph/candidate, omitted and duplicate selection, and over-limit refusal. That is
not evidence that compact primary nodes are qualified. The working node remains
77,520 bytes, and a batch capture used as a mutable graph rewrites other records
when one value changes. Both resource gates remain executable reds.

The decisive cost witness compiles the actual native typed join and stack-value
constructor and compares the old retained by-value image with the compact batch.
There are 32 nodes, 100 rounds, five alternating-order samples per density; both
run the same native work and restore exact live values. It is a retention-kernel
comparison, not a replacement workflow or whole Restore benchmark.

| Live cells per domain | Dense retained bytes | Compact retained bytes | Dense / compact payload copies | Median dense / compact CPU |
| --- | ---: | ---: | ---: | ---: |
| 0 | 2,480,640 | 713,472 | 496,128,000 / 213,811,200 | 38.90 / 8.88 ms |
| 1 | 2,480,640 | 768,768 | 496,128,000 / 230,400,000 | 38.25 / 10.09 ms |
| 8 | 2,480,640 | 1,155,840 | 496,128,000 / 346,521,600 | 41.76 / 21.46 ms |
| 31 | 2,480,640 | 2,427,648 | 496,128,000 / 728,064,000 | 49.83 / 60.71 ms |
| 32 | 2,480,640 | 2,481,408 | 496,128,000 / 496,128,000 | 50.39 / 49.21 ms |

At near saturation, saving 2.1% of retained capacity costs **46.75% more payload
copies and 21.8% more median CPU**. These payload counts exclude the additional
directory/identity work recorded separately, so the loss is a lower bound. Both
have one retained allocation and zero steady native allocation requests. Fully
saturated direct views remove unpack traffic; their timing difference is small
and unstable across the exploratory/final samples, not a performance claim.
Changing a density threshold to force this table green is rejected.

The existing, matching-engine ordinary raw0 receipt also limits the speed claim:
its four regional phases total 2.615 ms CPU while the instrumented semantic job
route is 579 ms wall, lock hold 74.5 ms, and filesystem sync 85.0 ms (including
59.3 ms index sync, not an additive extra). Those are different/nested clocks and
cannot be subtracted into an invented residual. Call-prefix, capture, validation,
serialization, persistence and observation remain; ordinary active regions do not
use the retained loop/SCC before-image path trialed here. The saved unobserved
usable medians remain 0.637–0.909 s. This prototype therefore provides no ordinary
save improvement even where its sparse retention kernel wins. No new stopwatch
claim is based on comparing a kernel against a client request.

The exact missing shared boundary is a borrowed live-value **read interface**.
`typed_state_equal`, `typed_state_merge_into`, `typed_flow_instruction_input` and
incremental effect comparisons currently consume a full `M68kRenderTypedState`
or node address. Compact records must materialize a working node even for an
immutable read; near-full records therefore pay capture + read materialization +
restore. By-value retention pays capture + restore. A smaller container cannot
remove that extra traversal. Before primary-node adoption, the same native
comparison/join kernels must consume checked core/cell spans directly, while
mutation/transfer owns a bounded working value and explicit commit. Stable-ID
mutable storage must update one owned value without a whole-batch rewrite. That
is a common value-access/ownership change, not another dimension or cache tweak.

| Audit / retirement item | Disposition / exit proof |
| --- | --- |
| Trial loop/SCC compact-batch integration | Rejected and removed after measured near-dense regression; no alternate native path/flag retained. |
| Raw by-value snapshots in `m68k_counter_relative_loop.inc` and `m68k_typed_incremental.inc` | Still present and explicitly open. Retire only with common view-aware joins/comparisons, exact nested restoration and bounded mutation, plus sparse/near-dense capacity/traffic and ordinary workflow gates. |
| Full working-node consumer API | Replace before compact primary storage. Existing callback/value origins, unknowns, negative imports and by-value lifetime law remain mandatory. |
| Prototype fixture | Test-only rejection/negative control, never input authority, native cache, persistence reader or production renderer. |

`tests/test_native_flow_snapshots.py` gives **3 passes / 2 resource reds** in
15.66 s. The first red baseline proved actual maximum-capacity retention, not
missing instrumentation. After rejection, source and the executed native tool
hash match the already-qualified parent exactly, so its raw/disk 0/64 current
save/readback, absolute 374/350 and 51/49 failures, concurrency/inverse and frozen
byte evidence remain the baseline in `restore-regional-workspace-v1.json`.
They were not rerun or counted as new candidate passes. No candidate whole-normal
workflow or dense real-project throughput is claimed; the near-dense kernel is
a rejection counterexample, not game evidence. Its failed traffic gate stops
further broad qualification. No new admission/migration, private input, target,
full suite, default or merge work occurred. Two native build invocations were
needed to trial and then exactly restore production; no unchanged build or
independent disk rebuild was added. Exact samples, CPU/wall spread, identities,
commands and remaining gates are in `restore-flow-snapshot-decision-v1.json`.

## Publication ownership and matched save timeline (2026-12-12)

The compact-snapshot experiment remains parked. Its prerequisite is a direct
live-value read interface, and the rejected retention kernel is not on this
ordinary active-save path. This pass instead follows the same explicit pinned
raw/sealed disk operation through the existing server, worker, publisher and
current reads. No native build, authority change, storage format or writer was
added.

The initial raw profile at `67d8d127` found five publication bindings rebuilding
structural keys for the same immutable DOM and request-owned object sets:
31,208 recursive identity calls, 96.7 ms inside binding (profiled), alongside
101 ms in 158 filesystem barriers. The native region and prefix calls together
were under 10 ms; query/snapshot setup was also small. Barrier counts in that
instrumented first-use profile are not a steady-save comparison. All spans in
the new witness have explicit same-thread nesting and exclusive self time;
end-user clocks use a separate nonoverlapping partition. Nested commit, stage,
serialization and barrier durations must not be added together.

The shared replacement is ownership, not another memo table. `freeze()` certifies
closed JSON-compatible `FrozenDict`/`FrozenList` pages while building the existing
DOM and shares already closed values instead of cloning them. Certification is
an accounted slot, not portable metadata. Ordinary mutators, attribute changes
and reinitialization refuse. Shallow/manual wrappers and unsupported values
retain the structural/fail-closed path. A publication key holds a strong reference
to a certified page. Its scope is the existing `_PublicationProof` local in
`ScopedComponentUpdate.commit`, not another revision cache. Eviction cannot
invalidate a held page. Request-owned consumed/written sets have frozen descriptor
values and a mutation generation; additions/removals invalidate the proof while
a repeated identical admission does not. Mutable envelopes still bind by value.
Final HEAD, original/tool and actual consumed/written byte authentication are
unchanged, including after staging and disjoint composition.

| Buffer / record | Owner and lifetime / movement |
| --- | --- |
| Parsed immutable page | Existing bounded resource pool and active operation leases. One closure check during construction; reused pages are borrowed without another DOM. Slot capacity is included by existing `retained_size`. |
| Publication owner reference | Small request-local wrapper, strongly retaining exactly the page/set named by the proof. Released with the commit proof; never persisted or used as a cross-request digest. |
| Object descriptor set | One `ObjectAccess`, existing operation scope. Frozen two-field descriptors, a version slot, no per-check tuple tree. Every backing file still enters the final guard. |
| Mutable proposed/expected envelopes | Existing publisher/reducer ownership. Recursively bind contents; no constant-time assertion about mutable values. |
| Native workspace / source output / durable objects | Unchanged owners, capacities and bytes. This pass does not close native allocation, routing, fsync or metadata-growth gates. |

The old recursive reboxing path is retired for certified pages and these owned
sets in **all existing publisher callers**. It remains necessary for mutable or
uncertified inputs; it is not a second normal workflow. No admission migration
is required: source bytes and schema are unchanged, and closure is derived again
after authenticated parsing. The fixture's initial certification cost is
explicitly measured rather than hidden in a proof-key speed claim. Hardware
cache misses and total allocator event counts were not measured; Python traced
live/peak bytes and deterministic construction counts are different metrics.

`tests/test_restore_save_timeline.py` uses the real one-shot CLI and existing
normal CLI stdio session on raw/disk at 0/64 unrelated routines. One admission
per cohort is followed by a recorded first-use save and repeated balanced
withdrawal/rejoin + comment transactions. It records initial current inspect,
submit-to-ack, ack-to-historical-durable-observation, and both authenticated current
views separately. The actual publisher end is also recorded: historical job
completion is never presented as current evidence. Every iteration checks actual
operands/comment and exact inverse; a fresh process checks revision and complete
package equality afterward. The matched control runs the exact parent's pure
identity reducer inside the same current runtime. It isolates this boundary;
it is **not** a claim about full parent-versus-candidate application startup.
Both modes pay current certification and identical durability protocols.

See `docs/validation/restore-publication-ownership-v1.json` for exact samples,
first-use costs, stage/self/CPU time, barriers, actual component authentication,
transport remainder, memory controls, source identities and reproducible commands.
The unmodified 250 ms contract remains open wherever a cohort misses it; cold
one-shot, mutable checking, strict metadata/routing and absolute native allocation
reds have not been reclassified.

| Audit / retirement item | Disposition / closure evidence |
| --- | --- |
| Recursive publication boxing of closed pages and owned descriptor sets | Replaced at the existing shared proof boundary. Negative controls pin mutable/shallow values, owner/root changes and all supported set mutations; normal staged guards still authenticate bytes. |
| Dense native snapshot redesign | Parked with direct-live-value prerequisite above; no follow-on opcode/capacity tuning. |
| Two old paired publication timing assertions | Still red on exact parent and candidate: observer hooks obsolete `scopes.window` and never records native start/end. Not counted as timing passes or silently repaired here. |
| Portable review-note root seed | Still red on exact parent and candidate: `policies` referenced before assignment. Product defect, outside this ownership change. |
| Whole-output/object retention, fsync and current-read authentication | Kept unchanged. Further architecture changes require their own discriminating lifecycle/work contract, not a barrier reduction inferred from this result. |

Final matched live-session medians (milliseconds; same current runtime with exact
parent proof reducer versus borrowed-owner reducer):

| Cohort | Durable old / new | Both current views usable old / new |
| --- | ---: | ---: |
| raw, 0 unrelated routines | 236.0 / 219.6 | 259.6 / 246.9 |
| raw, 64 | 246.8 / 233.5 | 275.9 / 258.0 |
| sealed disk, 0 | 286.2 / 251.4 | 316.3 / 281.9 |
| sealed disk, 64 | 266.1 / 239.0 | 306.1 / 271.6 |

This is a useful reduction, **not** full latency qualification: three of four
new live usable medians still miss 250 ms, and one-shot CLI usable medians remain
561–592 ms. Steady raw saves retain 19 new immutable objects, 21 file / 40 directory
barriers; disk retains 24 objects, 27 / 42 barriers in both modes. These observed
barriers include the measured operation, not merely object-file syncs. No barrier
is skipped or moved out of observability.

The 222-container memory control reduces a proof pair's median traced peak from
359,648 to 368 bytes; it does not claim total process peak or allocator counts.
The page graph itself is 54,705 versus 52,929 charged bytes (slots replace empty
attribute-dictionary capacity). Initial certification takes more CPU in the
small traced construction control, about 1.1 versus 4.3 ms in the separate probe;
exact final samples are in the receipt. That cost is not waived: real matched
save sessions pay it in both modes, and final worker profiles show 11–15 ms in
freeze including closure checks. The final raw diagnostic has 5,484 recursive
identity calls rather than 31,208; remaining mutable-envelope/index work is still
visible. Profiled wall times are not used as unobserved latency passes.

Final focused qualification: **52 distinct passes**, including 6 timeline,
26 existing publication controls, 7 ownership/memory controls, and 13
crash/concurrency/frozen controls. The three reproduced parent reds above remain
separate. The one final independent media oracle reassembles Main, overlay and
palette with native and vasm, verifies placements and all original media/opaque
bytes, in 0.799 s. It is not an edit precondition.

Process accounting: zero native compiles, zero integrated runs, one final frozen
media run. The initial matched fixture used an unsupported `citation` parameter;
47.83 s plus two narrow probes failed before intended semantics and gave no
implementation credit. It was corrected to the existing atomic comment command.
An 80.53 s matched run established first-use/steady separation; final source was
then requalified in 93.07 s after the constructor-mutation guard. Final publication
safety (97.00 s) and crash/concurrency/frozen (88.19 s) ran independently in
parallel, after all stopwatch samples. Exact-parent reproduction of the three old
failures took 42.08 s. General fixture/native admission was not separately timed;
explicit custody admission, session launch and first access are in the receipt.
No repeated render or media rebuild was inserted into the save loop.

## Transaction-owned child durability contract (after fb8ea175)

The next boundary is the lifetime of an existing `durable_objects` construction
scope, not a new batch file, locator/index or second authority. In the normal
active raw save, the new executable gate observes **37** object-directory barriers
for one affected transaction, including repeated barriers for already durable
names. It fails at the intended one-name-barrier assertion after correct changed
operands and actual HEAD publication; file-before-rename and names-before-HEAD
are independently checked by the existing observer.

Proposed primary protocol: `object_access(root)` owns both the authenticated
read/write set and its pending immutable child names. Each newly created object
still flushes and fsyncs its own file **before** rename. The same existing grouped
scope records directory debt; nested constructors borrow it. `_persist_manifest`
must drain that debt **before** persisting any parent manifest. Manifest file and
root directory barriers remain, followed by the existing final byte/input/HEAD
guard and atomic HEAD replacement/directory barrier. A debt-drain failure cannot
publish. A pre-manifest abort leaves only unreferenced immutable names; retry
registers/rechecks existing names too. Nested different owners have separate
debts and must each drain before their parent can name them. There is no periodic
flush, hidden background durability or changed lookup protocol.

No encoding migration is needed: object hashes, root records, lookups, export and
old frozen revisions are unchanged. The old per-constructor path remains only
for construction without an owning object-access transaction, explicit admission
and compatibility. It is not a new ordinary writer. Qualification must include
normal raw/disk 0/64 changed-set counts, actual file and directory barriers,
old/new bytes, interruption/reopen and intentional loss of unsynced contents AND
unsynced names. Matching clocks must finish after both actual current views.
The existing 250 ms, strict metadata and absolute allocation gates do not move.

Separately: review-note/root coverage is restored by importing the policy helper
at the shared rederivation boundary, including the complete-empty type-input
case. The two stale timing observers now gate the actual shared native regional
producer, with its actual input/node/visit counters. They no longer attribute a
competing semantic worker's activity to the held job. The old decoder-candidate
metric belonged to the retired window adapter; its replacement explicitly names
accepted inputs and native nodes, never fabricates decoder work. Existing 51-file
barrier, proof-derivation and actual four-visit assertions stay in force. Native
gated disjoint/conflict and missed-observer controls must qualify this separately
from the new durability result.

Implementation note: a disk component root and project root share an object
folder but have distinct child-dependency phases. The first draft witness's
single-barrier-for-the-entire-disk assertion was too strong; it now requires
exactly one barrier for each actual parent manifest with new children, and zero
when there are none. The original raw red remains 37 versus one. No historical
metadata/allocation/latency threshold changed. A second name barrier can also
legitimately make a deliberately skipped first barrier durable; the power-loss
negative therefore omits all object-name barriers, not just an earlier barrier
that a later real sync repairs. Contents and names remain separate negatives.

Fresh review caught a real nested-ownership defect in the first candidate: a
builder for B could hide the directory debt of an outer A when A persisted a
root. Its executable red is `test_parent_root_drains_its_own_names_inside_different_owner_scope`.
The existing context stack now carries parent scope ownership; a drain finds the
requested root through that stack and clears matching paid debts, including
A→B→A. This is operation-local nesting, not a retained object locator or another
store. No per-object payload/batch buffer is retained. One pending directory set
and parent pointer per owning scope replaces repeated temporary constructor
scopes; visited debt follows actual nested owners, never the project manifest.
The `objects_durable` fault callback also explicitly drains before reporting that
boundary; its promised meaning is preserved rather than silently renamed.

| Existing path | Disposition / proof |
| --- | --- |
| Per-constructor name barrier during a normal `object_access` write | Retired: nested constructors borrow the transaction; the existing manifest constructor drains before root persistence. Per-file content barriers remain. |
| Unowned/explicit construction | Keep its existing grouped-scope exit barrier. Library/admission callers have no pending transaction/publisher to own that debt. Same reader and encoding, not an alternate operational writer. |
| `prepare_update` policy import inside the possibly empty type-input loop | Removed; one import at the shared rederivation boundary serves type and routine proofs. Portable note→new root→changed shape→reopen/inverse is exercised. |
| Ordinary-loop observer on retired `scopes.window` | Removed; actual shared `region_bundle` is gated. Input count/native nodes/visits replace the unavailable legacy decoder-candidate metric explicitly. 51-file-sync and four-visit checks remain unchanged. |
| Global observer ownership for competing workers | Replaced by one claimed worker/thread-owned observation. A genuinely conflicting foreground semantic save cannot overwrite the held job's measured native/commit result. |
| Root resealing/current snapshot assembly | Still present; not bundled into this protocol change. No current read is replaced by a historical completion, and final mutable authentication is unchanged. |

Final qualification and limits: all **37** publication/ownership checks pass,
including the three previously red cases and the new real native-gated
independent-note / changed-input-conflict control. Lifecycle qualification gave
**33 passes / 1 pre-existing flat-migration failure**. The latter reproduces on
exact `fb8ea175` in 0.87 s: `import_current` incorrectly opens a historical flat
checkpoint as a component parent. The migration-only reader now authenticates
its actual flat schema/revision/original before the existing importer; component
parents keep their normal validation and source-route custody. No flat writer is
restored. Focused migration/export qualification gives **7 passes**, including
wrong payload, revision, schema and same-size wrong-original refusals, fresh
export and inverse. This last repair is outside the timed ordinary save path;
its final focused evidence is separate from the earlier protocol clocks.

The new name-durability gate passes at raw/disk 0/64, requiring one object-name
barrier before the component root and another before a disk project root. The
independent final protocol oracle reassembles all three synthetic canonical
owners (native and vasm), preserves overlay/placements/opaque bytes and matches
all original media bytes in **0.555 s**. It was run once, before the separate
migration-only reader repair; no engine, emitter, ordinary publisher or output
representation changes in that repair. Direct process death at all four publish
boundaries, held old readers, failed name barrier/retry, content/name-loss
negative controls and guarded current readback all pass.

Matched final existing live-session medians, constructor scopes → transaction
ownership (milliseconds):

| Cohort | Foreground ack | Historical durable observation | Both authenticated current views usable |
| --- | ---: | ---: | ---: |
| raw, 0 | 37.0 → 35.2 | 223.3 → 214.8 | 248.5 → 239.1 |
| sealed disk, 0 | 37.6 → 39.0 | 225.6 → 229.8 | 264.4 → 261.7 |
| raw, 64 | 42.0 → 110.0 | 284.1 → 413.4 | 326.6 → 456.9 |
| sealed disk, 64 | 45.7 → 43.1 | 254.8 → 238.3 | 292.7 → 276.5 |

**There is no end-to-end latency win across the cohort.** Three usable medians
still miss 250 ms; raw64 is worse. The earlier matched run was mixed too. Both
runs and CPU/wall spreads remain in the receipt, not selected best samples.
One-shot CLI usable medians remain 598–1043 ms on this final run. Steady directory
barriers are deterministically 40→3 raw and 42→5 disk, while every file barrier
(21 raw / 27 disk), new-object count (19 / 24), changed components and actual
consumed/staged authentication bytes are identical within each pair. The
protocol is retained as one simpler shared ownership/durability boundary with
less actual I/O and no format/lookup cost, **not** credited as a 250 ms or strict
metadata pass. It does not solve repeated current assembly or final checking:
raw64 final binding-check time and worker CPU both remain high. There is no
causal diagnosis of that variation from this experiment and no follow-on timing
patch here. Hardware-cache/process-peak/allocation improvements are not claimed.

Process accounting and exact commands/source identities are in
`docs/validation/restore-transaction-durability-v1.json`. Zero native builds,
zero integrated runs, one full independent frozen media comparison. First
coverage repair qualification took 61.54 s. Focused protocol/observer feedback
and its two fixture corrections precede the 83.01 s matched run; the nested-owner
red/green took 1.16/1.38 s, then the corrected protocol matched run took 93.73 s.
Final publication and lifecycle safety took 177.32/200.63 s in parallel, after
all stopwatch work. Migration-only red/repair/export evidence took under 5 s.
All production defaults, mutable authority, strict growth and absolute native
allocation controls remain unchanged/red as previously qualified. No full
replacement, cold one-shot, disk-authority-default or private-game gate is closed.

## Authenticated root selection and one prefix query plan (after 5877242d)

The raw64 timing regression was investigated before changing production. Six
**isolated interpreters** ran the same complete public CLI/live workflow, first
with exact `fb8ea175` production and then exact `5877242d`, in parent/candidate /
candidate/parent order for raw64, followed by raw0 controls. Each used the same
fixture/engine, one admission, a separately recorded first-use transaction and
three repeated edit→historical durable observation→two current views→inverse
cycles. Live raw64 usable medians were **268.4 / 262.0 / 259.8 / 325.3 ms**;
raw0 parent/candidate **270.7 / 231.3 ms**. Cold CLI medians were respectively
586.5 / 613.2 / 604.0 / 567.0 and 594.5 / 554.7 ms. This does not reproduce an
attributable raw64 live regression from directory ownership. It also does not
prove cold CLI improvement. Files were restored between isolated runs; no native
build or default change was involved.

The new trace found six current facades per operation, totaling only **3–5 ms**
in snapshot construction. A root cache or another snapshot adapter is therefore
not justified by the dominant cost. The actual shared hot boundary was prefix
selection in `OwnerIndex._iter_items`: the raw64 worker profile recorded 29,718
predicate calls and **142,177 generator calls/resumptions** repeatedly searching
the complete requested-prefix vector at routing branches. The discriminating
selected-query red visits 171 prefixes **661,732 times**, although its returned
rows are already correct. This is CPU/temporary-generator work, not a measured
new native allocation or cache-miss claim.

The replacement is one operation-owned selection plan inside the **same primary
walker**, used by policy/definition-family inventory, namespace/absence proofs,
source inputs and publication dependencies. It normalizes the requested byte
prefixes to a sorted prefix-free tuple once. A predecessor/successor binary
search then proves overlap with each actual routed prefix. `None` (all), empty
vector (none), empty prefix (all), overlapping requests and absence remain
explicit. Canonical node/depth/leaf ownership checks, authenticated reads,
traversal order and the existing writer are unchanged. No saved format, new
index, side store, per-node cache, admission or migration is introduced. The
old repeated `any(...)` vector scan and its generator are removed. A query still
visits all nodes genuinely required by its coverage; broad queries remain broad.

A separate root-binding control exposed a correctness hole: normal raw **and**
disk inspect could return after its component manifest was changed at capture.
`CurrentDefinitions.open` read JSON directly, outside the existing operation's
final consumed-file check. Both normal-route tests were red with no refusal.
It now reads that exact revision file through the same `OperationFrame.read`
used by its children. Schema, revision/seal, owner/source context, original and
native identity checks remain. The final guard detects root mutation, including
same-size corruption. This deliberately **adds** selected-root authentication;
it does not conceal verification or turn a historical completion into a current
read. Direct immutable held views retain their explicit snapshot contract.

Binding/lifetime contract:

| Boundary | Authority / lifetime |
| --- | --- |
| Normal current request | Atomically resolves published HEAD, authenticates its exact component root and selected inputs in the existing request frame; response and locators name that captured revision. No promise that an unrelated writer cannot publish a newer HEAD while the read runs. |
| Next current request | Resolves current HEAD again; an old expected revision refuses. Disk project and canonical-owner/locator revisions remain distinct and are tested separately. |
| Publication | Existing off-lock derivation, locked fresh HEAD/dependency reconciliation, final byte/root/input guard and one atomic publisher. No guard or barrier removed. |
| Frozen view/export | Owns the explicitly selected immutable revision; independent rebuild still authenticates its inputs. It is never used to certify a different revision as current. |
| Prefix plan | One tuple of borrowed byte prefixes per query; sort/set/minimal-list scratch dies at construction. No per-branch generator, persisted record or cross-request authority. Extra storage is O(requested prefixes), not owner size. |
| Component-root bytes | One extra immutable raw file binding per consumed root in the existing frame, released with that frame. Normal root JSON is still parsed/validated; a 3 ms snapshot cost was not a reason to add retained whole facades. |

The deterministic held-read test gates a real inspect after source capture,
finishes an independent comment before release, verifies the old response keeps
its exact old project/owner identity, requires refusal on the next stale current
request, then observes and undoes the saved comment. Root corruption after
capture refuses on raw/disk. Existing real semantic conflict/disjoint, wrong
input/owner/absence, abort and reopen/inverse controls remain in qualification.
The first disk test conflated its locator owner revision with project revision;
that observer was corrected to assert each against its actual prior counterpart,
not to weaken stale-root behavior.

Final heavy work observation (raw64, both modes, actual entire request):
**892,026 object-hash bytes, 311,200 parsed object bytes, 12,572 index lookups**,
and **12,280 component-root authentication bytes** in each mode. These are not
latency samples. The new work observer counts the added root bytes explicitly.
A copied-global parent-method control originally bypassed 96 observed EMPTY-node
lookups; it now binds live module helpers, and both sides count all 12,572. No
counter exclusion or missing-node read was treated as a saving. The selection
vector witness is now **171 / 171**, and authenticated read volume/node visits
stay unchanged. Strict metadata growth and absolute native allocation gates are
therefore **not closed** by this CPU improvement. Native state/arena copies and
layout remain unchanged; total allocator, memory-peak and hardware-cache gains
are not measured.

Unprofiled same-current-runtime control (exact old primary walker versus new
plan; root authentication is common to both), existing live-session medians:

| Cohort | Durable observed old / new | Both current views usable old / new |
| --- | ---: | ---: |
| raw, 0 | 223.7 / 224.7 ms | 250.3 / 252.9 ms |
| sealed disk, 0 | 249.3 / 233.9 ms | 282.7 / 269.4 ms |
| raw, 64 | 245.2 / 230.8 ms | 276.7 / 261.4 ms |
| sealed disk, 64 | 289.5 / 237.1 ms | 327.0 / 275.5 ms |

**All four new usable medians still miss 250 ms.** CLI usable medians remain
555–677 ms. No equivalent-work timing claim uses the heavy observer/profiled
runs; no cold gate is replaced by live-session results. Both source and byte
parity, exact inverse/fresh reopen and the independent frozen media oracle remain
required. Details, hashes, exact commands, spreads, isolated runs and final
qualification are in `docs/validation/restore-root-selection-v1.json`.

| Audit / retirement item | Disposition |
| --- | --- |
| Repeated prefix-vector search at each authenticated branch | Removed at the common walker; one normalized query plan, all old storage and corruption/refusal behavior retained. |
| Component root outside the request's consumed-file guard | Fixed in the shared opener; extra actual verification bytes reported, no path-currency assumption or timestamp shortcut. |
| Whole current-facade cache / composed inspect | Not introduced; snapshot construction was not dominant. The previously parked composed-inspect patch stays parked. |
| Directory transaction ownership | Retained: isolated parent/candidate tests do not establish an attributable raw64 regression. No new barrier tuning here. |
| 12,572 lookups / strict metadata growth / native allocation and 250 ms gates | Still open. This change does not reduce unrelated metadata or native arena reservations and does not qualify the full replacement. |

Final focused qualification: **107 distinct passes** (53 index/ownership, 50
normal lifecycle/publication/guard, four unprofiled normal raw/disk cohorts;
the heavy work run repeats one of those four, not an extra unique pass).
The independent frozen synthetic media oracle assembles Main, overlay and
palette with native and vasm and preserves all placements/opaque bytes in
**0.484 s**. The raw/disk root-corruption and held-read/independent-comment tests
now pass, alongside actual stale semantic conflict, original/owner/absence,
same-size component corruption, failed barriers/retry, simulated name/content
loss and exact reopen/inverse. Old index/version and source-codec compatibility
checks remain exercised, not counted as legacy-only replacement credit.

Process cost: six isolated whole workflows plus one separately instrumented
parent/candidate work pair (~31 s each), one 17.25 s causal worker profile,
7.87 s red / 8.73 s first green controls, then one 85.98 s unprofiled four-cohort
qualification. Final index (79.99 s), lifecycle (270.05 s) and work-only observer
runs occurred after all stopwatches, independently where safe. The final work
observer rerun (48.69 s after the first 60.26 s) corrected the 96-call parent
observer omission; no product improvement is inferred from that correction.
Zero native builds and zero integrated runs, one final frozen media oracle.
Prepared fixture admission and first use remain separate; no per-edit full
render, whole-analysis replay, publication of outputs or hidden readback work.

### One operation-owned accepted policy proof (after 49fae832)

The strict normal raw/disk active/type save and both current views remain the
acceptance boundary. No current-facade cache, composed-inspect shortcut, native
build, alternate writer, input-authority change or integrated rerun was added.
The repeated work was not another snapshot constructor: one admitted exact
positive/negative/prefix policy assertion was reconstructed by preflight,
selected input construction and publication verification. The discriminating
raw/disk red opened nine primary/alias policy rows **three times (27)** for the
same immutable subject and read set. Global policy identity derivation also
opened whole families before discarding their identities through the existing
selected-proof filter.

The common checker now derives an immutable logical policy claim once within
its existing `OperationFrame`. Its subject binds store/canonical owner, complete
mutable header and immutable indexed manifest identity; its claim is the exact
complete read specification, not only positive keys. All original primary,
alias, prefix and absence checks still run on first derivation. Unsupported or
unframed subjects use that same original checker. Changed subject/read set
rederives or refuses. The frame retains every consumed physical path, and the
final byte guard plus publisher HEAD/input/conflict guards remain mandatory.
A same-size consumed-object mutation deliberately still permits borrowing the
logical result but **fails the final physical check**. Frame close clears claims;
a fresh operation must derive again. Returned values are read-only. This is a
request-owned proof, not a native artifact, persisted analysis or cross-request
result cache. Policy families already replaced by an admitted read set are now
filtered **before** deriving their global identities; exact logical dependency
maps are unchanged.

Ownership/cost ledger: the frame owns a small list of affected claims and their
frozen selected values until close. No native state or handles are retained.
Each call constructs the exact existing publication-subject identity and frozen
read specification; first derivation freezes its values. Claim comparison is
linear in the operation's distinct affected claims. No allocator count, native
capacity/peak, RSS or hardware-cache improvement is inferred from these Python
changes. A new `accepted_policy_row_loads` observer counts real construction;
no existing read/parse/hash counter was removed or narrowed.

Heavy full-work raw64 observation (not latency): semantic save row loads
**72 → 40**, index lookups **11,825 → 9,301**, stdlib serialized bytes
**288,435 → 284,927**. Actual semantic-save object hash/parse bytes remain
**563,820 / 189,728**, and constructed bytes **109,317**. Both separately
requested current views remain unchanged: **551 lookups**, **245,262 hash bytes**,
**90,722 parsed bytes**. Those are entire observed inspect phases (including
initial current read), not a claim that only one snapshot was requested. The
shared check is used by current reads, but this fixture has no repeated policy
claim within those reads; **no readback work improvement is claimed**.

The original strict end-to-end gate is **still red**, unchanged:

| Cohort | Hash bytes, 0 → 64 | Parsed bytes, 0 → 64 | Lookups before / now, 0 → 64 |
| --- | ---: | ---: | ---: |
| raw | 911,453 → 956,067 | 458,007 → 482,022 | 11,482 → 12,658 / 9,308 → 10,134 |
| disk | 1,022,409 → 1,067,036 | 520,333 → 544,354 | 11,863 → 13,039 / 9,689 → 10,515 |

Constructed bytes also remain **101,290 → 104,809** raw and
**103,669 → 107,187** disk. Saving repeated proof construction does not eliminate
unique routing records. In the semantic worker's residual hash growth, about
15.1 KB is index ancestry/routing, 6,990 bytes symbol-program routing, 4,190 label
routing, 2,794 expressions and 1,400 selections; smaller boundary/header changes
remain. The decisive primary-index control reads **5 unique objects / 2,215
bytes** for `touch`, versus **6 / 2,913** after adding 64 unrelated `touched_n`
keys. A second lookup in the same operation reads no new objects. Thus this
remaining counterexample cannot be fixed by memoizing the same proof again.

**Next coherent boundary, not adopted here:** the primary accepted-region
contribution must be the shared typed input/output/readback unit, including its
owned source, expressions/uses/declarations and complete imported selectors and
effects. The present global-family routes and variable selected headers couple
a small transaction to unrelated ancestors/siblings. Any replacement needs one
canonical versioned region/coordinate representation and one root transaction,
checked legacy admission, positive/negative/name completeness and exact source
parity. It must beat absolute cold reads, writes and admission cost before
retiring global-family materializers; no parallel lookup store, per-prefix cache
or fourth geometry trial is authorized by this result. The strict test and new
ancestry control pin this prerequisite; the representation is **not implemented
or qualified** in this checkpoint.

Unprofiled matched normal session, three repeats per mode/cohort (prior checker
and expand-before-filter sequence versus new common checker inside the same
current runtime; not a whole-parent cold comparison):

| Cohort | Durable median old / new | Both real current views usable old / new | New usable min–max |
| --- | ---: | ---: | ---: |
| raw 0 | 207.9 / 203.5 ms | 233.7 / 226.9 ms | 217.4–229.8 ms |
| sealed disk 0 | 271.9 / 239.1 ms | 311.4 / 279.5 ms | 261.6–279.7 ms |
| raw 64 | 220.1 / 197.9 ms | 247.4 / 228.4 ms | 224.5–241.0 ms |
| sealed disk 64 | 281.2 / 232.8 ms | 315.7 / 272.2 ms | 253.4–322.6 ms |

Raw live medians meet 250 ms on these samples; disk live and all cold CLI usable
medians remain red. New CLI usable medians are **622 / 646 / 578 / 661 ms** in
the table's order, with spreads and foreground clocks in the receipt. Admission
was 278–401 ms; session startup 882–1,096 ms; first authenticated access 18–56 ms,
all separate from repeats. Heavy observation is excluded from stopwatch claims.
Native absolute allocation controls remain open unchanged (including 386/350);
no native buffer/layout/copy improvement was attempted.

Final focused safety qualification: **58 passes**, two known callable-composition
cases deselected after **both failed on exact parent and candidate** at the same
`source_routine_boundaries/0000001c` conflict. They are genuine existing
composition gaps, not waived coverage or a claim of safe independent composition
for every callable edit. This run includes real disjoint/conflicting semantic
publication, wrong/stale/absence policy, consumed-byte corruption, mutation,
staging/interruption/retry, read-only migration and exact inverse/fresh reopen.
The final independent frozen synthetic disk oracle assembled main/overlay/palette
with native and vasm and preserved every media/opaque byte in **0.681 s**.

Retirement: the repeated identical logical derivation and expand-then-discard
normal sequence are replaced at their shared callers. `_derive_selection`
remains the sole checker for first/changed/unframed claims and the benchmark
control; it is not a second producer/writer. Whole-owner global routing adapters
remain explicit retirement work dependent on the primary contribution migration.
No callable-composition, strict metadata, native allocation, cold CLI, broader
semantic/disk or full replacement gate is relabelled green.

Process accounting: intended proof red 10.16 s; filter negative 5.36 s; strict
baseline 57.08 s; candidate policy/strict observation 115.89 s; exact-parent
composition reproduction 13.38 s; four unprofiled matched cohorts 84.67 s;
separate heavy work pair 45.89 s; final focused safety/frozen oracle 308.44 s.
The initial fixtures missed admission, the first filter assertion used a missing
keyword and one timeline collection had a syntax error; these repair iterations
are not acceptance evidence. Zero native compiles, zero integrated runs, one
final frozen media proof. Exact commands, source/engine hashes, all stopwatch
samples and retained reds: `docs/validation/restore-policy-claim-v1.json`.

### Primary region packet: implemented, tested, rejected (after dffd4899)

**This encoding is not adopted.** The actual implementation is preserved at
`baa4fc29`, with inherited-view publication safety at `0c7f5e6c`. Active production
files are restored byte-for-byte to `dffd4899`; no candidate reader, serializer,
writer, facade, schema flag or pool-charge change remains on the normal path.
This is a failed representation qualification, not another completed fast lane.

The prototype moved uniquely owned instruction/source cells into the existing
routine boundary object beside its unchanged typed imports/proofs. Versioned
`accepted-region-cell-v1` family routes became views of that exact owner/revision,
not independent payloads. A region owned its instruction cells, complete-empty
expression/use reservations, derived dependency rows and one existing storage/
effect contribution. Declarations and namespace definitions remained imports.
Control facts/requests retained their conservative owner contribution; no guessed
per-region producer/refcount was introduced. Existing input/backend/member/disk
binding, positive/negative/prefix policy checks, opaque-domain barriers, one native
solver/emitter and one atomic publisher remained. Only unique closed instruction
regions were admitted; this did not qualify general layout, code/data, alias,
indirect-call, arbitrary SCC or cross-owner changes.

One checked migration plus the real raw/disk CLI successfully performed field
rename, call-result withdrawal, current source lookup, fresh process reopen,
clean full semantic/source agreement and exact inverse. Unit-owned output used
one final region put instead of the old per-cell payload puts. Selected native
input and current view consumed that same primary data. This was real propagation
at the original eight instructions, not a comment or dispatch-only result.
Migration retained every old logical proof field; no digest was refreshed.
Wrong region, same-size consumed-unit corruption and byte-only unbound readers
refused. Normal cold/live clocks still used the existing server/session and CLI.

The strict paired work test rejects the design (same safe prototype runtime,
same original/candidate/native, same normal save plus current reads):

| Cohort | Hash bytes old / packet, 0 → 64 | Parsed bytes old / packet, 0 → 64 |
| --- | ---: | ---: |
| raw | 911,453 → 956,067 / 1,244,769 → 1,288,779 | 458,007 → 482,022 / 520,762 → 544,096 |
| disk | 1,022,409 → 1,067,036 / 1,356,037 → 1,400,054 | 520,333 → 544,354 / 583,407 → 606,746 |

Raw lookups were **9,252 → 10,078** old versus **10,742 → 11,543** packet;
disk **9,633 → 10,459** versus **11,123 → 11,924**. Constructed durable bytes were
**101,290 → 104,809** versus **114,288 → 117,109** raw and
**103,669 → 107,187** versus **116,857 → 119,677** disk. These old-control lookup
counts belong to the prototype's common runtime, not a relabelled parent timing.
Every original equality/ceiling remains unchanged and red. Fewer payload puts
were not accepted as evidence of less total work.

Ownership/layout explanation: the producer packet moved **13,898 source bytes**
into a **44,899-byte** boundary object; the reader moved **8,819** into **19,934**.
At 64 unrelated routines those packets become **44,911 / 19,938** raw. Cold control,
reader and policy-certificate data is dragged into precise source reads; changing
source serializes that cold input alongside output again. The global family alias
layer also remains on publication/read paths, so a site traverses both family and
region metadata. Larger alias records and repeated parent/unit resolution undo
the selected input savings. Contiguous serialized JSON did not establish CPU
locality: decoded records are still Python object graphs.

The same actual active operation still requests **481 native allocations /
3,323,849 bytes**, with **48,996 borrowed FFI bytes** and **9,632 slice-copy bytes**;
those native quantities were unchanged by representation. Phase counters retain
actual parsing, serialization, writes, barriers and lock work. They are not total
Python allocator counts. Total allocator peak/RSS, retained-memory plateau and
hardware cache misses were not measured; no memory/locality win is claimed.
The separate **386/350** and **51/49** historical allocation gates stay open.

Unprofiled three-cycle normal medians, separately admitted representations at
`baa4fc29` (first use/admission separate; sequential cohorts with broad host
variance, so these do not establish an attributable speed win):

| Cohort | Live durable old / packet | Both current views usable old / packet | CLI usable old / packet |
| --- | ---: | ---: | ---: |
| raw 0 | 204 / 207 ms | 235 / 243 ms | 879 / 599 ms |
| sealed disk 0 | 405 / 491 ms | 460 / 533 ms | 918 / 703 ms |
| raw 64 | 197 / 200 ms | 231 / 227 ms | 688 / 576 ms |
| sealed disk 64 | 218 / 253 ms | 258 / 301 ms | 562 / 824 ms |

Packet live usable min–max: **226–261 / 339–614 / 211–329 / 255–313 ms** in that
order. Its extra one-time admission was **0.45–0.79 s** unprofiled; measured work
admission and all startup/first-access clocks are separate in the receipt.
No cold gate is replaced by a live median, and no 250 ms/full replacement claim
is made. Mutable authentication and the separate explicit pinned cohorts retain
their existing meanings and safety obligations.

The migration also exposed a concrete publication compatibility defect: full
`prepare_update` rederived the boundary as an analysis record, discarding the
unit while inheriting unchanged relative aliases. An accepted wider edit then
made normal inspect fail `accepted region contribution is absent`. The safe
prototype changes `source_symbol_program.validate_changes` to treat changed
units as emitter inputs and project inherited views through the **proposed**
revision; the same case now refuses before publication, preserving the current
unit, revision and independent note. Five final focused safety controls pass.
This is explicit unsupported wider production, not a green general fallback.
The full and selected producers still do not have one primary output contract.
The boundary was historically disposable proof/analysis metadata; making it
physically own source without replacing that role across producers is the core
lifetime error. Splitting this blob or memoizing its aliases would leave that
error intact. The accepted-program unit/member interface must precede both
family serialization and cold proof materialization.

One final independent frozen synthetic disk proof at `baa4fc29` assembles Main,
overlay and palette with native and vasm; every media/opaque byte matches in
**1.013 s**. It is outside ordinary edit work. The guard-only safety revision is
separately pinned; neither the proof subject nor engine is relabelled. No native
build, private media, ROM/runtime probe or integrated run occurred.

The two previous “unrelated callable” failures were also discriminated. The old
`$10` edit actually changes the admitted producer from closed **[0,18)** to
unclosed **[0,4)** (and retires its gate boundary), so its prior region proof is
invalid. The truly outside `$1e` routine preserves affected extents and composes
with zero discarded/retried work. The corrected existing positive test and new
covered-extent negative both prove actual field/contract output, clean agreement,
fresh reopen and selective inverse. Four controls pass; no real dependency guard
was loosened. This does not claim a future stronger names-only proof could never
compose across a control change. Frozen historical red receipts remain intact.

The new representation-independent normal-entry red completes field and call
edits, current reads, clean comparison and reopened exact inverse before asserting
that `source_selections`, `source_globals/expressions` and `source_dependency_rows`
family headers are retired from that loop. Both raw/disk still fail at that
intended assertion: **field 18**, **call 88**, **current views 3** family-header
reads. It prescribes behavior, not the rejected packet or an extra admission API.

| Audit / retirement item | Current disposition and closing proof |
| --- | --- |
| Monolithic boundary/source packet + relative global aliases | Rejected and removed from active code; Git retains implementation and original failing work receipts. No dormant second workflow. |
| Full producer replaces “observations” that now own source | Precise prototype blocker; guard safely refuses. Close only with the same complete contribution contract from full and selected native producers. |
| Global-family native input, publication and current-read traversal | Open. Existing strict 0/64 and new normal-entry family-read red remain; admission, writes, cold reads and memory must be measured together. |
| Next shared representation boundary | Use the admitted program as primary input-key/region-cell authority **before** family packing. Separate cold imports/proofs from independently addressable source cells on the existing immutable storage/publisher. Ordinary readers consume those roots directly; legacy families become export/migration projections. Validate unit/import closure including inherited references once. This replacement is not implemented or qualified. |
| Old normal packing/read adapters | Retained until that producer/root migration proves all callers; deleting them now would break the working default. No scanner, cache, new authority, arbitrary padding or another geometry trial is a substitute. |

Process accounting: baseline **73.68 s**; unprofiled control/packet cohorts
**88.27 / 83.32 s**; final paired work **61.73 / 62.68 s**; final candidate safety
**38.94 s**; frozen disk/work case **43.22 s**; restored contract qualification
**51.62 s** and final current safety **40.91 s**. Early recipe-location, observer
reference-shape, project-versus-owner revision and callee-head range repairs are
listed separately; failures before their intended assertion were not green
credit. Fixtures required repeated fresh synthetic preparation while code changed;
ordinary warm cycles reused one admitted fixture per size. Zero compiles, zero
integrated/full-matrix loops and one final frozen media proof. Full reproduction,
source/engine pins, phase work, allocation counters and all sample spreads:
`docs/validation/restore-region-contribution-v1.json`.

### Shared native generation lifetime; body adoption red (after 1630b80f)

The rejected packet remains absent. Both actual full and regional canonical
producers now first create the same operation-owned native generation, then
serialize it and release it. `AcceptedProgramInput.capture` uses that lifetime as
well. This retires the former monolithic capture implementation, **not** the
writable source families. The old exported combined C API forwards to the new
lifecycle; it is retained only as an ABI shim pending caller/compatibility
retirement review, not a second producer or writer.

The descriptor lives on the caller's stack/ctypes owner. Its six owned contiguous
arrays hold canonical expressions, declarations, labels, instructions, symbols
and uses; counts describe live rows and `owned_array_bytes` reports requested
capacity. There is no new heap descriptor or per-record allocation. Failed
construction remains destructible; overwriting a live generation refuses;
destruction zeroes the descriptor. Input poisoning and releasing a selected
generation while retaining a full generation preserve exact output. Full capture
owns all four canonical source domains; selected capture owns instructions and
expressions and imports labels/declarations. Present, complete-empty and unknown
are distinct. These are **source coverage states, not memory/call-effect proofs**.
Source producer IDs retain original section/offset/size and domain/operand,
independent of emission row. Declaration identity is not guessed from an ordinal.

**Adoption remains blocked by an executable output boundary.** On actual normal
raw and disk wider saves, the native selection producer emits structured-data
bodies at `[30,38)`, `[42,46)` and `[56,58)`, but the canonical generation owns
none of them. The new normal-route test checks successful save, rendered source,
fresh reopen and exact inverse before failing the required owned-body identity
assertion. `M68kRenderSourceSelection` currently borrows owner/relocation/section
pointers only during its callback; `m68k_render_source_selection_json_alloc`
serializes that separate stream. The canonical capture has only the four source
arrays. Treating its absent body domain as complete-empty would lose code/data
output or retain inherited references outside the replacement. No primary cell
format/migration/readback has been enabled on that basis.

The next shared cut is to bring the existing typed selection sink into the owned
output generation, with compact span cells and separately owned sparse semantic
owner records, preserving source/control contribution and declaration identity.
Full and selected production must supply complete body/output coverage before
one component serializer/publisher can replace legacy writable families. This
requires a producer interface change, not another route/header memo or packing
all cold proofs with source. The old source families, broad fallback and their
strict red controls remain authoritative until that qualification.

[Exact receipt](validation/restore-owned-native-generation-v1.json): **13 pass /
4 existing reds** in 232.25 s; the checked old-engine fixture passes explicit
re-admission/refusal and exact logical/source comparison, while **2 new normal
body-ownership reds** fail at the intended final assertion (24.23 s together).
Both callable-composition controls, consumed-object corruption, raw/disk wider
re-derivation and the 65-instruction loss/rejoin pass. One frozen synthetic disk
proof assembles Main/overlay/palette independently with native and vasm and
preserves opaque bytes. No repeat full/integrated qualification.

| Normal edit + current readback | Hash bytes | Parsed bytes | Index lookups | Constructed bytes |
| --- | ---: | ---: | ---: | ---: |
| raw 0 / 64 | 911,453 / 956,067 | 458,007 / 482,022 | 9,308 / 10,134 | 101,290 / 104,809 |
| disk 0 / 64 | 1,022,409 / 1,067,036 | 520,333 / 544,354 | 9,689 / 10,515 | 103,669 / 107,187 |

These exact object counts match restored dffd4899: **no bounded-work improvement
or adopted representation is claimed**. Family header reads remain field18,
call88 and readback3. Native save requests remain481 /3,323,849 bytes. The public
fixture canonical transport is byte-identical to parent engine346382d5 (5,202
bytes, six arrays/38,672 requested bytes). The new engine is07cffcd3; native file
size rises13,520 bytes, and mutable final authentication honestly reads14,541,568
bytes under lock. Existing saved engine identities refuse rather than refresh;
the checked fixture was generated with the real old image, not relabelled.

Observed strict-run durable/usable clocks include cold pools and expensive work
observers; they are not matched unprofiled 250 ms results. No new cell-format admission/write cost is qualified: no such schema was
admitted. Explicit engine re-admission is a separate control; unchanged fixture
transport and object counts do not prove unchanged admission latency. Python allocator totals, isolated native/live
peak, cache misses and unprofiled cold/live regression are **not qualified**.
Historical allocation, exact metadata, latency, mutable authority and full
replacement gates remain red/unqualified, with unchanged ceilings. Three native
builds introduced actual APIs/guards; no native build for prose, private media,
pilot, default, authority, target, main, merge or Pandora change.

### Shared owned body output through publication (after e96783ce)

**The two raw/disk wide-save body reds are green.** The existing native producer
now captures typed non-instruction selections before formatting into 24-byte
contiguous span cells, with separate sparse structured-owner and relocation
pools. Full and selected generations use the same body contract. Complete-empty
is explicit and range-bound; disjoint selected instructions leave intervening
body coverage unknown. Exact payload, absolute coordinates, label and relocation
semantics matter independently of coverage. No emitted-text scanner or inferred
pointee is involved. Unsupported canonical body grammars still refuse.

Construction pools belong to the native plan; presentation row reordering moves
them, rather than discarding or repacking them. A generation copies exact live
arrays once and owns them until destroy. The ordinary publisher checks its
immutable native body projection against proposed source, bound to canonical
owner/input/context/engine/semantic policy. Replacing both proposed aliases with
an altered constant at identical coordinates refuses before HEAD changes.
Annotations do not alter body policy. Cold imports/proofs remain separate.

[Receipt, exact engine/source identities and reproduction commands](validation/restore-owned-body-generation-v1.json):
**28 pass / 58.240 s** on the final v2 engine; **2 pass / 4 unchanged resource
reds / 173.989 s** on normal scale, family-read, broad65 and frozen-disk controls.
One final caller-retirement parity check passes in2.222 s. The final native/vasm
frozen disk proof has complete original/opaque coverage and independent re-decode;
no emulator result is claimed. Raw/disk normal save, current source, reopen and
inverse are covered; broad loss/rejoin preserves exact fact/request multisets,
and prior overlap, disjoint/conflict and corruption controls passed on the
preceding implementation-equivalent engine before the versioned ABI rename.

Retired the normal per-body Python FFI/JSON capture and combined C symbol-capture
forwarder; its last test caller now exercises the shared generation directly.
Compatibility selection outlines remain because actual tests consume them.
The native structure layout changed: versioned v2 exports refuse older images
**before** passing structs. A real older image and the saved old-engine fixture
both refuse without refreshing logical identities; matching-reader engine
re-admission is required. Existing portable source components/publisher remain;
this is not adoption of a new persistent cell format or retirement of global
source families.

The three-body snapshot owns2,916 body bytes; the full generation requests
8 allocations /197,184 bytes. Pools are sparse and contiguous, not per-record
allocations. These are requested/owned capacities, **not total peak or cache
locality measurements**. Actual active saves remain481 allocations and now
request3,325,861 bytes (**+2,012**); no allocation improvement is claimed.
Object hash/parse/lookups/constructed work is unchanged from e96783ce at 0/64:
raw911,453→956,067 /458,007→482,022 /9,308→10,134 /101,290→104,809;
disk1,022,409→1,067,036 /520,333→544,354 /9,689→10,515 /103,669→107,187.
Global-family reads remain field18/call88/readback3. The original strict metadata
and allocation controls remain red; no ceilings changed. The larger engine still
requires14,571,336 mutable-tool authentication bytes under lock. Instrumented
strict-run durable/current clocks are not unprofiled250 ms qualification.

**Next ownership boundary remains direct selected source publication/readback
without writable global-family reconstruction.** Body ownership is now a sound
prerequisite, not proof of bounded family access or complete package/asset and
arbitrary relocation publication. Native transport tests preserve explicit
raw/tail/relocation payload; general asset admission remains separately unqualified.
Six actual native API/ownership/validation builds and intermediate producer/oracle
repairs are accounted in the receipt, including three separately pinned frozen
proofs; no integrated or159-test compatibility loop was run. Python/native total
peak, cache misses and controlled admission/cold/live regression remain unmeasured.
Defaults, authority, main, targets, private media, pilot, Pandora and merge are
unchanged.

### Owned native generation as the canonical source authority (after d37debe8)

The replacement now publishes `accepted-source-sites-v1` through the existing
immutable component root and atomic writer. One hot cell owns a typed native
instruction or body, its exact source span, expression slots and native identity.
Sparse, separately addressed `accepted_source_dependencies` records own actual
native observations. Authenticated complete absence is different from unknown
observation coverage; neither declares unknown memory/call effects empty.
Native unknown/escape and joined region barriers remain authoritative.

This is a primary encoding, not a persisted wrapper around the old source
families. Canonical roots remove `source_selections`, `source_globals/expressions`
and `source_dependency_rows`. Full native rederivation and selected replacement
write the same cells; body topology changes require the complete native body
output, rather than inheriting old instructions or manufacturing coverage.
Native static-expression order and instruction/operand order are checked at
admission and preserved by the explicit full interchange projection.

Ownership/layout ledger:

- The native plan and owned generation retain the existing contiguous body,
  instruction, expression, symbol and use arrays; this change does not add a
  native arena or a second solver. Full publication borrows the actual captured
  body envelope instead of recapturing it to obtain permission.
- A request owns selected cell DTOs and one native slot-resolution input. C
  instruction/global arrays are constructed once; contiguous prefix/suffix
  views borrow the arrays, while discontiguous selections record copy bytes.
  Their lifetime ends with the operation; nothing is retained as authority.
- The hot wire cell is `[section,offset,size,kind,payload,expressions,identity]`.
  Body payload is typed selected-owner/fragment/relocation data, not emitted
  text or original media. Four stable empty operand reservations preserve
  negative use dependencies without a global expression ordinal scan.
- Cold observations retain native multiplicity and per-consumer ownership.
  The stored header binds coverage to the authenticated owner size. Guards
  bind both the exact consumed descriptors and that absence/coverage contract.
- Existing immutable index pages, object durability staging, root locking and
  HEAD replacement retain their current lifetimes and crash protocol. Public
  source/reference reads use the cell plus the existing native slot resolver.
  Full export/clean interchange explicitly materializes all source; ordinary
  selected preparation does not manufacture old-family lists.

Retirement register update: `SelectedSourceInputs`, `region_output` and
`require_region_source_site` moved out of `source_symbol_program` without
forwarding aliases; actual producers now consume the primary cell contract.
The fake ordinal-page adapter for new cells was removed. Current outgoing
reference extraction takes typed records through the common extractor, without
an alias facade. Full/selected canonical writers no longer serialize the three
retired families. Old canonical roots require the existing explicit metadata
migration, verified against actual previous indexed input; old frozen readers
and accepted-root inverse remain supported without refreshing semantic proofs.

**Open retirement boundary:** noncanonical existing scalar/record callers still
have real legacy source-family writers. They cannot be deleted on this evidence;
they must migrate through this same native generation contract with their own
parity gates. Old full interchange/export remains a read projection, not a
second normal authority. General package/asset/relocation producers, arbitrary
call/SCC closure, full cutover, historical absolute allocation controls, exact
metadata scaling and 250 ms usability remain separately unqualified/red.

Measurements and exact executable results are recorded in
[the owned-cell receipt](validation/restore-owned-program-cells-v1.json).
No CPU cache-miss measurement, Python allocator total, isolated memory peak or
unprofiled cold/live latency improvement is claimed. No native engine rebuild,
integrated suite, private media, default/authority/target/Pandora or merge change
was made in this slice.

The former family tuple shape also survives at
`source_symbol_program.source_unit_at` for namespace/label callers. It resolves
one authenticated primary cell, not a source-family alias, but its consumer API
retirement is still open. Unknown or wrong-scope observation coverage now refuses
entry certification even when the selected sparse set is empty. The focused
negative proves that unknown absence cannot be promoted to complete-empty.

Matched d37debe8/current measurements use the same native image and observer,
including implementation reads, final guards and both current views. Ordinary
effect saves create20–21 fewer immutable objects and perform20–21 fewer file
syncs. Across raw/disk0/64, effect object authentication falls by20,071–23,561
bytes and implementation reads by757,100 bytes per operation. Native requests
remain481 /3,325,861 bytes; mutable native reads remain160,284,696 bytes for the
complete measured operation and14,571,336 under lock. No safety lifetime was
removed. Field saves reduce implementation reads by149,170 bytes but add130–140
index lookups; raw/disk64 object authentication rises by90 bytes. The new module's
final authentication increases locked implementation reads by35,067 bytes. These
introduced costs remain visible; no all-stage work or locked-byte win is claimed.

The original strict end-to-end equality stays **red**: effect raw hash/parse/
lookups/constructed bytes at0→64 are887,892→935,996 /443,641→469,052 /
8,839→9,638 /88,292→91,113; disk998,848→1,046,965 /505,967→531,384 /
9,220→10,019 /90,671→93,491. Source-family removal is not bounded metadata
qualification. Field metadata also grows; the receipt preserves it separately.
Heavy-observer durable/current samples span0.736–1.546 /1.049–1.990 s; they do
not establish unprofiled performance or a controlled timing improvement.

The final unchanged-engine checks comprise19 ownership/lifecycle controls,
then7 final family/body/admission/frozen passes with the unchanged51-versus49
allocation red, four original field lifecycle passes and the two original
strict-work reds. Unknown observation-absence certification has a focused
negative. One frozen synthetic disk passes independent native/vasm assembly,
exact media/opaque coverage and linked/overlay/data-owner checks; the later
unknown-coverage guard is a fail-closed-only change, with unchanged native
identity and source output. No second frozen proof or integrated suite was run.

First canonical conversion (a broad field save after the saved v4 input) costs
2.58 s raw /2.33 s disk with the heavy observer, requesting1,099 native
allocations /7,767,161 bytes. This is explicit preparation, not ordinary restart
or a hidden edit prerequisite. General initial-project admission, isolated
native live/peak, Python allocation totals and hardware cache misses are not
measured here. The receipt records work transferred to admission and costs
introduced under lock, rather than treating source-cell reads alone as success.

The retained field interpret-request foreground samples are0.160–0.207 s on
the candidate, separately from durable/current completion. They are one
heavy-observer observation per cohort, not a repeated250 ms qualification. The
unchanged strict effect observer does not separately measure foreground ack;
that measurement gap remains explicit rather than inferred from durable time.

### Consolidating the owned-region handoff (after fdd56587)

The normal canonical field path still resolved accepted units into named DTOs,
ran the regional producer without source imports, converted its named results
back into declarations/instructions, and captured another canonical program for
publication. The active-effect path already consumed the region's generation.
This was a competing transformation, not a necessary input-authentication cost.
The new normal-entry negative forbids `_selected_native` during an ordinary
field save; the frozen fdd56587 implementation fails it at that actual call.

Both paths now use `AcceptedRegionInput` and `AcceptedRegionResult` with an
explicit authenticated source preimage. The field publisher borrows the native
before/after pair, stable declarations, source-site uses and positive/negative
namespace records. It no longer calls the named-unit adapter, reconstructs its
old declaration DTOs, rereads those source units, or performs a second capture.
The existing publisher and portable cells are unchanged. Complete native region
coverage and unchanged topology still have to be proved before a names-only
field edit can publish. Unknown, overlapping or unsupported contributions refuse
or use the existing explicitly wider route.

The shared native boundary needed an actual correction: one imported
before-declaration array could not describe an after-phase field name. The v3
region entry carries a checked map from accepted type IDs to selected policy
order. The existing native declaration producer creates a changed contribution;
authenticated imports are reused for the before phase and for an exactly
unchanged after definition. Comparison reads only live selected policy records,
not the unused maximum field-array capacity. It does not classify unknown
memory/call effects as empty. Zero, duplicate, missing, overflowing or foreign
IDs and missing declaration buffers refuse; source layout/code changes retain
wider analysis. The v2 region export is retired after checking its callers.
Old native images refuse before new transfer arguments cross FFI; saved native
identities must be re-admitted, never rewritten to the new identity.

Ownership/lifetime ledger:

- Selected accepted units and their keyed policy inputs belong to the request;
  the one bulk native slot binding replaces per-instruction named conversion.
- The synchronous solver owns its existing node state and two generations.
  Declaration changes use its existing contiguous plan storage. Identity
  validation declares 768 bytes of scratch arrays (256 IDs plus presence
  bits), no per-cell native allocation or persistent identity registry. Actual
  compiler/call-stack peak is unmeasured.
- The field handoff borrows generation rows and joins only affected region
  coordinates. It preserves exact shared declaration/label-use contributions,
  including multiplicity; different claims or overlapping source ownership
  refuse. It does not copy or serialize an owner document.
- The field publisher releases 15,692 bytes of transfer-buffer capacity before
  publication, retaining authenticated records rather than duplicate C buffers
  across filesystem waits. This is owned capacity released, not measured peak.
- The object read set, final file authentication, final locked root comparison,
  immutable staging and durability barriers remain the existing ones. Loaded
  implementation mutation after the actual native solve refuses, preserves
  HEAD, and is verified through fresh reopen.

The prior whole-file code checks are still a separate custody boundary. The
new source module is authenticated as a complete implementation image at final
publication. That cost must not be removed merely because a particular request
executes only part of the file. The field handoff removes avoidable repeated
loaded-code reads, but adds necessary implementation bytes under lock. The
observer now records loaded-code versus publication-bound file reads per module,
and actual index ancestry/object authentication during preparation, logical
verification, staging, root publication and final authentication. Full counters
and stage totals reconcile; no routing ancestors or lock work are excluded.

Audit/retirement dispositions:

| Finding | Disposition and remaining proof |
| --- | --- |
| `definition_type_scopes._save` / `source_symbol_program.save_selected_field` named recapture | Replaced in normal canonical fields by the shared region generation; normal red/green, clean source, restart, inverse and real conflict controls. |
| `definition_routine_inputs._units` named conversion | Removed from this canonical caller; shared contiguous-unit validation remains. Other genuine legacy callers are not deleted. |
| `_selected_native` | Kept for actual admission/context and compatibility/oracle callers; it is forbidden in the qualified normal field path. Not an alias to a new writer. |
| Old v2 region C export | Removed; sole runtime caller migrated to checked v3. Actual old-image and missing-entry controls refuse before transfer buffers. |
| Transfer arrays retained through publication | Released before field publication; exact old/new output and corruption controls retained. General process/native peak remains unmeasured. |
| Legacy label-identity serialization and independent routing growth | Still red at 0/64. `source_globals/labels` expansion dominates growing lookups; root/permission migration is separate from intrinsic ancestry. No rejected encoding reopened. |
| Absolute solver reservations / 51-versus-49 entry allocations | Independent red, unchanged ceilings. Snapshot/value-layout debt remains separate. |
| Mutable tool/original authority | Full authentication retained. Explicit raw cohort pins the native tool only; raw originals remain mutable. Disk cohort explicitly pins media and native tool. No default change. |

Unprofiled observations are separate from resource instrumentation. The existing
live/CLI witness now has a clock-only setting (no cProfile or resource observer),
retains three real iterations plus first-use separately, and measures genuine
fresh-process server startup and first/repeated current access. The complete
initial parent/candidate blocks and the smaller alternating control are kept.
They do **not** establish a robust speed win: alternating live field medians are
251→238 ms on raw zero and 267→286 ms on disk 64, with the recorded spreads.
The original 250 ms gate and cold CLI gate remain open. No session result erases
the fresh CLI startup/transport cost or substitutes a historical receipt for
current views.

The shared handoff removes work rather than relaxing guards: field native
requests fall 216→172 and requested bytes 916,712→881,562 at both sizes, raw and
disk; effect requests stay 481 / 3,325,861 after the unchanged-declaration control
caught and removed a four-allocation regression. Field implementation reads
fall by 1,693,900 bytes per complete operation; index lookups fall by 858–1,770.
Object authentication rises by 330–334 bytes and locked implementation reads
rise by 5,591 bytes. Field and effect object-write/fsync counts are unchanged.
Exact metadata equality remains red. These introduced costs and the absence of
a timing qualification are not hidden by the lower native request count.

[Exact engine pins, clocks, consume/publish work, safety results and iteration
accounting](validation/restore-owned-region-consolidation-v1.json). No storage
format, cache, alternate service/client, input-authority default, private media,
F.O.F.T. pilot, target publication, main or merge change is included. Native
re-admission and independent bytes are qualified separately from semantic scope.

The remaining growth is not all intrinsic index depth. The final raw field trace
attributes 2,673 extra preparation lookups and 891 extra logical-check lookups
to `source_globals/labels` when 64 unrelated routines are added. The actual
call stacks show `_portable_mapping/iterencode` and full key iteration. This
matches the legacy logical-identity path in
`definition_type_scopes.dependencies` → `definition_group_index.logical_identity`;
root-based identity is used only for explicitly admitted identity schemas.
A checked identity/proof transition at that boundary remains necessary. It must
verify the old permission rather than silently refreshing a digest. This scan
is named separately from selected routing ancestors and the native state-layout
debt; another small source-reader cache would not remove it.

### Keyed label permissions in the owned-cell workflow (after 41a0d7a9)

`accepted-canonical-label-boundaries-v1` replaces the whole source-label
fingerprint inside an admitted canonical type/routine permission. It records
owner-relative, complete positive/empty intervals at the existing primary label
index. The native producer's source sites, stable symbol/use records and keyed
namespace claims remain authoritative. The existing field publisher checks the
actual consumed symbols, uses and destination-name absence; it does not retain
a second symbol map or digest the full label family to defend a cache.

This is geometry/ownership permission, not an assertion that unknown effects
are empty. Canonical label rows must have explicit point ownership without an
implicit scope/alias. Other producer classes retain the old proof and safe
widening/refusal. Source, input, engine, type/entry, alias/control and namespace
checks remain independent. In particular the authored code-label policy is
still authenticated against the accepted program before its spelling is ignored;
this pass does not qualify all actual label mutation work as bounded.

Full capture and checked explicit metadata admission bind the same proof.
Ordinary open never promotes an old record. The existing metadata migration
entry checks each old logical permission first, replaces only the label proof
representation, and preserves the other inputs, identities and source output.
Stale permissions refuse. The normal raw state admission now also enforces the
caller's expected revision for metadata migration, as it already did for source
routing admission. No solver, replay, command, writer, input authority or native
ABI was added. The native image remains `084b0d8d`.

The normal two-client test gates actual native output. A different-address code
rename without a shared name composes with the pending field save, with zero
discard/retry and unchanged accepted permission. Taking that field's new nominal
name at the other address conflicts and preserves the foreground rename.
Fresh current reads, clean full source, selective inverse and independent reopen
are checked in both arms. Missing positive or interval coverage, wrong
owner/namespace/version, a newly present formerly empty route, and same-size
corruption of an actually consumed label object are discriminating negatives.

Matched complete-operation counters use the **same** existing
`test_admitted_context_edit_uses_selected_region_inputs` witness as the parent
receipt, including both current views. A preliminary comparison of candidate
worker counts to parent totals was rejected; the extra same-witness run and its
cost are preserved rather than crediting that comparison.

| Normal field save + current views | Parent 0 / 64 | Candidate 0 / 64 |
| --- | ---: | ---: |
| Raw index lookups | 7,438 / 11,220 | 7,456 / 7,740 |
| Disk index lookups | 7,743 / 11,525 | 7,761 / 8,045 |
| Raw authenticated object bytes | 650,771 / 793,088 | 650,593 / 693,076 |
| Raw parsed object bytes | 265,713 / 357,024 | 265,409 / 307,018 |
| Disk authenticated object bytes | 728,198 / 870,523 | 728,020 / 770,511 |
| Disk parsed object bytes | 292,680 / 384,543 | 292,376 / 334,537 |

Zero-size work adds 18 lookups; 64 removes 3,480. The full-family label
serialization stack is absent from the candidate. Selected prefix ancestry is
not excluded: its measured worker visits still grow by 66, with remaining
routing/record work separately retained in the receipt. Total lookup growth is
284, not zero. The original strict gate stays red. Field native requests remain
172 / 881,562 bytes; effect requests remain 481 / 3,325,861. Actual object and
file-sync counts do not change. Registered implementation reads add 2,846 bytes
per complete operation and 219 under lock. Full mutable native authentication
still reads 14,574,576 bytes under the write lock. Effect total work does not
improve and gains small proof/header work; no call-effect total-work pass is
claimed.

Controlled unprofiled clocks use the existing live session and one-shot CLI,
three warm iterations per admitted cohort, first use and fresh-process startup
separate, and the same native image in parent/candidate. Warm live usable
medians (ranges), parent→candidate, are raw0 213 (210–215)→228 (222–235) ms,
raw64 247 (228–265)→221 (220–224), disk0 258 (258–262)→259 (248–268), and
disk64 247 (238–247)→228 (226–243). Foreground acceptance, durable observation,
server CPU, CLI and cold costs are recorded separately. **No overall timing win
or 250 ms qualification follows**; disk0 and cold/CLI remain misses. Explicit
raw custody here pins the native tool only; originals remain mutable. Disk uses
the existing explicit sealed media/tool authority. Neither becomes a default.

Ownership/cost ledger: the accepted record owns small range/descriptor proof
values, while the primary index owns labels and the primary program owns names
and uses. Operation-local prefix/results dictionaries live only through the
request/publication guard. No native arena, output cache or current snapshot is
retained. New admission filters already-materialized full label DTOs per proof;
that cost is explicit admission work, not a bounded-admission or allocator
claim. Existing indexed live checks select only owned intervals. Hardware cache
misses, general Python allocation counts and process peak are unmeasured. The
historical absolute allocation ceilings are unchanged and remain independent
reds. Transitive custody of every Python implementation module is not newly
qualified by the registered-source mutation control.

Audit/retirement updates:

| Path / finding | Disposition / exit proof |
| --- | --- |
| `definition_type_scopes.dependencies` → `logical_identity(source_globals/labels)` | Retired for admitted canonical permissions; actual normal-entry red before and raw/disk green after. The function remains for genuine legacy/noncanonical/full-audit callers. |
| Whole `source_globals/symbol_program` expected guard on canonical fields without policy selectors | Replaced by the same existing keyed symbol/use/absence guard when the new complete label permission exists. Unsupported old proofs keep their conservative guard. |
| Legacy label permission encoding | Readable; explicit metadata migration validates the original permission before replacing it. Stale input refuses; old roots remain readable and inverse remains exact. No ordinary reopen migration. |
| Active caller naming composition | Unqualified. A trial was rejected and removed: actual imported `Other` declaration/name/use records changed after the foreground rename. The active source-root guard remains conservative; no changed import is called independent. |
| Stale/missing canonical type proof wider recovery | Reproduced product defect on parent **and** candidate: `owned output missing native capture contribution`. Both original assertions remain red; no stale proof is certified. Normal wider root/code-data ownership is separately tested. |
| Metadata growth, cold/CLI timing, authored label-policy validation, historical allocation limits | Still open independently. No ceiling, observer or authority change. |

Final focused safety/byte run: seven pass in 72.20 s, including actual call
conflict/import refusal, disjoint annotation/true field conflict, old component
migration/held old root/inverse, same-size loaded-code mutation, and one frozen
synthetic disk independently assembled/redecoded with linked/overlay/data owners
and opaque bytes. Same-witness field and two-client run: six pass in 101.23 s.
The strict raw/disk work tests remain two reds with exact output/reopen/inverse
controls passing. Native builds: zero; integrated runs: zero; full-media oracle:
one. Fixture/binder debugging, rejected active guard trials and the measurement
repair are separately inventoried.

[Exact source pins, complete counters and ancestry, cold/live clocks, negatives,
frozen receipt and process accounting](validation/restore-keyed-label-permissions-v1.json).
No default, main, target/private media, F.O.F.T. pilot, specialist Pandora or merge
change is included.

### Wider owned recovery correctness (after 1d911071)

The original stale/missing type-permission failures now recover through the
ordinary raw and canonical disk route. The Python constructor suppressed the
control capture callback on accepted-CFG reuse, and the native entry also
prohibited that callback. Source/body capture therefore had no actual owned
control contribution. The shared collector now exports its real five control
families for both fresh control reconstruction and authenticated accepted-CFG
reuse. Reuse requires complete imported ownership and an ownership sink; it
does not assert newly discovered reachability. One native rebuild was required;
public fixtures actually re-admit engine `6ba43386fc1b17f40bf194de01fedc110bae8a6a02b8f4ca95c34e6f23cfafab`.

The native generation owns immutable control arrays and its body witness.
The callback projections share those arrays; the operation retains the generation
until canonical capture finishes. Publication validates input/context/engine and
policy binding, the exact control payload (not merely counts), body payload and
ownership. A same-count changed fact is rejected. This adds freezing/wrapper
work at capture; allocation/peak effects have not been qualified, and no resource
or timing win is claimed. No new persisted authority or empty contribution was
introduced.

Final focused normal run: **12 pass in 132.16 s**. Both stale/missing raw/disk
cases rederive usable permissions: the next ordinary field change is selected,
then inverse returns exactly to the recovered revision. Independent clean facts
and request multiplicities agree. The wider native producer runs outside the
exclusive lock. A gated native result coexists with an accepted foreground note
without discard/retry; a same-type edit produces an explicit conflict and keeps
the foreground result. Pending work is explicitly not current evidence. Fresh
process readback and selective inverses preserve the note. A final missing-proof
disk frozen revision is independently assembled by native and vasm, rebuilt and
redecoded exactly, including linked/overlay/data owners and opaque bytes.

Additional focused controls: **16 pass in 132.59 s** for the six original
proof/policy cases plus ten raw/disk malformed capture cases. Active-context
wider raw/disk capture passes the same producer contract, including outside
reader source, clean reference and reopen/inverse. The 65-instruction
code→data→code control and its independent disk oracle passed on this same
native engine before the final immutable-control hardening; that earlier source
pin is kept separate. Final normal run repeats the independent frozen oracle
after hardening, not the entire broad suite.

Final hardening follow-up: **six pass in 32.55 s** for active raw/disk recovery,
native missing-import/sink refusal and same-count corrupted payload controls.

Audit/retirement disposition (supersedes the prior wider-recovery red row):

| Actual path / evidence | Disposition and remaining gate |
| --- | --- |
| Constructor callback suppression, native blanket sink refusal, control-only Python definitions-copy branch | Replaced/removed by shared actual owned control capture. Native missing-import/sink negatives still refuse. No alternate writer. |
| `restoration_current_semantics._save_impl` → `current.document()` / `symbols.resolved()` | Still whole-owner compatibility DTO preparation for legitimate wider work. Correctness now qualified for tested raw/disk recovery, not bounded work. Retire only when complete selected imports/output ownership cover its actual callers. |
| `definition_type_scopes._save` → selected solver → `source_symbol_program.save_selected_field` | Existing selected field route remains; recovery now restores a genuinely usable permission. Original 0/64 strict metadata/absolute allocation/250 ms gates remain open, not rerun on the new engine. |
| Context-wide `project_contexts` / `symbols.project` reconstruction | Retained for wider contextual output. Active raw/disk test exercises actual caller/outside-reader source; arbitrary call/SCC/alias/shared-memory closure remains conservative. No general semantic independence claim from lexical composition. |
| Noncanonical definition families, routine/record and selected control writers | Existing real callers retained on the one atomic publisher. This focused repair does not establish their replacement coverage or authorize deleting them. Old-format migration/read/export/inverse remain until their separate compatibility/cutover gates pass; no replay added. |
| Unsupported-body fault injector and legacy IO assertion | Test repairs separately proved: mutate a transport row rather than frozen native output, and assert the actual existing 12-field ABI plus oversized-tail sentinel. Neither weakens production validation. |

Process accounting: one ~19 s native build, no integrated run, two frozen synthetic
disk oracles at meaningful ownership milestones. Disk media/owner fixture repair
preceded the intended red; native callback diagnostic isolated the second guard;
the first broad control run exposed the frozen-row observer issue, not a product
failure. Compatibility observer run was 34 pass/one stale ABI assertion in
12.54 s; final focused normal run proves that repaired assertion. All individual
runs, source/engine pins and failure classifications are preserved in the
[receipt](validation/restore-wider-owned-recovery-v1.json). Focused test setup and
clean comparison times are not ordinary edit latency samples.

Reproduce the final workflow (public fixtures, existing built engine):

```sh
PYTHONPATH=. RESTORE_WIDER_FINAL_VERIFY=1 /workspace/amiga-reversing/.venv/bin/python -m pytest -q tests/test_restore_unified_source_session.py::test_canonical_semantic_save_never_refreshes_stale_evidence tests/test_restore_unified_source_session.py::test_wider_owned_recovery_is_off_lock_and_atomic tests/test_definition_checkpoint.py::test_legacy_definition_entry_does_not_read_a_source_capture_tail 'tests/test_restore_owned_output.py::test_normal_output_ownership_and_body_refusals_preserve_head[unsupported_data]'
```

Default mutable media/tool custody and its lock cost, general metadata growth,
historical allocation ceilings, cold/live timing misses, migration/retained
operation and integrated acceptance gates remain separate and open. No private
media, target, authority/default, Pandora, main, pilot or merge change.

### Frozen whole replacement qualification at 507a59cc

One integrated v26 normal-entry run, including the unchanged compatibility
selection, completed in **1,208.04 s (20m 8s)**. Candidate
`507a59ccd17f695bfee76dc1cbe7197918658eaa`, native image
`6ba43386fc1b17f40bf194de01fedc110bae8a6a02b8f4ca95c34e6f23cfafab`,
runner `5681ae3b85a3f545910ca4a262214807d1b6e72c24a933f117be0056d7924c6f`,
Python 3.14.10 and 582 qualification inputs were pinned before execution.
Source and engine stayed unchanged through the run and focused supplements.
There was no engine rebuild, implementation patch, budget change or integrated
rerun. **45/52 correctness cases pass; 159/159 compatibility tests pass. Overall
replacement, retained coverage and latency remain red.** Inventory and entry
mapping pass; retained groups are 73 passing, two failing, 30 explicitly excluded
under the unchanged contract. These are scoped synthetic witnesses, not complete
behavior coverage or retirement permission.

Preflight in the launch environment authenticated the previously reviewed local
524,288-byte Kickstart 1.3 ROM (`1d68ba18…`) and 99,123,512-byte Copperline 1.3.0
executable (`5020fe4c…`). Both real machine cases passed, observing D0=7 then 8
with exact scope/receipt negatives. Raw includes a foreground save while the
machine is alive; disk does not claim that additional overlap. These are public
synthetic direct-payload handoffs, not original-game cold boots. Bundled AROS was
not run or substituted for Kickstart. No private game input was configured or
admitted; the existing legal local ROM was available, so there is no inaccessible
machine prerequisite to hide. Original public fixture sources/payloads, tools
and runner identities are in the receipt. Mutable authority remains the default;
earlier opt-in sealed/pinned results do not waive its gate.

| Workflow requirement | Current candidate result / boundary |
| --- | --- |
| Correctness, reopen/inverse, frozen source and bytes | Durable undo/reopen, real same-size wrong original and touched corruption controls pass. Linked/overlay/data-owner atomic interruption stages and independent source-assembled media pass in `disk_set_replacement`; frozen build preserves opaque bytes. Old receipt/new revision refusal and matching positive pass. These byte proofs do not certify unpassed semantics. |
| Unrelated foreground annotation and real conflict | `concurrent_unrelated` passes: dispatch 128 ms, foreground 168 ms, original job accepted without discard/retry. Actual overlapping semantic control passes with explicit conflict/refresh. Independently editable semantic owners **fail**: whole-subject read set rejects original work after the foreground accepts, discard=1/retry=0, `overlapping_owner=False`. |
| Normal two-client name dependencies | Two existing focused controls pass at this engine: unrelated naming composes without discard/retry; different-address shared destination-name use genuinely conflicts. Fresh process readback/selective inverses pass. This is narrower than general independent semantic composition. |
| Live combined field+note / independent semantic edit | Frozen test is unqualified at its observer: it gates `dc.reconcile_artifact` and `routines._native`, neither reached by the current selected producer (`native_jobs=0`). Six 30 s waits prevent the foreground actions. Their missing-operand/full-oracle/conflict failures cascade from those actions not running; 30.39 s is **not** a valid product completion benchmark. Independent scoped-diff work still grows, below. Do not weaken or count this test green. |
| Reconnect/interruption and CLI live loop | Four focused reconnect tests stop at the same obsolete native gate before the intended reconnect/abort boundary. Two CLI 0/64 tests stop at `KeyError: native_visits` after a completed save because their old native observer did not fire. Neither supplies valid current-engine repeated usable latency or lifecycle qualification. Preserve assertions and bind observers to the shared producer in a subsequent test repair. |
| Data-only edits | **Three reproduced product reds:** `disk_data_owner`, string selections and asset/pointer selections hit `code-root changes require explicit data-to-code owner admission; current owner is data-only`. `_save_impl` classifies any changed `seeded_entities` as control, then requires an entry address even for data declarations. Real dispatch succeeds and asynchronous save refuses; actual family persistence/source/undo requirements remain unexecuted after that refusal. Share the source/control ownership repair; do not delete the true code-admission guard. |
| Unknown/indirect | Existing indirect call correctly refuses. The newly rooted opaque body refuses earlier at `unsupported current owner contribution`, so the intended indirect-control assertion is not reached. A 6.35 s observation-only repeat records both exact native errors. No unsafe success is observed and no complete unknown-root pass is claimed. |
| Migration/retirement | Existing explicit history archive/file regeneration caller and compatibility checks pass, including fresh no-journal read, canonical/overlay isolation, source/asset consumption and independent rebuild. Frozen build ordinary reopen counters show no replay/discovery/whole-member build. Migration preview still blocks cutover; arbitrary saved projects and required private pilot are not qualified. Keep genuine old readers/callers, explicit migration exits and Pandora specialist tools. |

Current clocks (single integrated samples, **not prior-engine medians**): cold
saved reopen 599 ms; scaled raw cold reopen max 322 ms, disk 304 ms (3 s budget).
One-time raw admission grows 0.669→15.401 s with 0→192 unrelated routines;
that is separately measured setup. Normal raw scaled durable max 946 ms, disk
607 ms (5 s); raw export max 3.186 s, disk 2.311 s (5 s). Original 250 ms misses
remain: ordinary rename durable 433/444/335 ms; raw scaled foreground 269 ms and
browse 283 ms; local-scope plans max 447 ms. References/bounded browse in their
small case pass. Frozen-build foreground save+state is 532 ms (not a newly
budgeted or passing 250 ms claim). Reconnect/CLI observers prevent valid live
usable timing; no earlier canonical warm median is inherited.

Work and allocation are **separate** from these clocks and coarse case scores:

* The raw scale case passes its frozen work assertions, but not a stronger total
  metadata claim. Its actual save worker at 0/64/192 unrelated routines hashes
  **178,534 /381,333 /776,788** object bytes, parses
  **81,976 /185,463 /387,131**, visits **4,836 /10,213 /20,811** index nodes,
  and hashes **99,916 /202,015 /400,441** object bytes under lock. Lock held is
  54/75/169 ms. Fixed native work does not cancel this metadata growth.
* Default disk work gate fails full mutable image authentication under lock:
  **1,802,240→2,703,360→4,505,600** bytes as unrelated media grows. Native-tool
  authentication is **14,574,496 bytes under lock**. Owner-count object work is
  approximately flat (183,353/183,353/183,355 bytes), not exact total independence.
  No watcher, timestamp substitution or authority waiver was introduced.
* Independently measured default raw diff hash bytes grow **126,212→142,980**
  with 64 unrelated routines and to **129,008** with 16 unrelated types; parsed
  bytes **58,404→66,783 /59,160**. These reads remain observable despite the
  stale concurrency gate. No opt-in/source-route result replaces them.
* Existing absolute controls reproduce **51>49** native requests at all four
  raw/disk 0/64 entry-admission points and **374!=350** for both small raw/disk
  changed-call saves (**2,736,822 requested bytes**). The latter actually reaches
  clean source, exact inverse/export and 14 affected/zero unrelated nodes before
  failing the unchanged allocation limit. No threshold or accounting exclusion.
  Full-run max single child RSS is 359,516 KiB; that is neither combined live
  memory nor isolated native capacity/peak. Hardware-cache/allocator-peak claims
  remain unmeasured.

Next coherent boundaries, ranked: (1) repair data-only authored-output versus
control-root ownership in the existing producer/publisher, closing the three
real behavior reds while keeping code admission conservative; (2) repair the
obsolete live/reconnect/CLI observers at the actual shared native boundary,
preserving every assertion and clock; (3) carry truly disjoint semantic
read/write ownership through the normal default path, with shared dependencies
still conflicting. Total metadata/diff/custody and absolute-allocation gates
remain open independently; this sweep does not authorize another storage
experiment or a timing-only patch. No implementation retirement is safe merely
because a smaller capability passed.

One normal sweep plus its unchanged 47.09 s compatibility selection; focused
supplements are 2 pass/12 red in 173.83 s, classified above, and one 6.35 s
observation-only refusal diagnostic. No repeated full render/build was added to
ordinary edits. [Exact command, input/source pins, per-case results, scalar
phase work, failure evidence and supplements](validation/restore-integrated-507a59cc-qualification.json).
Detailed per-object maps/request sequences are represented by exact hashes in
the compact publication; all actual totals and executed tests are unchanged,
and the complete local result is retained separately by hash.

```sh
COPPERLINE_ROM=<reviewed-local-Kickstart-1.3> COPPERLINE_BINARY=<reviewed-local-Copperline-1.3.0> PYTHONPATH=. /workspace/amiga-reversing/.venv/bin/python -m tests.restore_workflow.run --implementation current --compatibility --receipt RESULT.json
```

The draft remains unqualified for default/cutover, general migration or the real
F.O.F.T. pilot. No source/tool authority, main, production default, target,
private game media, Pandora, merge or implementation change is included here.

### Data-only native contribution replacement (after frozen 507a59cc qualification)

The three original behavior reds reproduce on `6fd57d55` at the ordinary
asynchronous save: disk typed owner, string selection and asset/pointer
selection all refuse data-only edits as code-root admission. The unchanged
focused family run is red before, green after; it is not a new whole-suite score.

`seeded_entities` is input to both native data-format/required-label construction
and control construction. The old wider guard assumed every changed contribution
needed an executable entry. Known data-only declarations now use the **same
complete native replacement collector**, with its existing `data_only` input,
implicit entry disabled and no fabricated root. The shared checkpoint validator
rejects executable output in a no-entry owner and now also refuses explicit code
claims or unclassified entity inputs. Actual facts, label/request occurrences,
source bodies and ownership flow through the existing atomic publisher. No
second classifier of machine instructions, writer, store or output adapter.

The normal raw loader was an adjacent demonstrated prerequisite: its source model
already represents `entrypoint: null`, but descriptor loading asserted an integer.
It now preserves an **explicit** null. The key remains required; numeric entries
retain bounds validation, and actual entry zero is distinct from absence. Existing
non-null descriptors and defaults do not change. Unknown/unclassified data-only
policies remain refused, not silently upgraded; general old-project compatibility
and migration are not claimed from this class.

The exact original three-family normal-route candidate run passes in **177.25 s**
(before: 176.81 s to the same three intended refusals). It retains original
assertions and budgets: independent native/vasm assembly, exact disk/opaque bytes,
same-address overlay/canonical owner isolation, bounds/hidden-parameter/stale
refusal, meaningful string versus asset/pointer source, reopen and exact inverse.
Raw arms continue to exercise real code consumers of data; disk arms exercise
canonical data-only owners. No case was replaced by a lower-level producer test.

Additional actual raw/disk no-entry sessions pass. A batch creates a type/layout
and bound record; a subsequent layout-name replacement withdraws the old source
label and publishes its new owned body. Both states agree with independently
fresh native source and **fact/request multisets**, not optional diagnostics.
A real post-native gate allows a second client to save and read a note before
release. The original result composes without discard/retry; fresh-server
readback and selective inverse preserve that note, then restore the exact initial
revision/source. Missing or foreign-owner native generations refuse without
moving HEAD. Real code-root requests and materialized physical-field
reinterpretation still refuse. The latter was an initially overbroad new test
expectation, not a justification to remove `_check_type_scope`; supported layout
replacement is tested and the physical-type boundary is an explicit negative.
Final seven lifecycle/input/capture controls pass in **17.20 s**; 11 focused
existing-data-row/guard controls pass in **3.62 s**; 36 checkpoint/live-contract
compatibility controls pass in **4.54 s**. No native rebuild or integrated run.

Stale observers are repaired **separately** in the same checkpoint. The current
selected producer is `definition_type_scopes.region_bundle`; live/reconnect
barriers and CLI native-work observation now wrap it as well as the retained
legacy/wider producers they already supported. No assertion/budget or production
route changes. Native visits come from the actual returned counter; absent
counters still fail rather than default to zero. Four raw/disk reconnect/abort
and two CLI0/64 tests now reach their intended boundaries and pass in **52.00 s**.
The CLI count/visit/exact inverse/current-read assertions are unchanged.

Those corrected observations do **not** establish effectively immediate work:

| Isolated current CLI cohort (3 steady cycles each) | Raw0 | Raw64 |
| --- | ---: | ---: |
| Live foreground median (range), ms | 55 (54–58) | 73 (69–121) |
| Live durable observed median (range), ms | 272 (256–304) | 384 (328–414) |
| Live usable readback median (range), ms | 324 (302–356) | 496 (399–508) |
| One-shot durable observed median, ms | 429 | 597 |
| One-shot usable median, ms | 563 | 807 |

First access, fixture/admission, session startup, commit, polling and view clocks
are separate in the receipt. One-shot raw64 foreground reaches 285 ms. Passing
the existing live test does not waive the cold one-shot250ms gate or claim
250ms usable completion. No previous-engine medians or profiler-driven patch.

The focused next-gate run (50.40 s) now gives real product observations rather
than timeout cascades. All six combined-session samples reach genuine native
propagation: five unrelated cases save foreground work before release, accept
the original result without discard/retry and pass clean affected-source,
fresh-reopen and selective-inverse assertions. The actual overlap control reports
conflict (one discard, no retry) and preserves accepted work. One frozen exact
native/vasm media proof remains. **The combined case stays red** for raw hash/
parse and disk parse work growth in scoped diff. Its recorded ungated completion
max is 666 ms, foreground309ms, diff212ms; this observation overlapped a4.54s
compatibility check and is not a controlled before/after timing claim.

**Next explicit semantic gate remains red:** the separate two-owner
`concurrent_semantic_independent` test still rejects background work through a
whole-subject upstream guard after accepting foreground work, discard=1/retry=0.
Distinct addresses alone do not prove independence. The next shared boundary is
actual compatible semantic read/write and negative dependencies, while real
shared inputs/names/aliases still conflict or widen. This checkpoint does not
relax that guard or substitute narrower naming independence.

Retirement/audit disposition:

| Existing path / finding | Disposition / remaining proof |
| --- | --- |
| Data-only blanket executable-entry refusal for all native entity refresh | Replaced by shared explicit-data policy/owned-output validation and the common collector/publisher. Three original family reds plus actual raw/disk lifecycle qualify it. |
| Raw descriptor integer-only entry assertion | Replaced for explicit no-entry values in the already nullable source model. Missing key and numeric bounds remain tested. No inferred entry/default migration. |
| Obsolete selected-native observers | Corrected to the actual common producer, retaining legacy/wider observers for real comparison callers. Zero/missing instrumentation is still a failure. No operational compatibility branch added. |
| Materialized physical type edits, arbitrary call/SCC/alias/shared-memory closure | Still conservative and unqualified; preserve refusal. No field-specific escape. |
| Default disjoint semantic composition, scoped-diff/total-metadata growth, mutable custody, historical allocations, cold/usable latency | Still open independently. No new strict0/64/allocation qualification or ceiling change; no whole-owner cost called bounded. |

Ownership/lifetime impact: policy classification walks the already materialized
wider policy without another value tree; native contribution arrays/body witnesses
and operation/publisher lifetimes are unchanged. No new retained arena, per-cell
heap structure or authoritative cache. Absolute allocation/peak/cache-locality
improvement is neither implemented nor claimed. Full authentication and final
HEAD/owner guards remain. Broader legacy policies with unclassified no-entry
definitions require explicit review, not a silently refreshed proof.

Process accounting and all initial failures are in the
[pinned receipt](validation/restore-data-only-contributions-v1.json): two focused
three-family runs, one focused next-gate run, small lifecycle/compatibility/observer
checks, zero native builds and zero integrated runs. New-fixture repairs (package
form, current context, comment evidence and response shape), and the demonstrated
physical-type refusal are retained separately from product reds. Full assembly
oracles remain test/frozen verification work, not per-edit confirmation. The full
45/52/159 qualification remains pinned to its original candidate; no arithmetic
readiness claim replaces a future whole run after subsystem gates close.

```sh
PYTHONPATH=. /workspace/amiga-reversing/.venv/bin/python -m tests.restore_workflow.run --implementation current --case disk_data_owner --case retained_string_selections --case retained_asset_pointer_selections --receipt RESULT.json
PYTHONPATH=. /workspace/amiga-reversing/.venv/bin/python -m pytest -q tests/test_restore_data_only_contributions.py
```

Same review draft only: no default/authority/main, target/private game media,
Pandora, pilot or merge changes.

## Dependency-checked independent owner composition after 4870219b

The original normal `concurrent_semantic_independent` red is reproduced and
repaired. The comparator is the historical green receipt at `67d51b68`
(implementation `f1915209`), with the same public `two-owners.s` source and payload
hashes. This restores its behavior through the current single atomic publisher;
it does not restore another writer or weaken exact-parent checks globally.
Exact source/engine/test pins and observed counters are in
[the focused receipt](validation/restore-semantic-independent-composition-v1.json).

The **first actual mismatch** is native `definitions.labels`: typing `pairs`
changes its required label strength from 2 to 3 at offset30; typing `tail`
independently does the same at38. Facts, spans, requests, dispatches, other policy
and independent definitions remain unchanged. The composition fallback **is
entered**, then its blanket whole-definition equality rejects these owned outputs
as upstream inputs. Empty `changed_components` was not the diagnosis.

The existing closed read-only composition now reconciles that label contribution
against canonical named owners and required requests, including the complete
negative claim. Label partition/identity stays fixed. Only supported confidence
changes inside the changed owner are accepted; missing, false, foreign or unknown
claims refuse. Native source declaration/label/alias namespace claims must not
collide. All other upstream definition and policy guards remain exact. Nontrivial
runtime mappings, observations, imported pointer/storage/call contracts and
unknown/destructive effects remain conservative. The normal full-source affine
raw execution view is bound to exact source/load geometry, not its display name.

A decisive safety check also found a **real pre-existing read-set hole**. Change
one same-size instruction to read `10(a0)` instead of `2(a1)`: its base belongs to
A but its effective word lies in adjacent B. A-only analysis leaves it numeric;
clean A+B coalescing renders `Pair_second+2*Pair_SIZEOF`. Base-only provenance
falsely allowed a stale composed operand. The red test proves that difference
before requiring refusal. The same existing native dependency record now carries
the actual displacement and checked read width alongside its base type lookup;
composition checks both, so this consumer conflicts. Out-of-source, indexed,
unknown, store, indirect-call and loaded-pointer cases retain refusal. No second
resolver, optional-diagnostic effect proof, ABI field, cache or persistent map was
added. The real native source change required one rebuild and fresh public
admission; old engine identities are not refreshed.

Focused results on native engine `ea3a586921bc1b19085c9bee894afc26e30a6254b3a5799306a54e2b1f6a4767`:

- Original normal independent and same-owner conflict scenarios both pass.
  Independent publication has **zero discards/retries**; foreground binding and
  comment survive fresh reopen, clean source and exact non-LIFO inverse. The
  same-owner control explicitly conflicts (discard1/retry0) and explicit refresh
  succeeds. Original pre-native barrier is retained.
- Post-native controls use two actual normal clients: a disjoint binding reading
  unchanged Pair plus annotation composes; an **accepted** Pair.second definition
  rename conflicts with pending output; another address cannot steal the pending
  owner's canonical name. No busy rejection is called dependency detection.
- Base, 64 unrelated routines and independently64 unrelated storage extents pass
  the same full lifecycle/oracle/inverse assertions. Final normal scale plus
  post-native run:6pass143.45s. Final extra fail-closed label-column guard and
  native safety/post-native positive:30pass14.96s. Existing owner compatibility:
  9pass45.61s. The final guard only rejects unknown new columns; scale assertions
  were run immediately before it on the same native image, not relabelled as a
  second final scale run. Original native extent checks:28pass6.08s.
- One frozen base lifecycle revision verifies exact native and independent vasm
  assembly with types/layouts/annotation retained after the selective inverses.
  Ordinary saves do not render/rebuild as a precondition. Disk composition,
  arbitrary semantic independence and full compatibility are not newly qualified.

**This is correctness/concurrency closure for fixed-extent primitive owner
bindings, not bounded work or 250ms acceptance.** The changed output cone remains
three consumers and two independent required-label contributions. Composition
still examines whole-subject proof/namespace inputs: spans across the three
versions27→411 for code growth; namespace records64→576 for either growth axis.
The existing whole-owner solve/preparation and publication fallback remain.

Measured `composition:semantic_job` cumulative phase counters (multiple semantic
jobs in the complete lifecycle, **not one save or live/peak memory**):

| Unrelated state | Index lookups | Index hash bytes | Definition hash bytes | JSON parse bytes | Native allocation requests / requested bytes | Exclusive lock seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| None | 59,430 | 1,127,106 | 827,403 | 761,234 | 1,488 /15,058,166 | 0.509 |
| 64 routines | 304,860 | 5,865,759 | 7,627,443 | 8,090,299 | 31,288 /305,442,706 | 1.891 |
| 64 storage extents | 125,852 | 1,827,975 | 2,604,688 | 1,625,706 | 1,944 /21,587,770 | 0.707 |

Other phases, initial setup, readback, inverse, lock waits, implementation/tool
bytes and final guard binding are retained separately in the receipt. Heavy
observers and partially overlapping processes make these work/correctness samples,
not controlled latency medians. Gated job duration includes intentional wait.
No unchanged strict0/64, historical allocation, scoped-diff or250ms gate is promoted.

Ownership/lifetime: existing operation-owned source delta/deepcopy and namespace
sets are retained; native adds only scalar stack temporaries in the existing
callback record. The root set adds effective scalar read coordinates bounded by
operand width, not data-owner length. No retained arena or per-cell native
allocation is introduced. General Python peak/allocator totals and hardware-cache
misses remain unmeasured; fixed graph cardinality is not locality evidence.

| Audit / retirement item | Disposition and next proof |
| --- | --- |
| Blanket immutable native label-strength equality in `restoration_owner_composition.compose` | Replaced only for complete fixed-partition canonical owner demands. Unknown/new producers widen/refuse. Existing shared writer and inverse remain the sole path. |
| Base-only `M68K_ROUTINE_SOURCE_MEMORY_ROOT` read-set | Corrected in the existing native producer, with real coalescing counterexample, effective extent conflict and indexed/unknown negatives. Fresh engine admission required. |
| Old composition unit observer using `control=False` | Retired: unit helper now captures genuine control output like normal dispatch. Its two positives first reproduced the same regression red. |
| Whole-owner native/proof/namespace and metadata preparation | Open. A complete affected contribution/read-set boundary must replace this work before bounded composition is claimed; no cache or distinct-address shortcut added. |
| Actual shared type/name/caller/alias/storage dependencies | Existing conservative conflict retained; accepted shared-type and namespace controls exercised. Arbitrary independent type mutations remain unqualified. |
| Full replacement, disk semantic composition, strict metadata/diff, mutable custody, absolute allocations and cold/usable clocks | Still open separately. Last integrated receipt remains pinned to its original engine/candidate. |

Process: zero integrated runs; one16.26s native translation-unit rebuild/link
(log birth-to-final-write, not profiled CPU). The receipt preserves namespace DTO
zero-default, false unchanged label-claim and over-conservative raw view observer
repairs, not just green runs. A prior31-test focused candidate took156.44s before
the real displaced-read negative justified the new-engine qualification. No
unchanged native rebuild, broad-suite iteration, private media or per-edit byte
oracle. Existing public fixture and frozen comparator were reused.

```sh
PYTHONPATH=. <repository-python> -m tests.restore_workflow.run --implementation current --case concurrent_semantic_independent --case concurrent_conflict --receipt RESULT.json
PYTHONPATH=. <repository-python> -m pytest -q tests/test_restoration_owner_composition.py tests/test_restore_semantic_composition.py tests/test_restoration_owner_definitions.py
```

The focused normal runner deliberately exits nonzero for50 unexecuted required
cases; its two exercised correctness results are green, not whole replacement.
Same draft only; defaults, authority, main, targets, private media, Pandora, pilot
and merge remain unchanged.

## Affected-program transaction work contract after ac83269e

This is a **test-first red checkpoint**, not a bounded-save implementation. The
new ordinary binding witness is in the existing
`tests/test_restore_semantic_composition.py`; no second runner, command, input
mode, publisher or performance threshold is introduced. The unchanged default
normal server is the subject. [Receipt and exact source/engine pins](validation/restore-affected-program-work-contract-v1.json).

For each base/code64/storage64 cohort: one admission/setup, one actual
`target.data_block.element.set`, acknowledged durable result, revision-pinned
instruction and outgoing references, then selected-revision source diff. Clean
full semantic/source comparison, fresh process reopen and exact inverse follow
outside the measured path. The full operand/reference oracle is retained and a
missing operand must fail. Routine attribution scans actual complete admitted
boundaries; no fixture-proximity guess is credited. Existing independent,
shared-type/name conflict, comment and non-LIFO controls remain unchanged at
ac83269e on byte-identical production/native code; they were not rerun or
arithmetically promoted.

All three cases reach the **intended** `whole_owner_document == 0` assertion red,
after source/reference/diff/clean/reopen/inverse checks succeed. An initial
31.76s run reused another fixture's hardcoded routine arithmetic and failed
before the work gate; it is classified as a fixture error, repaired by the
independent admitted-boundary scan. The matched intended-red run took46.56s.
Final base checks also pin actual native refusal and the omission oracle, and
forbid full source/control/layout-family hydration/iteration or consuming
unrelated payloads individually. Native work must be real and inside the original
nine-instruction subsystem, not a missing counter defaulted to zero.

| Stage / observed work | Base | 64 unrelated routines | 64 unrelated storage extents |
| --- | ---: | ---: | ---: |
| Whole-owner documents | 1 | 1 | 1 |
| Materialized definition/source rows | 55 | 631 | 183 |
| Native accepted input instructions / actual queue iterations | 9 /9 | 137 /137 | 9 /9 |
| Replanned source units | 12 | 140 | 76 |
| Semantic-job index lookups | 12,064 | 70,534 | 26,074 |
| Semantic-job index hash bytes | 241,216 | 1,166,263 | 417,224 |
| Semantic-job definition hash bytes | 191,737 | 2,084,863 | 578,124 |
| Semantic-job JSON parse bytes | 158,736 | 1,538,943 | 324,898 |
| Native allocation requests / requested bytes | 369 /3,753,864 | 7,820 /76,358,155 | 484 /5,392,999 |
| Exclusive semantic-job lock seconds | .095 | .399 | .175 |
| Current outgoing-reference lookups | 292 | 1,669 | 1,020 |
| Scoped-diff lookups | 775 | 1,791 | 783 |
| Instrumented durable / usable seconds | 1.040 /1.297 | 3.533 /3.875 | 1.463 /1.778 |

These are single heavy-observer samples, not medians or250ms qualification.
Native allocation requests are neither live bytes nor measured peak. Exact
Python copy-byte and hardware-cache measurements remain unavailable. Input/tool
checks and publisher lock work remain separately counted in the receipt.

### Concrete shared boundary, not a local counter fix

`restoration_current_semantics._save_impl` tries selected reconciliation, then
hydrates `current.document()`. The owner reducer parses the complete metadata and
projects independent assertions plus all layouts. Full native analysis replans
all accepted source, and `CurrentDefinitions.prepare_update` validates the full
candidate (plus full proof rederivation where admitted). Default current
references/diff still consume legacy family records. The publisher writes only
changed objects in many cases, but this does not bound preparation or readers.

The actual output is **not just two decorated instructions**: binding converts
the old bytes cell at30 to a native structured-data owner, changes its required
control label and physical source name/use at0, and creates typed operands20/24.
The same public caller at16 reaches callee24. A direct check through the existing
native boundary API refuses with **`call requires admitted input/effect boundary`**
using the real accepted code and unchanged empty declared-summary list. The
paired region bundle also refuses. This is a checked interface prerequisite,
not permission to infer an empty effect or change the fixture contract.
`OwnedOutputReplacement.region` further requires instruction-only output,
complete-empty bodies and preservation of control; `m68k_region_source_bundle.inc`
explicitly constructs that instruction/expression-only contribution. Applying
it to this binding would retain the old data/label/source use. No such shortcut
or partial permission is enabled.

The chosen implementation unit is **one accepted owner-qualified contribution
transaction**, extending the existing shared region contract rather than adding
another representation:

1. Admission/full production emits the actual native callee/entry import and its
   code/policy positive/negative claims into existing cold accepted boundaries.
   Selected transfer consumes that same import; unknown domains stay unknown.
   Do not feed a derived contract back as an authored pure-function assertion.
2. Full and selected native generation own instruction **and physical body,
   label/control, declaration and use** contributions by stable source ranges.
   Complete-empty and unknown remain distinct. Region replacement must retract
   old bytes/instructions/aliases and preserve overlapping support/multiplicity.
3. Planning consumes keyed canonical owner/type/extent and namespace claims.
   `source_policy_inputs` full-family fingerprints and `TargetMetadata`/layout
   projection cannot remain the ordinary authority check. Versioned admission
   must preserve logical proof identity, old frozen reads and explicit migration.
4. The existing atomic publisher consumes only the selected complete
   contribution and authenticated ancestors, not a filtered full document.
   Disjoint accepted work survives without another solve; actual shared
   type/name/callee/storage/alias changes conflict or widen off-lock.
5. Current source/outgoing uses and selected-revision diff read those same
   primary cells/deltas. Intrinsic routing ancestry and the existing exact
   metadata/diff red stay counted; a primary-payload win is not flat total work.

Ownership/lifetimes: immutable originals/tools stay with the existing operation
lease and current mutation/publication guards. Selected policy/source records
are borrowed until the synchronous solver; compact instruction/body/range and
claim arrays are operation-owned. Native outputs live until the existing root
transaction consumes them; unchanged immutable pages are shared. Cold boundary
proofs do not enter hot source bodies. No whole-document copy, per-cell native
heap allocation, retained solver packet, optional-diagnostic cache or post-save
index is justified. These are design requirements, **not measured savings**.

Retirement criteria: remove the ordinary full-document owner reducer/preparation
for the admitted class only after this exact normal contract, original
composition/conflict controls, corruption/stale/abort, restart/selective inverse
and one final independent frozen byte oracle pass. Keep the full producer for
real broad closure and explicit old-format/migration/export needs; do not simply
filter its output or revive the old projection/edit session as a second writer.
The current code has not yet implemented that complete replacement, so the gate
stays red. There is no new production metadata or speculative cache to retain.

Process: zero native builds, integrated runs or full-media rebuilds. One matched
three-cohort run after the fixture repair; two base-only contract hardenings
10.43/9.28s and two small native-interface probes. Existing public fixtures and
engine `ea3a5869` reused; no private media, targets, defaults, authority, main,
Pandora, pilot or merge changes. No before/after improvement is claimed.

```sh
PYTHONPATH=. <repository-python> -m pytest -q tests/test_restore_semantic_composition.py -k affected_program --junitxml=RESULT.xml
```

## Native accepted callee inputs after 8cc692aa

Implementation prerequisite, **not a completed bounded binding writer**. See
`docs/validation/restore-native-accepted-callee-input-v1.json` for the exact source
and engine pin, commands, introduced work and unchanged failing gates.

The existing native callee proof now records the actual accepted code inputs
from its own worklist. The existing function-summary exporter and this cold
contribution share one serializer. Admission binds that newly produced record
to the original, canonical owner, context and engine in the existing dependency
components; it does not create an authored purity declaration. The ordinary
source-node collector emits one call-use contribution from the actual selected
transfer input. Solver visits overwrite that node's cold output; they are not
independent producer supports and are not deduplicated after emission.

`AcceptedCallImport` serves materialized admission and selected current roots.
It checks the callee's accepted code geometry/CPU, exact owner/input/engine,
negative configured-call lookup, nested callee claims and canonical runtime
mapping. The same ordinary transfer consumes the transient effect definition.
Unknown register/memory/escape partitions remain unknown. Unclaimed static-data
policy inputs, configured nested contracts, recursive/SCC imports, ambiguous
runtime mapping and unsupported generated/stack results refuse or widen; they
do not acquire a complete-empty effect. A removed call-use row is compared to
actual paired native output, including when a declared transfer could still
execute. Consumed cold-object corruption is caught by the existing exact object
publication guard, including when its parsed value was already borrowed.

The normal saved two-owner fixture proves that the selected caller consumes its
admitted helper effect using seven caller nodes and two callee code claims,
without `CurrentDefinitions.document()`. It produces the same real field
operand as full analysis. The ordinary complete writer also saves the new data
body and physical use, reopens from a fresh server, and undoes exactly. This
selected caller result explicitly **cannot publish** while the helper/data/
control contribution is incomplete. No new edit command, store, writer, replay,
source-text rewrite or full-candidate filtering is introduced.

Ownership/layout: the native proof's temporary contiguous code-claim array is
sorted and freed in that proof; exact claims live in the lookup arena. The
helper's two claims request 32 bytes, with 32 bytes of temporary claim storage
reported by native code. One node pointer (8 bytes on this host) addresses a cold
call output (24 bytes by this ABI layout) allocated only for a captured call,
not per solver visit. No state packet is persisted. FFI input arrays and import
maps die at the synchronous selected solve. Measured allocator requests include
these changes; the pointer/record layout calculation is not a peak or hardware
cache measurement. Native/Python retained peaks and hardware cache effects are
not newly qualified here.

Two incomplete changes were removed before retention: automatic certification
of new caller/helper regions and its extra preparation (the base ordinary save
rose to 517 native requests / 5,380,405 requested bytes). Certification has no
use until entry/body/control replacement is complete. The old serializer body
is replaced by the common formatter, and per-transfer call-use callback output
is replaced by one owned source-node contribution. **No whole-owner normal
writer is retired yet**: its complete output is still required for this binding.

Remaining shared boundary: at helper24, the ordinary native facts separately
record an affine memory root30 and a type lookup that misses before the binding
and resolves to `Pair`, array count2 afterward. The affine root is not a typed
value's established concrete pointee. `typed_flow_provided_entry` currently
requires a nominal type for independent register inputs; the Python region
entry handoff carries only nominal roles. The same contract must import the
actual affine/value/alias/absent domains without manufacturing a type or target.
Then the selected native generation must produce complete physical body,
label/control and use contributions for this caller/helper/data-owner closure,
which `OwnedOutputReplacement.region` currently forbids. Keyed layout/owner
planning and current reference/diff reads must also replace the remaining
whole-family adapters. These are dependencies of the original unchanged
base/code64/storage64 red, not permission for another narrow save lane.

Retirement exit remains that original normal work gate plus independent source,
selective inverse, actual shared-conflict/disjoint composition, restart and
frozen byte parity. The full producer remains necessary for genuine broad
closure and migration/export. Allocation, strict total metadata, mutable-tool
publication and 250 ms gates are neither waived nor inferred from this native
input result. No full integrated sweep or private media was used.

ABI/migration guard: inferred-call provenance is a separate v4 region-call
argument. The established entry structure is unchanged; the v3 binary shim
enters the same producer with no inferred imports. New consumers refuse an
older tool before FFI entry. No-import control proof preimages remain byte-for-
byte compatible; only an actual nonempty callee claim adds a new dependency.
Authored positive call definitions remain solely in primary policy, with one
use record rather than a duplicate unusable inferred definition. The binary
shim is compatibility-only and can retire after external v3 consumers are
accounted for; it is not another analyzer or mutation path.

## Owned caller/helper/data transaction after b5f9ca35

Implementation `b679ce6a`, profile clarification `16f1c373`, engine
`a32ddc51abc581b03128adca533daac8ab2f2eee805b33be146121e05bb65d11`.
[Receipt and exact focused commands](validation/restore-owned-caller-data-v1.json).
This closes the **functional joint transaction**, not the original bounded-work
or 250 ms gate. The original work test and allocation ceilings are unchanged.

The normal raw binding save now uses the actual accepted caller/helper closure
and the existing ordinary call-entry join. Affine root30 and the value/pointee
of A0 remain distinct: the root stays known while the nominal lookup changes
from absent to `Pair` array2; no concrete pointee is manufactured. The complete
native generation includes both field operands, physical use/name, data body,
label/declaration and every owned positive/negative query contribution. Removing
the interpretation withdraws them through the same producer. An early version
which retained old source-type query rows was corrected; the independent full
semantic-row oracle now checks the entire contribution, not just source text.

`accepted-program-definition-v1` lives in existing cold dependency components,
bound to exact owner, original, engine, entry and code/CPU claims. Incomplete
entry/reader closure, aliases, opaque effects, runtime/context imports, unknown
body/label producers and unowned outside consumers refuse/widen. Effective
memory extents count, including a base outside the changed owner. Canonical disk
**owner** routing is proved for Main and its isolated same-address overlay; this
is not new canonical-symbol-program or arbitrary SCC coverage.

Both native producers use the common owned generation/body capture. The
ordinary atomic component/project publisher remains the only writer. Exact
reopen, inverse and non-LIFO composition pass. The pre-native independence gate
accepts the original work with zero discards/retries; the post-native shared
binding/type/name controls still distinguish actual overlap. Composed nominal
query observations can require wider rederivation after adjacent owners
coalesce. That result is never treated as current by changing a digest; failed
preparation allocations/time are reported as `accepted_owner_attempt`.

Focused qualification at the implementation pin: **44 pass, six red, zero
skipped, 262.103 s**. Raw and canonical disk frozen native+vasm/media byte checks,
clean source/control and full semantic-row agreement, fresh server reopen,
conflict/selective inverse, data-only and loaded-pointer controls pass. The
profile-only follow-up repeats the unchanged code64 red in 26.793 s. No integrated
or full compatibility sweep was run. Earlier-engine byte proofs are not credited.

| Actual ordinary save stage | Base | Code64 | Storage64 |
|---|---:|---:|---:|
| Joint-generation selected instructions | 9 | 9 | 9 |
| Whole preparation's accepted subject | 9 | 137 | 9 |
| Entire semantic job C requests | 462 | 7,440 | 641 |
| Entire job C requested bytes | 4,168,647 | 57,663,262 | 6,480,338 |
| Job index lookups | 12,246 | 70,744 | 26,256 |
| Job object JSON bytes parsed | 123,460 | 1,191,832 | 222,648 |
| Foreground server route, seconds | .065 | .065 | .082 |
| Durable CLI-observed seconds | 1.359 | 3.167 | 1.902 |
| Current instruction + reference readback seconds | 1.630 | 3.566 | 2.235 |

These are heavy-observer single samples, not medians or 250 ms qualification.
Foreground server time excludes CLI startup/transport; durable/current clocks
include the normal CLI/poll route. Total base/storage native costs increased;
code64 fell versus the prior whole-operation receipt. Nine selected nodes are
**not** total operation work: the publisher still invokes whole-owner
`type_scopes.capture`. The profile clarification deliberately leaves the original
whole-subject counter intact rather than letting a component counter pass it.

Ownership/layout and retirement: original bytes are borrowed synchronously;
FFI instruction/fact arrays are contiguous and operation-owned. Each phase's
ordinary solver/lookup and generation arrays are released after capture. Native
identifier claims now come from that same source plan, removing the redundant
per-record C rematerialization/classification round trip. Full canonical capture
uses the same helper and the duplicate artifact builder is removed. Call-use
outputs occupy one exact graph-lifetime array, replacing individual lookup-arena
allocations. No native packet, cache or journal becomes saved authority. Requested
allocation totals are not live/peak or hardware-cache measurements; those are
not newly qualified.

All six reds are product/work controls: three still materialize the owner and
read/reconcile unrelated records; two now meet **481 requests** (previously485)
but request **3,325,957 > 3,325,861 bytes**; the call-effect control is **374 vs350
requests** (not the older386). The96-byte excess is four24-byte cold call records.
No ceiling was raised. Dense source projection maps, full policy JSON and full
publisher proof preparation also grow: component policy serialization is
10,060/39,452/62,467 bytes and FFI inputs46,212/73,348/47,236 bytes. No normal
whole-owner preparation/readback adapter can retire on this evidence.

The next coherent boundary remains primary keyed physical-owner/policy/namespace
claims plus region/proof publication. In particular, `prepare_update` re-enters
`type_scopes.capture` after receiving complete owned outputs; that revisits
unrelated proof subjects. Its actual positive/negative imports must be owned and
updated with the same native generation, preserving unchanged proofs or marking
unproved ones unknown without silently refreshing them. The v1 owner ledger,
`current.document`, dense source indexes and full reference/diff readers remain
explicit retirement items behind the original gate.

Iteration costs: native changes required several incremental compile/debug
passes (declaration, owned evidence lifetime and dense-map ABI repairs); compile
wall time was not separately instrumented. Small disk-fixture failures happened
before the intended assertion (directory, authenticated media paths and raw
versus canonical context); they were repaired using existing normal routes,
without relaxing a guard. Valid disk qualification took10.18 s before the final
pin. Frozen exports/rebuilds stay outside ordinary save timing. No private media,
new machine input, target, default, authority, main, Pandora, pilot or merge change.

## Owned binding proof-root replacement after de46e4df

Test-first checkpoint `01e78936`; implementation `3e07f72b`. The normal-entry
witness fails on the old implementation at the intended whole-owner capture
assertion, then passes at base/code64/storage64, with fresh reopen and exact
inverse. [Pinned receipt](validation/restore-owned-binding-proof-replacement-v1.json)
contains commands, exact engine/source identities and phase counters. Native
engine `a32ddc51…` is unchanged; no rebuild or integrated qualification was run.

The certified caller/data transaction now gives the **same** admission proof
producer its authenticated native entry/site set. `prepare_update` replaces
only affected physical type/routine proofs; unrelated proof objects keep their
exact dependency guards. It neither re-solves unrelated entry roots nor
re-binds their old proofs. Selected region binding opens the named proof keys
instead of enumerating/opening all routine proofs. Full admission and genuinely
wider work retain full capture. A preserved proof whose old global dependency
changed must still refuse/widen; preservation does not certify it current.

The coherent focused run is **34 passed / 3 failed / 0 skipped**, 239.12 s. The
three failures are the **unchanged original** normal-binding work gate, after
actual source, clean semantic/diff oracle, fresh reopen and exact inverse pass.
The same run preserves real shared-type/name conflicts, original-result
independent composition and selective undo, unknown/missing/corrupt import
refusal, and raw/canonical-disk source/byte controls. Four focused shared-writer
compatibility checks pass on the pinned implementation (7.09 s).

| Whole semantic job | Base | Code64 | Storage64 |
| --- | ---: | ---: | ---: |
| Native allocation requests, old → new | 462 → 462 | 7,440 → 624 | 641 → 641 |
| Native requested bytes, old → new | 4,168,647 → 4,168,647 | 57,663,262 → 5,629,918 | 6,480,338 → 6,480,338 |
| Authenticated object bytes | 450,537 | 2,876,568 | 1,012,936 |
| Parsed object bytes | 130,158 | 1,061,910 | 222,196 |
| Index lookups | 12,054 | 63,238 | 26,064 |
| Object bytes authenticated under lock | 293,827 | 1,652,824 | 660,718 |

This removes substantial unrelated native proof work, **not** the metadata
slope. Base parsed work increases by 6,698 bytes: the affected prior type proof
is explicitly consumed to refuse an outside nominal owner. The complete job,
not just the nine-node native output component, is measured. Actual guarded
mutable native bytes remain 14,638,960 under lock. Single instrumented CLI
samples take 1.08/2.53/1.53 s durable and 1.34/2.91/1.84 s through current source
plus outgoing references. They are neither repeated medians nor a 250 ms pass.
Allocation requests are not owned capacity, peak live memory or cache misses;
those measurements are not newly supplied.

Audit/retirement disposition:

| Boundary | Current disposition / exit proof |
| --- | --- |
| `prepare_update` → `type_scopes.capture` for certified owned binding | Whole-owner root solve and unrelated proof rebinding retired for this caller. Full/selected use the same producer; before/after complete native program, placement/type stability and outside nominal ownership are checked. Direct selected/full proof parity and changed/missing claim negatives pass. |
| `_save_impl` → `current.document` / `owners.apply` | **Open original red.** Still full source/policy preparation. No bounded ordinary-save claim. |
| `policy/data_block_layouts` and `source_policy_inputs` v1 | **Primary representation prerequisite.** Layouts are a whole value and the independent-owner ledger binds five projected families by one non-composable SHA. Replace these with canonical keyed owner/projection and namespace claims at the same root before removing validation; do not bolt on a lookup cache or refresh proof hashes. |
| Native source input and raw current references/diff | **Open.** Full fact/span/policy imports and old family reads remain; code64 outgoing reference authentication is 353,746 vs 70,904 bytes at base. Keyed proof-root replacement alone does not migrate source authority/readback. |
| Historical allocation controls | 481 request ceiling, 96-byte excess and call-effect 374/350 red remain unchanged from the preceding receipt, not waived or newly requalified. |
| Older propagation observer | Reproduced on unchanged `de46e4df`: `entered.wait(30)` fails before its assertions because its patched entry points do not observe the current selected route. Same failure on the candidate; no assertion weakened. The real normal-client composition/conflict controls above pass separately. |

Process overhead is recorded separately in the receipt: first red 5.58 s,
selected-root controls 33.24 s, direct parity 1.24 s, coherent run 239.12 s,
compatibility 7.09 s and matched stale-observer diagnosis 31.85 s. A small
old-proof comparison-elision trial consumed 77.80 s plus a 38.22 s
compatibility/observer check; its ~1.66 KB/48-lookup saving did not address the
main boundary and was left out. No repeated engine build, private admission,
default/authority change or target publication occurred.

## Keyed physical-policy authority after 2f53ec05

Test-first `a4155cdd`; primary implementation `e3c9909d`; composed-inverse
caller repair `b74f91c4`; current-input reader `6d8ea595`; completeness/withdrawal
guard `3fb7f233`. [Pinned commands, outcomes and actual phase counters](validation/restore-keyed-physical-policy-authority-v1.json).
Engine `a32ddc51…` is unchanged. No engine build or integrated sweep was run.

**Gate changed:** all three **unchanged** normal raw binding work cases
(base/code64/storage64) pass: no `current.document`, whole symbol resolution,
whole-family borrow/iteration, or unrelated source payload reads across save,
current source/outgoing references and scoped diff. The same nine actual native
instructions produce caller/helper, physical body and source-use replacement.
Clean full semantic/diff comparisons, fresh reopen and exact inverse pass.
This is not a flat total-metadata, allocation, disk-scale or latency result.

`source_policy_inputs` v2 now owns keyed independent assertions and native
namespace/consumer contributions at the existing authenticated component root.
Layouts and projected physical rows use stable owner/extent keys. Complete
extent/name lookups include absence; foreign owner/input/engine/context binding,
changed type/call inputs and real outside readers cannot be silently ignored.
Missing, unknown or escaping native observations remain explicit barriers.
The normal typed input goes to the existing accepted-program producer and one
atomic publisher. A saved whole-family fingerprint is no longer its permission.
The old v1 fingerprint exists only in cold interchange/wider compatibility.

Eligible raw source uses the existing `accepted_source_program` cells and
separately addressed `accepted_source_dependencies`. Old source-selection,
expression and diagnostic families are removed from these roots, not retained
as writable aliases. Native identifiers remain partial where their producer
is partial; no complete rename permission is invented. Physical declarations
keep native coordinate/type identity and emission order across renaming.
Current source, outgoing references, diff and explicitly requested converged
inputs consume these same records. Converged inputs require the complete saved
policy binding; an omitted type dependency does not become current. A nominal
`Pair` observation still does not invent a concrete pointee.

The coherent pin at `e3c9909d` is **41 pass / 1 product regression / 0 skipped**,
284.66 s. Counts include 24 native/guard prerequisites, three selected-proof
stage witnesses, three raw lifecycle/authority/migration witnesses, one disk
correctness/frozen proof, three original ordinary-work cases, four concurrency
cases and four focused compatibility tests. Stage witnesses are not substitutes
for the three end-to-end assertions. The sole failure was non-LIFO composed
inverse: its existing caller omitted the required native body capture. The
unchanged code64 concurrency/selective-inverse case passes at `b74f91c4`
(110.83 s), including both undo orders and independent clean comparisons. This
is a separately pinned follow-up, not a second all-42 run.

A focused red exposed the existing `instruction_inputs` reader ignoring the
new binding (9.02 s). Its shared-binding/read-site repair plus migration pass
at `6d8ea595` (two tests, 22.65 s); complete-binding omission and post-undo actual
input withdrawal pass at `3fb7f233` (one test, 10.71 s). The frozen disk proof
remains pinned to `e3c9909d` and the unchanged engine; no later byte-emitter
change or new machine/cache claim is made. Disk proof covers one canonical
owner, same-address overlay/unrelated owner preservation, fresh reopen/inverse
and independent native/vasm complete-media equality, not disk64 scaling.

### Ownership/layout ledger for this slice

| Actual representation/buffer | Owner/lifetime and copies |
| --- | --- |
| Primary physical row `[ordinal, definition]`; extent/type/name aliases | Existing immutable component/index. Aliases reference the same payload. No second policy map/cache. Ordering is cold emission metadata; identity is owner/coordinate/type. |
| v2 independent/namespace/consumer contributions | Same atomic owner root. Distinct native namespace producer records retain separate contributions; selected positive/negative queries borrow only consumed rows. Old logical proofs are not refreshed when the codec changes. |
| `AcceptedPhysicalBinding` selected dictionaries and native input arrays | One operation/resource frame. Python descriptors are borrowed; selected candidate dictionaries and ctypes handoff arrays are operation-owned. No per-cell native heap representation was added. |
| Native before/after generations and artifacts | Existing solver, transfer and capture ownership. Complete site outputs are copied across the existing FFI; artifact closes after capture. No native arena is saved or retained as authority. |
| Publisher consumed/written sets and immutable ancestors | Existing `ScopedComponentUpdate` and final guarded HEAD. Final object/original/tool authentication and durability stay intact. Frozen readers keep their revision. |

Measured allocation requests below are C allocator instrumentation, not total
owned capacity, Python allocation count, live/peak memory or cache locality.
Those measurements are not newly supplied. Full admission/migration owns its
whole-state audit; normal reopen does not replay. The migration witness uses
the actual state entry, preserves existing logical proof values verbatim and
forbids `dc.migrate`/`reconcile_artifact` during migration. Old fixture generation
is a one-time full importer, not credited as migration work.

| Whole ordinary raw semantic job at e3c9909d | Base | Code64 | Storage64 |
| --- | ---: | ---: | ---: |
| Native requests | 459 | 481 | 471 |
| Native requested bytes | 3,936,943 | 4,118,032 | 4,035,952 |
| Authenticated object/index bytes | 595,669 | 940,326 | 858,259 |
| Definition payload portion | 143,670 | 143,708 | 143,708 |
| Index portion | 451,999 | 796,618 | 714,551 |
| All instrumented JSON parse bytes | 327,579 | 556,045 | 508,863 |
| Index lookups | 38,610 | 42,154 | 52,149 |
| Authenticated object/index bytes under lock | 363,229 | 540,148 | 501,025 |
| File syncs, whole job | 259 | 273 | 281 |
| Exclusive lock held, seconds | .092 | .397 | .194 |
| Client save-completion observation, seconds | 1.630 | 2.655 | 2.244 |
| Through actual current source + outgoing references, seconds | 1.917 | 3.216 | 2.622 |

These are single instrumented CLI observations, including readiness polling,
not repeated unprofiled medians or pure commit clocks. Server interpretation
routes measured .064/.240/.122 s; these exclude CLI startup and are not a
foreground client-budget pass. The mutable native guard still reads
**14,638,960 bytes under lock**. Authentication has not been moved or waived.

**Cost tradeoff remains material.** Against the preceding same-engine receipt,
authentication changes 450,537/2,876,568/1,012,936 to
595,669/940,326/858,259 bytes. All-JSON parse bytes change
181,417/1,212,744/400,256 to 327,579/556,045/508,863. Base cost increases;
storage parsing and base/storage lookup counts also regress. File syncs rise
from 157/161/159 to 259/273/281. Removing unrelated payloads is real, but the
routed/proof/publication representation is **not** an overall performance
qualification. No ceiling or existing strict control is raised.

### Audit/retirement update

| Code boundary / finding | Disposition and remaining exit proof |
| --- | --- |
| `_save_impl` full-document accepted-binding attempt | Removed for the certified ordinary binding class. `AcceptedPhysicalBinding` supplies keyed input and the shared native/publisher contract. Unsupported closure uses the single measured wider producer. |
| v1 owner/policy authority and old raw source-family writes | Replaced for admitted eligible roots. Old encoding is read-only migration/cold interchange; full wider production can explicitly replace unsupported coverage. Retain readers until migration/full-replacement gates permit deletion. |
| Current source/reference/diff/input adapters | Selected owned-cell readers are exercised. Diff no longer reads absent legacy expressions or counts physical aliases as duplicate declarations. The input reader checks the same complete binding, including withdrawal/reopen. Incoming/unanchored and unsupported producer reads remain wider. |
| Compatible rebase and non-LIFO inverse | Existing wider composer is retained, with common actual native body capture at each publisher caller. Original result is not discarded/re-solved. This is explicit wider work, not bounded composition or a second writer. |
| Publication/index work and extra barriers | **Open.** `definition_physical_policy._prepare_binding` constructs multiple effective indexed roots while deriving proofs and namespace dependencies; final publication/authentication still traverses ancestry. No unrelated payload scan remains in the certified class, but repeated routed/staged metadata and durability cost remain. A shared transaction/proof staging boundary must remove this without a shadow store, dropped barriers or excluding counters. |
| Other semantic/context/alias/external-owner coverage | **Open/conservative.** Raw owned-cell type operations without complete regional output use wider native replacement; unproved consumers, memory/escape, canonical-symbol/package producers and arbitrary cross-owner propagation are not certified by this fixture. |
| Absolute allocation, strict total work, 250 ms, mutable tool custody | **Still open.** Historical allocation controls are not re-scored from another fixture. No inherited cold/live median, machine cache, disk64 scale or full replacement claim. |

Iteration overhead: focused 8–14 s runs diagnosed real diff/ordering, storage
admission shadowing and normalized-source-group issues. Separate diagnostic
repeats/observer repair did not earn acceptance credit. One migration setup
first hit its stale-import guard before the intended assertion; the old full
fixture was repaired, then migration was proved without replay. There was one
coherent focused qualification, one targeted selective-inverse rerun and the
small current-input red/green follow-ups above. No unchanged native rebuild,
private/game admission, integrated matrix, default/authority, target, Pandora,
pilot, main or merge change.

## Operation-owned publication records after 8998de07

Red contract `eee34fb7`; canonical fixture correction `a0730d9a`; shared
implementation `6702cabd`; genuine-output timing control `c13ed543`.
[Exact pins, commands, phase work and clocks](validation/restore-owned-publication-records-v1.json).
No native source/build or authority/default change. Engine remains `a32ddc51…`.

**Changed gate:** ordinary raw and canonical-disk binding preparation no longer
constructs three throwaway durable owner roots (7, 8 and 9 groups) before the
final 10-group root. All four 0/64 normal root-build assertions pass. Three
existing-codec parity cases cover additions, removals, complete absence,
unknown names and unchanged logical dependency identities. A proposal cannot
be serialized/persisted as an authoritative root. The three original raw
end-to-end scoped-work cases remain unchanged and green.

### Decision, ownership and retirement

The shared boundary is `MetadataMap.proposed` / `ProposedGroups`: an
operation-owned affected-key delta and removal set over the authenticated
immutable parent. Portable changed group headers normalize through the SAME
existing codec; subsequent proof phases share those normalized records. Base
chunks/definitions are borrowed, not copied or globally enumerated. Selected
name enumeration preserves the primary fallback bucket and exact absent keys.
This is compiler/publication input state, not a lookup cache or saved authority.
It has no durable root descriptor and cannot escape through `record`/`prepared`.

Full/wider preparation, physical binding, canonical-source validation and shared
region proof preparation use this one contract. `ScopedComponentUpdate.stage`
continues to write the final changed-key union through the existing index and
publisher. All file-content/name barriers, final input/tool/object checks and
locked HEAD comparison stay in place. Current readback still opens the actual
published revision; exact historical completion is not relabelled current.
There is no second writer, object database, segment format or new command.

| State/buffer | Owner/lifetime / unavoidable work |
| --- | --- |
| Saved primary definitions and original/tool identity | Existing immutable roots and admission/custody. No semantic proof identity refreshed; no new admission or wire format is needed for this change. |
| Proposed affected headers, normalization table, removed names | One operation. Small key/record dictionaries with shared immutable chunk roots; no whole-parent clone or durable intermediate owner tree. Only requested changed headers normalize. |
| Native transfer/capture arrays, source cells and cold imports | Existing native producer/lifetimes, unchanged. C allocation limits remain actual gates; this change makes no native-layout/cache-locality claim. |
| Final changed-key union, index nodes and manifest | Existing off-lock stage and atomic publisher. Every newly created file still syncs before its parent root/name and HEAD. Frozen readers retain their own root. |
| Current source/reference views | Same saved revision and authenticated reader, after durable completion; no warmed full-output copy or hidden post-save propagation. |

Retired runtime work: three physical-binding owner-root constructions; five
wider-prepare root constructions; the root built solely for canonical validation.
Shared region binding uses proposed records instead of forcing a durable root
or an untyped map into proof preparation. Admission/migration and actual final
publication still build real roots where required. Old saved formats retain
existing authenticated readers; codec parity proves no new physical migration
or compatibility writer is introduced.

### Measured result and limits

The diagnostic trace runs one real ordinary mutable binding, then actual current
source/outgoing references, and exact inverse. It records root builds and real
object creations, not just dispatch. Initial disk setup refused the wrong target
context before its intended assertion; only that fixture adapter was repaired
using the existing canonical `normal_edit` route, then disk reds were rerun.
The guard itself was preserved.

| Ordinary semantic job | Raw0 old→new | Raw64 old→new | Disk0 old→new | Disk64 old→new |
| --- | ---: | ---: | ---: | ---: |
| Intermediate owner-root builds | 3→0 | 3→0 | 3→0 | 3→0 |
| Put attempts | 416→264 | 430→278 | 421→269 | 435→283 |
| New object files | 257→240 | 271→254 | 262→245 | 276→259 |
| File syncs | 259→242 | 273→256 | 265→248 | 279→262 |
| Authenticated object/index bytes | 595,669→585,592 | 940,326→930,249 | 602,045→591,968 | 946,700→936,623 |
| Index lookups | 38,610→38,137 | 42,154→41,681 | 38,622→38,149 | 42,166→41,693 |

This removes fixed redundant work, not the dominant remaining cost. Raw total
byte growth stays **344,657 bytes**, exactly the old 0→64 slope. Definition
payloads stay about143.7KB; routing/proof ancestry still grows. The index-page
observer records247/433 payload allocations and134,615/235,985 aggregate owned
capacity bytes for raw0/64 (not live/peak memory). Native job requests stay
459/481 and requested bytes3,936,943/4,118,032. No new Python allocator-count,
server/native peak or hardware-cache profile is supplied. These are explicit
measurement gaps, not locality claims.

The mutable native guard still authenticates **14,638,960 bytes under lock**.
That is a fixed custody obligation here, distinct from unrelated-code growth;
it was not moved, cached away or weakened. The measured saving is not a reason
to declare the strict work gate or ordinary workflow fast.

The existing matched warm timeline now includes actual outgoing references.
Four explicit pinned-raw/sealed-disk cohorts alternate old root construction
and the proposed-record path, with three samples per mode per CLI/session.
Setup, first authenticated access, worker completion, readback and cold restart
are separate. **Observer repair:** the first comparison reused the same field
spelling across modes, so its second arm reused semantic output objects and
reversing order reversed the apparent winner. Its88.20s run earns no performance
credit. `c13ed543` uses distinct equal-width names and checks the actual dependent
references are distinct; deliberately duplicated semantic outputs fail that
same assertion.

| Genuine median usable seconds, source + refs | Raw0 | Disk0 | Raw64 | Disk64 |
| --- | ---: | ---: | ---: | ---: |
| Live session old→new | .328→.255 | .277→.276 | .245→.250 | .306→.286 |
| Fresh CLI operations old→new | .638→.638 | .748→.710 | .748→.738 | .692→.685 |
| Candidate live min–max | .254–.295 | .276–.306 | .230–.291 | .282–.295 |

No candidate cohort passes all-sample250ms usable latency. Three samples and
mixed changes do not prove a general end-to-end speed win. Session dispatch,
historical status wait and current views remain separately clocked in the
receipt. Cold startup/current access remains separate and is not replaced by a
warm-session score. The explicit pinned cohorts do not waive mutable/default
checking.

One pinned focused qualification at `c13ed543` is **41 pass / 2 unchanged
allocation reds / 0 skipped**,362.10s. It covers the unchanged three raw scope
cases, raw/disk root parity, actual dependency conflicts versus disjoint
composition, both selective undo orders, old/frozen roots, same-size consumed
object/refusal controls, lost unsynced child contents/names, failed barriers,
crash/restart and one independently rebuilt frozen synthetic disk (native+vasm,
complete original coverage). The two active-cell allocation cases stop at
**481 requests / 3,325,957 bytes** versus the unchanged3,325,861-byte limit (+96).
Their later assertions are not credited. The separate350-request gate is not
newly requalified. No integrated matrix or full compatibility sweep was run.

### Remaining primary-reference blocker and exit test

| Finding / exact boundary | Disposition / smallest credible next proof |
| --- | --- |
| `definition_components._put/_read` and `definition_project_index` child pages | **Open dominant fragmentation.** Digest-only child references resolve to one canonical JSON file per digest. After removing intermediate roots,240–259 new files still appear. Directory sync cannot make unsynced independent file contents durable; existing child-loss controls stay. |
| Packed changed-record publication | **Not installed.** A safe next candidate needs one versioned PRIMARY reference/extent contract: direct location plus per-extent authentication from the existing root, one operation-owned changed-record buffer, durable bytes before root/HEAD, unchanged old-root reads and checked migration. A side locator cache/index or whole-pack authentication for a tiny read would repeat the rejected design. Prototype actual selected read/write cost first, including corrupted location/content, interruption, frozen reader and omitted-extent negatives; reject a candidate that raises overall fixed-touch work. |
| Routing/proof/readback growth | **Original strict gate remains red.** Root-build retirement removes473 lookups/10,077 authenticated bytes per raw job, not the unrelated-state slope. A packing cut alone does not certify namespace/proof locality; both must stay observable. |
| Allocations and250ms | **Red.** +96 bytes remains unchanged; live usable tails and cold CLI remain outside250ms. No threshold or score change. |
| Broad/unsupported dependencies and old retirement | Keep existing off-lock wider solver/publisher, explicit migration/verification, and conservative unknown/alias/call behavior. Full replacement, old-path cutover and private pilot remain blocked, not inferred from41 cases. |

Process accounting: first raw trace9.14s; initial matrix38.70s (two disk setup
failures); corrected disk reds28.44s; unit/disk check9.54s; structural parity
matrix54.80s. The invalid matched comparison88.20s and its corrected89.80s run
are separated above. One final focused qualification362.10s. There were zero
native builds, zero integrated sweeps, no broad render/build per ordinary edit,
no access/authority/default, private media, game target, Pandora, pilot, main or
merge changes. The public disposable fixtures use the existing normal harness.

## Primary extent-reference contract after 5fa8015f — test first

This contract is an encoding/publication replacement, not another source
analysis or input-authority mode. The current digest-only JSON path remains
until the candidate passes these gates through normal Restore. Primitive pack
write speed or an externally supplied lookup map cannot qualify adoption.

1. **Identity and address:** every primary root/reference has a versioned logical
   identity and an independently authenticated bounded address. Bounds, record
   kind, canonical owner and revision context are checked. Same logical bytes at
   another physical address do not permit the publisher to skip its actual
   consumed/written extent guard. Unknown or absent ownership remains unknown.
2. **Direct cold access:** an authenticated parent supplies its selected child's
   address. Opening a saved revision in a fresh process must neither scan other
   extents nor reconstruct a digest-location map, traverse prior commits, or
   re-admit originals/tools. No global locator is a second source of truth.
3. **Set closure:** local references within one new set and external references
   to older sealed sets are explicit. The root binds complete set identity and
   all required extents. Self-addressing by a not-yet-known whole-set hash cannot
   be solved by an unauthenticated placeholder or a later mutation of a root.
4. **Publication:** one operation owns new canonical records and their storage
   addresses. Sealed data content and required names become durable before any
   component root, then project root, then HEAD. No per-file content barrier is
   merely omitted. A failed/aborted writer never makes a partial root current.
   Existing reader snapshots remain valid through competing saves and restart.
5. **Correctness:** all consumed extents authenticate after preparation at the
   final guard. Wrong location, corrupted/truncated data, missing durable child,
   stale owner/engine/root and true namespace/type/call conflicts refuse. Genuine
   disjoint composition and selective inverse preserve each accepted change.
6. **Migration:** old state is fully authenticated before conversion. Current
   definitions/original bytes remain authority; no history replay or silent
   refresh of stale semantic proof identities. Encoding-only migration has no
   authored delta. Old physical readers become migration/frozen-only after
   coverage, never a permanent alternate ordinary writer.
7. **Work:** fixed touched/dependent records at raw/disk base/+64 must not scan
   unrelated extents or add a selected-read/authentication/parse regression.
   Content barriers must follow sealed publication layers, not record count.
   Admission, ordinary cold access, repeated live save/current source+refs, CLI
   startup/status, frozen export and independent full verification are measured
   separately. Existing strict growth, allocation and250ms budgets remain.

Executable first gate: `test_normal_saved_root_uses_primary_extent_references`
reuses the normal binding transaction and existing source/reference/inverse
witness. It must fail on 5fa8015f at absent primary extent authority. The current
root-build regression remains separately green. Later extent corruption,
interruption, snapshot, migration and growth checks cannot earn green credit
while this normal adoption assertion is blocked. Existing staged-publication,
scoped-proof mutation, root-snapshot and byte-oracle controls remain mandatory;
new codec comparisons may reuse them but cannot replace them.

Layout comparison is limited to (a) canonical record payloads with direct extent
references, and (b) compact typed node/reference records with local/external
addresses. Compare actual changed-record corpus and cold selected traversals,
including locator bytes/copies and final authentication. Do not resurrect the
rejected packet-directory lookup design. A candidate which needs a side locator,
whole-set tiny-read hash, or higher fixed selected work is rejected before
ordinary write adoption; record its concrete failed gate.

### Layout comparison and the final-guard interface blocker

The normal prerequisite is red in all four cohorts **after** real save, current
source/reference readback and exact inverse. No storage implementation is adopted
in this checkpoint. The two test-only layouts are exercised on those same newly
created records, not a synthetic hand-picked packet:

| Cohort | Loose records / bytes | Canonical envelope bytes | Framed reference-slot bytes |
| --- | ---: | ---: | ---: |
| raw base | 240 / 117,778 | 216,145 | 78,835 |
| raw +64 | 254 / 126,959 | 238,916 | 87,407 |
| disk base | 245 / 120,358 | 220,341 | 80,224 |
| disk +64 | 259 / 129,539 | 243,130 | 88,679 |

The canonical candidate preserves the logical payload in a parent-carried JSON
reference envelope. Reject it: all selected records grow. The framed candidate
uses contiguous fixed-width reference slots, local references within one sealed
set, explicit read-only loose references to older children, and independent
per-record compression only when smaller. It reduces aggregate bytes, **but
141/147 raw and 142/148 disk individual selected records grow**. Both write and
sync one data file, then sync its containing directory. This is an observed
changed-set primitive, not proof of fewer normal publication barriers. Existing
normal roots/HEAD still use the unchanged publisher. Neither candidate is adopted
or retained in production; this comparison does not qualify the total-work or
250 ms gates.

The decisive shared interface counterexample is executable in
`test_existing_file_guard_cannot_certify_a_primary_extent`: an exact 41-byte
framed record cold-reads and authenticates independently, while the current
`OperationFrame.read` reads/hashes the entire 150,000-byte set and refuses its
valid extent identity. The canonical counterpart is 70 versus 349,668 bytes.
`OperationFrame.files/check`, `ObjectAccess.add/bind_publication`,
`OwnerIndex._read_node/page_child/_run`, and group descriptors currently preserve
only whole-path or digest/size identity. Putting a pack below `_put` would either
retain that full read, require a prohibited locator directory, or lose final
consumed-byte authentication. This is a code/interface blocker, not a reason to
weaken final authentication or increase a cache.

**Next coherent implementation boundary:** one typed primary reference must
carry logical content identity plus authenticated extent/set context through
node children, group/chunk descriptors, operation read sets and the final guard.
Local references inherit the sealed set context; external references carry the
older authenticated address. The final check must validate exactly consumed and
new extents, not a whole set or only its pre-lock digest, while the same locked
HEAD/semantic dependency checks remain. A checked admission must preserve exact
portable meaning and original logical proof identity or explicitly refuse it.
Only then can the existing publisher seal a final reachable changed-record set
before publishing the one root. Replace the digest-only normal traversal and
whole-path object guard together for that admitted representation; keep their
old readers solely until migration/old frozen export is qualified. No runtime
locator table or intermediate second authority is introduced here.

| Required invariant | Evidence/status in this checkpoint |
| --- | --- |
| Real raw/disk save, source + references, inverse | Executed before all four intended admission reds. Existing publisher unchanged. |
| Cold selected record; child refs; held old set | Pure codec controls pass without a builder/directory lookup. Not a cold normal-project reopen pass. |
| Same-size selected corruption, wrong offset/set, missing/truncated child | Pure codec negatives pass. No normal-publication credit. |
| Omitted child with a new self-consistent checksum; unknown descriptor shape | Explicit refusal controls pass; unknown is never complete-empty. |
| Selected final authentication | Safe refusal, but bounded integration red: whole-path final guard above. |
| Normal fewer content barriers; total fixed-touch work; fresh process; memory/latency | Unqualified; prerequisite red. No shifted-work or timing claim. |
| Loss of unsynced child, crash at data/name/root/HEAD, disjoint/conflicting clients, selective inverse, authenticated migration and frozen byte oracle | Existing controls remain required and unchanged; **not rerun or credited for a new format** because none is adopted. Must execute on actual new publisher before retirement. |

The corpus comparison separates builder/external-input authentication, encoded
bytes, exact selected reads and Python traced peak. Traced peaks are not allocator
request counts, native peaks or hardware-cache evidence. Building requires about
33–45 ms under tracing and cold checks about 17–98 ms on the four diagnostic rows;
these are not end-to-end normal latency measurements. Its old-reference input
conversion reads 16,764→49,174 raw and 17,244→49,653 disk bytes; that legacy
conversion must not become an ordinary-save phase. Public corpus snapshots in
the pytest temporary directory allow pure codec iterations without repeating
admission/solve/save. The measured +344,657 authentication-growth, allocation and
250 ms reds from 5fa8015f remain open. No native rebuild, default/authority change,
private input, target change or full qualification was performed.

The prerequisite also has a deliberate false-green control:
`test_primary_reference_admission_marker_is_not_a_read_witness`. Adding the
proposed schema/address fields to a loose-object manifest is insufficient; the
normal request must actually hash the addressed `.records` extent with the
expected extent length and digest. A loose-object read or a whole-set-sized hash
cannot supply that witness. This is still a prerequisite, not a substitute for
the blocked crash/migration/concurrency and total-work gates above.


Pinned focused evidence: [restore-primary-extent-contract-v1.json](validation/restore-primary-extent-contract-v1.json),
test source `47534679`, unchanged engine `a32ddc51…`. One command:

```sh
PYTHONPATH=. /workspace/amiga-reversing/.venv/bin/python -m pytest tests/test_restore_save_timeline.py -k primary_ -q --junitxml=/tmp/restore-primary-extent-final.xml
```

Result: **4 intended product-prerequisite reds / 7 control passes / 0 skips**,
57.45 seconds. This does not make replacement acceptance green. Raw job
object/index authentication remains 585,592→930,249 bytes, disk
591,968→936,623; mutable native authentication under the writer lock remains
14,638,960 bytes. File syncs remain 242/256 raw, 248/262 disk. Requested native
allocation remains 459/481 calls and 3,936,943/4,118,032 bytes. No old allocation
ceiling, total-work gate or timing threshold changed.

Iteration cost is separate from implementation: no compile, full qualification,
export or media rebuild. Initial four-case red took 62.58 seconds. Observer
repairs cost another 62.32 + 6.98 + 7.42 seconds; an incomplete reference-coverage
probe took 57.38 seconds and received no coverage credit. Complete comparison,
first consolidated pin and final strengthened pin took 56.51, 51.85 and 57.45
seconds. Much of that was fixture admission/setup (roughly 4 seconds base and
15–16 seconds +64 per case, including authored fixture edits), not ordinary save.
That repeated setup was unnecessary for pure codec work; frozen public corpus
inputs and the combined normal case now remove that repetition. Primitive
controls alone take about half a second. No product speedup was implemented or
claimed in this test-first checkpoint.

## Primary reference implementation attempt — rejected on selective inverse

Candidate `c8797d47` carried a typed primary reference through the producer,
compact record codec, authenticated index traversal, `ObjectAccess`,
`OperationFrame` and the existing final publication guard. This was a real
normal-path implementation, not marker credit. The actual 41-byte/150,000-byte
counterexample passed the bounded final guard (41 consumed + 41 final bytes),
with offset/length/digest/generation, mutation/replacement and missing-owned-data
refusals. The final pinned core plus checked raw/disk migration is **23 pass**
in 17.78 seconds; the two original extent controls also pass. Migration preserved
the complete portable document and existing logical proof identities, without
replay. Its representative fresh-process reopen and single inverse passed.

**Do not adopt this candidate.** The unchanged normal comment lifecycle exposed
an architectural regression: save A, save B at another site, undo A while keeping
B, reopen in a fresh process, then undo B. Both raw and canonical disk restore
the exact original exported package but fail to restore the original immutable
revision. The existing test now checks package equality *before* revision
equality, so this is a discriminating root-identity failure rather than a
short-circuited output assertion. At `c8797d47` both cases fail at that intended
assertion (13.34 seconds). Restoring the prior implementation makes the same
strengthened cases **2 pass**, 21.47 seconds. The candidate remains only in commit
history; its codec, producer, integrations and extra runtime paths are removed
from the draft tip. No second store, locator map or experimental normal mode
is left behind.

Physical child locators participate in the candidate's root identity. Equivalent
logical records packed in different changed sets therefore produce different
roots. Binding the actual project parent in an inverse receipt repaired
immediate migrated-project undo, but does **not** solve composed/non-LIFO owner
undo. Searching history, retaining a semantic-to-physical locator authority, or
calling exact source equality exact revision equality are rejected fixes.
Merely removing addresses from the digest is unsafe too: the producer experiment
proved that identical logical JSON can contain a literal hash or an owned child
reference. Canonical identity must distinguish that typed reference topology.

The smallest remaining design boundary is a placement-independent canonical
record/root identity that binds the complete typed child universe while an
independently authenticated physical capability binds the exact stored extent.
It must prove canonical reuse across independently packed generations, selected
cold reads, exact non-LIFO inverse, and corruption/omission/conflict safety at
one authoritative root. Alternatively, changing the exact revision/inverse
contract needs explicit review; it was not authorized here. This is a correctness
prerequisite, not a reason for another compression/page-geometry trial.

Preliminary complete-operation measurements justified trying the implementation
but did not qualify adoption. Raw base file syncs fell 242→3, authenticated bytes
585,592→492,204, parsed bytes 276,071→173,386; serialization rose
357,692→369,937 and index lookups rose 38,137→43,850. Disk base file syncs fell
248→5. Raw +64 still hashed 800,900 bytes and disk +64 804,186: **total-work growth
remains red**. Diagnostic CLI usable times were 1.75–2.20 seconds, not an
unprofiled 250 ms pass. Mutable native authentication remained 14,638,960 bytes
under lock, and native requested allocation remained 459/481 requests and
3,936,943/4,118,032 bytes. Those measurements precede the final project-inverse
receipt change and are explicitly development observations, not final-candidate
latency/work qualification.

During implementation, real child-content/name-loss crash controls, foreground
progress during held immutable staging, selected late corruption, real shared
type conflict, independent binding/annotation composition, namespace collision,
and one synthetic disk native+vasm frozen rebuild passed. They are recorded with
their limited development pin; they do not override the final inverse red.
There was no native rebuild, private media, machine run, default/authority change,
full integrated qualification, target change or merge. Fixture setup was repeated
for normal-path changes, not codec geometry; migration-role observer/codec repairs
cost roughly 4–7 seconds each. The focused four-case normal run took 45.67 seconds;
core/migration and the final rejection/control runs are measured separately.

| Audit / retirement item | Disposition and exit proof |
| --- | --- |
| Primary extent → final guard | Implemented and positively tested in rejected candidate `c8797d47`; not enabled at tip. Keep its exact byte/mutation controls for the next coherent reference contract. |
| Placement-dependent root identity | **Product defect / adoption blocker.** Existing `test_normal_comment_lifecycle_selective_inverse_and_reopen_share_writer` fails in both raw/disk after exact package equality. Must pass without history search or another authority. |
| Old whole-path references / per-object durability writer | Still required at tip; not falsely retired. Exit requires the replacement's canonical identity, migration, complete normal workflow and original strict work/latency/allocation gates. |
| Authenticated routing / metadata growth, allocation and 250 ms | Original reds retained unchanged. Barrier reduction and four simple save/inverse greens are insufficient. |

Exact commands, source/engine pins, selected counters and failure messages:
[restore-primary-reference-rejection-v1.json](validation/restore-primary-reference-rejection-v1.json).
At candidate `c8797d47`, the decisive command is:

```sh
PYTHONPATH=. /workspace/amiga-reversing/.venv/bin/python -m pytest tests/test_restore_shared_comment_writer.py::test_normal_comment_lifecycle_selective_inverse_and_reopen_share_writer -q
```

It produces **2 intended product reds**; on the restored draft tip the identical
stronger test produces **2 passes**. The frozen `be01ca53` four ordinary-adoption
reds remain the acceptance baseline; no candidate pass is credited at the tip.

## Logical revision / physical snapshot design proof after 5e504c16

**Decision: the split is structurally viable in the small model; do not install
it in Restore yet.** [The model and executable contract](../tests/test_logical_snapshot_contract.py)
are test-only. Production, the normal raw/disk inverse assertions, and the
rejected `c8797d47` implementation remain unchanged. This is neither a second
workbench nor a replacement qualification result.

A logical record commits to its versioned kind, canonical owner, exact payload
and ordered **typed logical child identities**. Complete absence uses the
existing `EMPTY` identity; unknown remains a different value. Physical locations,
pack order and generation do not participate. A literal digest is not an owned
child. Each physical frame separately commits to the complete payload and child
locations/expected logical IDs. One immutable root envelope binds the logical
revision, owner and exact physical root reference; its hash is the snapshot ID.
The single atomic HEAD contains **both** identities. No logical-to-location table
is consulted during construction, reading, inverse or publication.

A reader verifies the exact frame hash, owner and generation, then recomputes its
logical identity from the decoded typed record. It is not enough to check the
physical hash alone. Nor may a newly self-hashed envelope certify its own child
closure: a deliberately forged parent in the tests has the *correct logical
root* but pairs A's expected identity with B's physical extent. Selected child
read refuses; neither reading that unapproved parent nor wrapping it in a new
self-hashed envelope grants publication provenance. New edges require exact
producer ownership or an accepted parent/snapshot; the final guard rechecks
actual consumed records and newly produced children before the locked HEAD
comparison/publication. Raw external pins permit authenticated read-only
selection, not self-acceptance of their children. Checked admission and existing
frozen-receipt validation must establish that trust boundary in a real port.

The pinned small cases show:

- Reversed pack order and different generations give the same logical revision
  and different snapshot IDs. A→B→undo A→cold reader→undo B restores the original
  **revision**, without history lookup/replay; the final inverse forbids access
  to historical root envelopes while it runs. Old and repacked snapshots remain
  independently readable, including while repack staging is deterministically held.
- Wrong offset/length/digest/generation/set, owner/overlay, truncation, mutation,
  same-size replacement and mixed envelope/logical identities refuse. Missing
  extents and modified consumed/new-child bytes cannot publish. Interrupted
  root/HEAD stages retain the old HEAD; a physically stale writer refuses even
  when its logical revision equals the repacked current revision.
- At 0/8/64 unrelated coordinates, cold open→one-coordinate edit→durable
  publication→two actual reads constructs 33 records/8,442 bytes, reads
  165 records/42,707 bytes, writes 8,763 bytes, and performs three file and three
  directory syncs in every row. Logical hash traffic is 15,825 bytes and frame
  hash traffic 51,149 bytes in every row. An actual whole-tree-walk negative
  breaks the same work assertion. An untimed full semantic oracle checks all
  unchanged coordinates too. The 41-byte selected record has identical cold
  work in 41- and 150,000-byte sets (82 frame bytes for two independent reads).

Those resource results belong to a deliberately simple fixed uint32-coordinate
proof tree. Its two naturally fixed-width reference slots expose absolute cost;
this is **not** a proposal to replace the compressed routing layout with full
spines. Admission constructs 66→2,178 records and writes 17,251→558,051 bytes in
this model. It has Python per-record allocations, temporary logical/frame bytes,
one operation-owned pack bytearray plus a sealing bytes copy, and operation-owned
consumed/produced sets. Pins retain references, not producer buffers. Nothing
here measures native allocation/peak, CPU-cache misses, normal elapsed latency,
arbitrary namespace routing, media/tool authentication or whole Restore work.
The original strict byte/allocation/250 ms gates remain red/unqualified.

**One compatibility red intentionally prevents plumbing.** Existing
`RevisionStore._head_unlocked()/path(revision)` and canonical owner-index values
use one digest for root lookup; normal frozen export accepts a revision string
alone (`test_normal_metadata_syncs_are_staged_and_reused`, raw and disk). After
repacking, one logical revision can have several physical snapshots. A bare
logical ID cannot specify which generation a frozen receipt selected. The model
currently refuses it, and its executable compatibility case is red. It must not
be made green by a session cache, root-directory search, a global object locator
map, or treating a newly resolved snapshot as the original physical evidence.
This is a model integration limit, **not a new defect in unchanged production**.

The next shared contract must settle durable root resolution before a port:
either one canonical immutable root-envelope archive in the existing revision
store provides the logical-only compatibility selection (with its physical trust,
first-publication, stale/corrupt/orphan and crash semantics proved), or the
existing request/receipt boundary carries the exact snapshot pin while preserving
all retained callers. This checkpoint does not assume either solution works.
Then `RevisionStore`, raw HEAD, canonical owner references, reader leases,
receipts/cursors and the final publisher must consume the same versioned pin;
full/selected producers must emit the same canonical typed record universe.
Old definitions require explicit checked migration; existing semantic proof
identities must not be silently refreshed. No normal producer/writer is replaced
until the unchanged normal raw/disk inverse and full resource gates pass.

[restore-logical-snapshot-design-v1.json](validation/restore-logical-snapshot-design-v1.json)
pins source `b08f4dcb`, the exact command and **25 model passes / 1 explicit
revision-only compatibility red**, no skips. The run takes about two seconds;
there is no native build, fixture re-admission, media/byte rebuild, full matrix,
private input, production/default/authority/target change or merge.

## Committed root selection after 41207854

The revision-only selection red is closed for **newly admitted review stores**.
The existing immutable `OwnerIndex` now indexes only root pins: `L:<revision>`
selects the first committed representation, and `S:<snapshot>` proves an exact
committed representation. Both entries and the current pin become reachable in
**one HEAD replacement**. Detached snapshots and staged index roots are not
commit evidence. This is root-level metadata at `RevisionStore`, not a child
object locator, separately mutable map, cache, history scan or second store.

A bare logical revision selects its documented first committed representation.
An exact `RootPin(revision,snapshot)` selects precisely that snapshot; neither
lookup substitutes current. Cold lookup authenticates selected index nodes and
snapshot bytes. The complete archive root participates in publication's expected
HEAD binding, so an A→B→A current-pin race cannot discard B's committed entry.
The first-representation mapping is immutable under the shared producer.

A write-once alias file alone was rejected: its filename/logical ID would not
authenticate which of two valid committed physical representations it names.
Updating that alias or recording a post-HEAD marker also introduces a separate
publication/recovery boundary. The chosen existing-index root is authenticated
by HEAD, and reaches neither root data nor mapping entries before commit.

### Retained consumer inventory and disposition

| Consumer / actual entry | Required selection and treatment |
| --- | --- |
| Raw/disk `restoration_current*.export(revision=...)` | Revision-only, first committed representation. Normal fresh-process export/undo and staged-root refusal exercised. |
| `query.source_diff` base/revision; `plan_local_scopes.namespace_revision` | Revision-only logical states, selected once through `open_current` / `ProjectDefinitions.open`. No scan or new query surface. Existing semantic/namespace checks stay intact. |
| Comment/semantic/note inverse tokens; review `selections` before/after | Revision-only accepted states. Non-LIFO inverse stays exact; saved revisions remain selectable after undo. No edit replay. |
| `ProjectDefinitions.open_owner`; linked views and same-address overlay | Canonical-owner root is selected through the committed project. Changed owner pins are enrolled atomically WITH that project root; a staged owner alone is never committed. Existing owner/input binding checks remain. |
| Build/regenerate; `restoration_source_publication` binding/load; full/member/component verification | Pin one selected definition snapshot for work; retain original/tool and exact package/component receipt checks. Root selection adds no build to ordinary save. Existing wire receipts remain versioned for the current canonical root codec; future packed-root formats must carry their exact pin before adoption. |
| `CurrentDefinitions`, `ComponentView`, native source resources, `ProjectDefinitions.fresh` | Exact selected physical root is held in `root_binding`. Fresh checks use that snapshot, not a logical staging filename. Native plan sharing remains behind actual backing-byte authentication. |
| Semantic jobs / `historical_job` | Exact process-owned completion remains historical, never reconstructed from current. No job-status current-evidence claim or polling change. Future multiple-packing wire results require explicit pin transport; this cut does not silently upgrade old job/receipt schemas. |
| `_PublicationProof`, `ObjectAccess`, `OperationFrame`, final publisher | Existing semantic checks plus exact consumed/new byte guards remain. Immutable archive plan is staged off-lock and full HEAD/plan identity checked at publication. Mutable media/native checks stay unchanged. |
| Private caller/project preparation | `from_prepared` requires the actual producer-owned `GeneratedRoot` in the live operation. An ordinary dict, copied/unowned tag or expired producer cannot self-accept. Canonical candidate readers use the same operation-owned root provider. |
| `RevisionStore.open_view` / old flat source-record helpers | Genuine flat migration/read compatibility only; indexed current stores must use `open_current`. It cannot expose an arbitrary staged file from an indexed store. No replacement credit is inferred for old flat helpers. |
| Plain v1 HEAD / old saved projects | Existing compatibility behavior retained, not labelled committed-root qualified. No automatic root scan, inferred historical membership or blanket admission. Migration/retirement remains a separate red gate below. |

### Publication, ownership and retirement

The source/solver/emitter remain unchanged. The one existing component/project
publisher still writes HEAD. Root snapshots use one content-addressed physical
filename; the logical staging alias→snapshot hard-link adapter introduced during
iteration was removed. `RevisionStore.path/read_root` resolve committed roots;
router schema checks and frozen rechecks use that same boundary. Native and
project preparation consume typed owned roots rather than treating file presence
as saved status.

Root and archive preparation runs off-lock for ordinary raw and canonical-owner
updates. Project composition owns its metadata write set separately from native
semantic output, preserving the original staged-proof identity checks. A moved
parent causes metadata reconciliation/refusal, not native replay. The existing
strict `test_normal_metadata_syncs_are_staged_and_reused` and deterministic
foreground staging controls passed without raising their under-lock ceilings.
Originals, native tool authentication, data/name/HEAD barriers and final guards
are retained. Metadata preparation does not excuse the existing mutable-tool
under-lock or 250 ms reds.

Ownership ledger: one shallow root manifest and immutable logical/physical pin;
one immutable archive proposal (small before/after HEAD descriptors); existing
operation-owned index scratch/read sets; weak producer-frame link; operation-owned
root generations cleared on close. No producer frame/native arena is retained
by a saved pin. There is no full-owner repack or source-output cache here.
Python/native allocation and hardware-cache improvement are not claimed.

The root archive adds real work. In the frozen 0/8/64 unrelated-revision model,
cold lookup hashes/reads 7,480/14,964/20,548 index bytes and visits 10/18/22 nodes;
publication writes 5,756/6,700/10,413 index bytes in 14/14/20 objects/file syncs.
HEAD read bytes are separately observed. This is bounded digest-route ancestry,
**not exact flat work or a total-work/latency win**. Keys have fixed digest length;
no owner/history list or root directory is walked. The original strict whole
Restore byte, allocation and latency gates are unchanged and remain separately
unqualified. The small coordinate model's earlier flat data-path counts are not
credited as complete root-archive costs.

### Migration boundary / open retirement

Old plain HEAD stores do not record which detached root files were committed.
Current HEAD plus a directory of valid roots cannot distinguish a legitimate
historical root from abandoned staging. Therefore this implementation does not
scan/mark all old roots or silently refresh their proof identities. A checked
migration needs current reachable roots and independently authenticated retained
root/receipt evidence, or an explicitly reviewed historical-admission policy.
Until that gate passes, plain-HEAD compatibility stays and old-writer/reader
retirement is **not** claimed. The current canonical JSON root codec also still
has one physical representation per logical state; the two-packing guarantee
is proved by the shared selector/model, not claimed as adoption of the rejected
packed child-record format.

| Gate | Disposition |
| --- | --- |
| Revision-only selection / exact-pin non-substitution | Shared selector and normal raw/disk frozen export/inverse pass; first representation and exact generations tested. |
| No orphan mapping/data accepted; no committed pin lost | Single HEAD root; staged, pre-/post-HEAD crash, ABA race, lost-unsynced-content/name negative controls and fresh-process no-scan checks. |
| Bounded root-selection work | Measured selected ancestry at 0/8/64 revisions, including actual existing-index I/O/barriers; no global child map or scan. Not a strict whole-work pass. |
| Existing migration / all exact wire receipts / packed child references | Unqualified; retain explicit format/receipt boundaries above. No default, authority or live cutover. |

Pinned commands, source, engine, focused outcomes, work rows and iteration costs
are recorded in [restore-committed-root-selection-v1.json](validation/restore-committed-root-selection-v1.json).
No private media, FOFT pilot, native rebuild, full integrated rerun, default change,
main/target publication or merge was performed.

## Old-store provenance and exact receipt transport after bc611e21

**Gate changed:** new current byte evidence now retains and consumes the exact
root generation; the old-store historical-provenance gate is **blocked**, not
waived. The checked-in normal raw/disk counterexample proves why. No packed
child-record adoption or automatic old-store conversion follows this checkpoint.

### Durable evidence and retained callers

| Existing evidence / consumer | Actual guarantee / disposition |
| --- | --- |
| Plain `RevisionStore.HEAD` → authenticated root | Establishes current selection; a project root also identifies its reachable canonical owners. Current/owner bytes, input and engine still require existing authentication. This does not identify previously committed roots. |
| `<logical revision>.json`, immutable child objects | `_persist_manifest` makes these durable before HEAD. Both completed publication and abandoned staging can leave them. Valid seals, extents, timestamps or filenames do not prove commitment. No root-directory scan can recover the missing fact. |
| `.head-pending-*`, writer lock | Pending data is deliberately not publication; it may survive interruption. A lock has no historical record. Neither may be imported as a historical certificate. |
| Normal comment/semantic/note inverse tokens | Returned to the client; the current-definition writer does not durably journal them. Their before/after IDs and semantic conflict checks support inverse, not completeness or provenance of old history. A token's spelling is reproducible without publication. |
| `restoration_current_semantics._jobs` | Bounded process-owned status/results, pruned and lost on restart. Not a durable history or migration authority. Exact historical completion remains distinct from current evidence. |
| `restoration_verification._persist/load_receipt`, old verification/component receipts | Content-addressing proves receipt integrity. Receipt publication is not atomically coupled to old HEAD, and self-hashed `subject_revision` is not a commit certificate. Old receipts are never upgraded by inserting today's pin. Externally trusted evidence would require an explicitly reviewed admission policy. |
| Old frozen source directory binding v1 | Binds logical project, owner revisions and package; not a committed physical generation or complete history. Existing plain-store v1 load semantics remain. New archived stores publish v2 with exact root pin. |
| Manual Action Log / Decision Journal / migrated legacy audit | Pre-admission workflow/audit evidence, not a journal of current-definition root publication. No replay or manufactured decisions are used to fill the missing relationship. |
| Git / arbitrary directory backup | An independently retained approved snapshot can be supplied for review; ordinary `.restore-current` data are ignored working state, not a guaranteed Git history. No implicit search/admission or completeness claim. |
| Logical `export(revision)`, diff/planning, inverse, authored note basis | Retain logical-state semantics. On archived stores the existing selector chooses the first committed representation; old plain stores retain old historical package export, including its provenance limitation. They are not silently converted to exact-pin or current-only APIs. |
| Full/member/component byte verification; raw/disk review and native/machine probe payload readers | New receipts carry exact root pins separately from semantic identity. Current consumers require the pin; historical component bases and bounded predicate evidence open that precise pin through the shared RevisionStore, never current/canonical substitution. Wrong/missing pins refuse even on a correctly rehashed receipt. |
| Predicate evaluation/acceptance | Evaluation now records its exact source generation. Acceptance opens the evaluation and byte-proof generations exactly, then compares the existing portable contract/code/model dependencies. Unrelated annotations still preserve accepted semantic meaning; no whole-subject proof digest refresh. |
| Review receipt / probe receipt references | Their immutable verification/evaluation IDs retain the pinned supporting evidence. Review selection and `is_current` remain documented logical source-scope semantics, not a new physical-history browser or commit ledger. |
| Frozen file-backed build/regenerate | Source-directory v2 binds exact project snapshot, with existing package inventory/source checks. A forged binding with identical logical revision/package but another pin refuses. Source-package export itself keeps its existing package shape. |

### Executable incompatibility, not an inferred policy

`test_published_then_undone_and_aborted_old_roots_are_indistinguishable`
encodes an authenticated public admitted owner/project in the previous plain-HEAD
format, then uses the **normal retained writer and client** for two histories:

1. Publish B from A, export B, then exactly undo to A.
2. Start at A, make B's data/root durable, and interrupt before publishing HEAD.

Both leave **identical names and bytes**: raw 435 files / 167,222 bytes; disk 709
files / 271,393 bytes in the pinned run. Cold normal historical export returns
the same B package in both cases. No inverse token is persisted in that store.
The new committed selector/prepare refuses unchecked plain HEAD and changes no
files; current HEAD remains readable. This proves a missing bit of publication
history, not a cryptographic collision, corrupt fixture or a failing renderer.
The fixture uses current native semantics with the authentic previous saved
encoding/retained writer; it is not a claim to have rerun an old native binary.

An automatic algorithm receiving these identical states cannot both preserve
historically committed B and exclude staged B. Authenticating more bytes,
replaying analysis, scanning history or adding a locator map cannot distinguish
them. Current HEAD plus its reachable owners **can** be re-authenticated; silently
migrating only them would remove retained historical export/inverse behavior.
Therefore no such automatic migration was implemented.

**Richard's reserved compatibility decision:** provide independently trusted
retained historical selections/approvals, or approve a one-time explicit
re-admission policy for selected old roots (new admission, never retrospective
proof of commitment). Any deliberate legacy-unproven read-only compatibility
must preserve package behavior while refusing to supply committed/exact proof
membership. Its scope and retirement condition need review. No choice is made
here and no second authority or permanent fallback store is introduced.

Until that decision, interrupted-migration crash/restart and history-preserving
cutover cannot honestly be qualified. Tests prove fail-closed preparation leaves
the old store untouched; they do **not** claim a successful historical migration.
The existing new-store crash/race, held reader, cold lookup and exact non-LIFO
inverse controls remain green. Packed-child adoption stays blocked on migration
and its remaining actual format/cost gates.

### Coherent transport change and cost

The shared `subject_pin` / `receipt_selection` boundary transports an already
authenticated selection; it neither manufactures commitment nor modifies
logical proof identity. Raw verification renders its existing exact RootPin.
New byte receipts include `definition_root_pin`; disk member evidence includes
both project and `owner_root_pin`. Component reuse opens its recorded project
and canonical owner through those exact pins, including historical bases.
Frozen source directories use `restore-frozen-source-directory-v2`; current
probe source bindings use v2 as well. Plain stores keep their v1 compatibility;
missing pins on archived-store evidence refuse, not refresh.

No new persistent structure/writer, child locator, root scan or ordinary edit
replay was added. A pin adds **180 serialized bytes per measured byte receipt**;
outer disk receipts add project/owner pins. Component reuse now authenticates its
selected historical project and owner roots plus their selected archive paths;
this is extra explicit verification work, not an edit-path speed claim. The
0/8/64 archive witness still reports 7,480/14,964/20,548 index read/hash bytes and
10/18/22 nodes, and 14/14/20 new index objects/file barriers. Root/HEAD/implementation
bytes remain separately visible in the receipt, including the increased loaded
implementation size. No exact-flat total-work, allocation, cache-locality or
250 ms claim is made. Full release/admission verification remains separate.

The initial transport red is three real missing-field/version failures at
`bcb4aef0`; `d7e86fb5` passes the 75-test focused pin in 72.53 seconds, including
normal inverse, root/corruption controls, member-file compatibility, frozen
file-backed exact build and the old-provenance counterexample. The caller audit
then found the bounded-review historical read: `786e57c1` pins its actual missing
pin failure; `6d0ff555` fixes exact evaluation/proof selection. Its follow-up has
20 passes and one **fixture error before the intended assertion**: the rehashed
negative used the public error envelope's target instead of the actual target.
`9d4f5718` fixes that fixture without changing production or guards; the complete
bounded review/evaluate/reopen/unrelated-annotation/withdraw lifecycle then passes
in 12.27 seconds. No broad rerun follows that narrow repair.

Exact commands, source/engine pins, red/green classifications, work properties
and process accounting: [restore-legacy-provenance-pins-v1.json](validation/restore-legacy-provenance-pins-v1.json).
Strict work/allocation, mutable-tool lock and latency gates remain open. No
native rebuild, full integrated run, source-authority/default change, private
media, FOFT, Pandora, target/main edit or merge.

## Fresh packed-child feasibility after 04859475 — rejected

**Decision:** do not adopt candidate `f91b03e7`. `3d04c727` removes the entire
candidate, restoring the implementation/tests byte-for-byte to `04859475`.
Committed-root selection, exact receipt pins, old-format access and pending
history policy are unchanged. No default change or old-store migration was exercised.

This was independent fresh-store work. A test-only admission seam required an
absent HEAD and bound the existing producer before normal raw/disk admission;
it refused existing stores. No external command, normal opt-in, second writer,
locator authority or migration hook was introduced. The candidate used the
same primary extent producer/decoder/OperationFrame/ObjectAccess/final guard
proved previously, with one logical seal excluding physical reference slots.
The existing snapshot root authenticated physical slots; the existing plain
HEAD archive remained root-selection metadata, not another child locator.
The same component/project publisher moved HEAD.

The explicit test repack traversed a fresh authenticated record tree once,
rewrote the same typed references in another sealed set and published through
that publisher. This was setup for two physical representations, **not** hidden
ordinary-edit work or a proposed permanent repack/migration command. Ordinary
edit measurements excluded admission and explicit repack, and included durable
completion plus real current source and outgoing-reference readback through the
existing long-lived normal CLI/MCP session.

### Observed gates, not case-count readiness

| Check | Exact evidence / disposition |
| --- | --- |
| Shared bounded extent read/final guard; wrong extent/digest/generation, mutation/replacement/missing/unsealed producer, owned-data and concurrent set lifetime | 21 existing core controls pass at pinned candidate; no guard relaxed. |
| Fresh raw AND disk normal add/edit, non-LIFO undo, cold reopen/export | Both pass. Same logical revision is recovered without the old exact-prior/history shortcut. Combined with core controls: 23 passes in 9.93s. |
| Disk R@S1 and R@S2, then R2; cold logical R export, held exact pins, native/vasm member proofs for S1/S2, rejection of S1 proof as S2, separate S2 positive, inverse | Passes through actual normal client/committed selector. The input index's actual sealed set differs, not just a JSON tag/whitespace. Logical lookup remains first committed S1 after later R2. |
| Raw two-packing lifecycle | **Product red:** S1/S2 and their byte proofs construct, then ordinary R2 comment save refuses `prepared publication inputs changed`. Cold R2/inverse portion is not credited. |
| Abort before HEAD; loss of newly written packed child after pending HEAD is durable | Four raw/disk controls pass: no new root becomes committed, old package survives fresh reopen, staged revision export refuses. This does not qualify legacy migration. |
| Same fixed ordinary semantic save+note, source and outgoing references | Disk passes semantic effects/readback/inverse but **fails fixed-work acceptance**. Raw mixed save refuses before completion; no raw cost/latency pass. |
| Total growth / allocation / 250ms / full replacement | Not qualified. Existing thresholds are unchanged. The disk +64 screen grows unrelated code and owners together; it is not an independent code-vs-media scale qualification. No complete allocation/copy/peak or hardware-cache improvement claim. |
| Genuine semantic concurrent conflict/disjoint composition under the packed format | Unexecuted after rejection; core concurrent-set safety is not substituted for it. |
| Legacy admission/history/retirement | Untouched and still blocked pending Richard's answer. No old root was inferred committed from a valid file. |

### Cost evidence and rejection reason

These are **two observed complete warm operations per row**, heavy observer active,
with setup/admission/explicit repack separate. Plain and packed controls ran the
same normal entry/fixture/observer under the candidate implementation; they are
not timings of a separate unchanged-parent process. Full phase scalar counters,
source/engine and commands are in the receipt. No inherited median is used.

| Disk cohort, summed two operations | Plain control | Packed candidate |
| --- | ---: | ---: |
| Base object authentication bytes | 1,027,145 | 835,159 |
| Base JSON parsed bytes | 452,777 | 401,029 |
| Base index lookups | 13,389 | **15,667** |
| Base index lookups under exclusive lock | 74 | **2,354** |
| Base canonical serialized bytes under lock | 6,214 | **24,390** |
| Base physical root bytes hashed | 30,800 | **71,284** |
| Base file durability barriers | 193 | 53 |
| +64 object authentication bytes | 2,327,524 | 1,879,536 |
| +64 index lookups | 36,039 | **42,227** |
| +64 index lookups under lock | 90 | **6,292** |
| +64 canonical serialized bytes under lock | 6,218 | **61,872** |
| +64 file durability barriers | 209 | 72 |

HEAD archive read calls are **74 in both formats at both sizes**; archive work
is included, not omitted or claimed free. Physical root envelopes and shared
publication/proof work got more expensive. The packed path also records whole
label logical serialization under lock (1,140 base / 22,036 at +64 across the
two operations), versus zero for the plain control. This is evidence that the
adapter does not preserve the existing keyed-proof lifecycle, not grounds to
raise the gate or add a cache. The exact internal first-mismatch derivation is
not claimed diagnosed here.

Observed packed usable times were 0.654/0.677s base and 1.171/1.208s at +64;
plain controls were 0.680/0.646s and 1.079/0.927s. Foreground acknowledgement,
observed completed-save and real usable-view clocks are separate in the receipt.
The completed-save clock includes exact-job polling/transport, not a claimed
commit-only interval. Admission cost and cold latency are not qualified. Fewer
barriers and lower compressed object hash bytes do **not** establish an overall
win. Mutable native authentication remained 14,638,960 bytes under lock in each
sample; nothing was bypassed or moved to an unseen phase.

The first screen had an invalid `fsync_calls` observer key: two disk rows reached
that fixture assertion, with no green credited. The pinned candidate corrects
it to the actual file/directory counters and adds the real lookup-regression
assertion; both disk sizes fail there. The raw repack helper initially omitted
the existing `opened` descriptor decoder; that fixture error is separately
recorded, fixed before the pinned result and never counted as product evidence.

The raw mixed-save refusal also occurred on the candidate's plain arm. A focused
normal-client check after reverting **passes on restored 04859475 code**, so this
is an introduced shared-adapter regression, not labelled a pre-existing raw
product failure. The post-repack raw refusal remains independently explicit.

The candidate's S1/S2 mismatch check uses the shared exact-pin validator with
actual separately produced receipts. It does not submit that mismatch through
a second full normal review/probe invocation. Complete repacked wire-consumer
qualification remains unexecuted after rejection; prior `04859475` consumer
negative controls are preserved, not substituted for this missing test.

The next credible design boundary, if revisited, must preserve typed logical
and physical proof identity through producer sealing and publication without
re-enumerating cold label metadata or expanding the locked read set. The old
string-capability/envelope adapter is not a qualified replacement. Do not revive
it with an exact-prior shortcut, weakened guard or another geometry/cache trial.

Pinned candidate: 5 passes / 3 real reds in 54.72s for the combined packing,
crash and disk-work command; separate core/inverse command 23 passes / 9.93s.
After removal, **46 model/root-selection/normal-inverse checks pass in 16.46s**.
No full integrated rerun or native rebuild. The preserved pre-existing full-media
oracle remains at its prior pin; this rejected experiment performs S1/S2 member
assembly proofs but claims no new whole-media qualification. Evidence and
reproduction: [restore-fresh-packed-rejection-v1.json](validation/restore-fresh-packed-rejection-v1.json).

## Publication boundary analysis after c57e4e70 — no integration

**Disposition:** rejection stands; no production, codec, old-access or authority
code changes. Two different participant failures are now identified. Analysis
used an isolated detached `f91b03e7` checkout with the unchanged native image and
public disposable fixtures, not an operative adapter on this branch. Tracing
adds an observer to the original comparison exactly once; the original equality,
refusal, byte guard and publisher execute unchanged. No benchmark matrix or
storage integration was rerun.

| Finding / exact code boundary | Evidence | Disposition / exit proof |
| --- | --- | --- |
| Exact current parent is replaced by a logical selection: `ScopedComponentUpdate.commit`, `CurrentDefinitions.open(...revision=observed)` | First raw post-repack mismatch is **binding[5] = live.manifest**, then `groups.descriptor.sha256`'s physical Address. Prepared parent has S2's set; the locked read selects S1. `observed` is only logical R and `RevisionStore` correctly resolves bare R to first committed S1. | Fix the publication participant contract, not logical export semantics. A final check must retain/validate the prepared exact parent pin and complete HEAD/archive generation. New normal-route discriminator remains deliberately RED, without packed children. |
| Output placement is inside logical result identity: rejected `_reference_identity` / `_publication_identity`, then `_checked_changes` | First disk reuse-key difference is `changes['policy/custom_structs'].chunks.descriptor.sha256`, **Pending → Address**. The native/semantic result is unchanged; sealing changed a physical capability field in the logical proof key. | Adapter remains removed. Future contract must distinguish logical result claims, operation-owned allocation claims and final sealed capabilities; never ignore physical ownership or bless equal logical strings as interchangeable extents. |
| A reuse miss performs broad work inside the lock: `_derive_changes` → scalar guard `check` → `definition_type_scopes.dependencies` → `definition_group_index.logical_identity` | Actual caller chain captured, not inferred from sync counts. One base disk trace adds 1,034 direct derive lookups and 105 family-identity lookups under lock; 30 family identities serialize 6,177 bytes. Remaining locked routing is 35 in that trace (target/root-path variation versus the earlier receipt's 1,176/1,178 total samples). | Bind/finalize the logical certificate after complete preparation using placement-independent semantic claims, and check sealed physical ownership separately. Final equality must not rederive families. No change is implemented here. |
| Restored writer already expands families during preparation | Same normal raw operation, 0/64 unrelated routines: **150 family-identity calls in each**, lookups **525→9,425**, serialized bytes **30,895→124,580**, all off-lock. Restored base disk has 150 calls / 525 lookups / 30,885 bytes; no locked derive. | This is an independent full-save locality prerequisite. In `dependencies`, absent `label_reads`/admitted family identity takes the existing whole-family fallback. A complete keyed positive/negative/namespace frontier must be certified for this subject before promising bounded preparation. Packing or a reuse key alone cannot solve it. Preserve broad/refusal behavior until that frontier exists. |
| Original candidate plain-arm MCP refusal | Lightweight CLI trace, original work-observer CLI trace and actual existing MCP case do not reproduce it under instrumentation. | Keep the historical red unclosed; no invented first mismatch or claim it was fixed. The deterministic post-repack raw mismatch above is separately proved. |

The raw error is not evidence of wrong-byte execution: the physical mismatch
was refused by the rejected candidate. On the restored JSON format, both root
images have identical logical child references, so its current comparison can
accept the comment while substituting the parent image. This is a missing
multi-representation invariant, not a claim of a current ordinary-source incident.
Logical historical export must continue choosing its documented committed
representation; exact publication/proof consumers must not use that selector as
an exact parent pin.

### Single operation-owned boundary to qualify next

Keep the decoder, solver, producer and one atomic publisher. The operation owns
one prepared transaction, not another persistent store, global cache, facade or
record translation:

1. Select/authenticate the exact parent(s) and HEAD/archive envelope; capture
   canonical owner/view, original/tool custody and source-region imports. Logical
   IDs and physical snapshot pins are separate fields. Positive, negative,
   namespace, alias and unknown-domain claims must come from the same accepted
   inputs used to compute the result. Incomplete closure remains broad/refused.
2. Derive the affected result and complete owned replacements outside the lock.
   Its **logical certificate** binds semantic input/expected-absence claims and
   logical output identities, not transient addresses. It must not depend on a
   mutable string subclass changing what equality means during sealing.
3. Construct changed records/ancestors and make their data/names durable off-lock.
   **Allocation ownership** is stable operation/producer slot identity plus
   expected logical contents and generation. Sealing resolves each slot exactly
   once to a checked physical capability. The resulting immutable **physical
   certificate** binds exact consumed/new extents, root images and publication
   envelope. It cannot be inferred from logical equality or a bare locator.
4. Finalize the read/write sets and certificate in that same resource lifetime.
   A late semantic read or changed write/absence set invalidates preparation;
   it is not allowed to make a hidden locked family traversal. If an actual
   callback has not certified all captured inputs, retain its conservative
   behavior rather than labelling it pure.
5. Under the existing lock, compare the exact prepared HEAD/archive generation
   and reuse that already authenticated parent participant. Run existing final
   consumed/new-byte and mutable input/tool checks and HEAD replacement/barriers.
   Do not reconstruct a fresh facade from bare R or reroute/rebuild metadata.
   Mutable authentication remains real work, not a pre-lock digest shortcut.
6. If HEAD moved, leave the lock and reconcile only certified compatible changes
   using the same keyed claims and existing staging. Reuse native output only
   when actual dependencies are unchanged; rebind the physical certificate to
   the newly authenticated parent. Real overlap, missing namespace evidence,
   opaque/alias escape or changed imports must refuse/widen. Never lose accepted
   disjoint work or silently rerun a whole native job to claim composition.

Ownership/layout expectation: compact operation-owned claim/slot arrays and
immutable roots, retained only through final publication/readback; source cells
and cold imports stay separately owned. Stable slot IDs avoid one mutable
Pending participant per logical equality decision. Existing immutable pages can
be shared by leases; no complete revision copies or retained whole outputs.
This is a contract/layout direction, **not** an allocation or CPU-cache result;
no new representation, array implementation or data-format conversion is chosen.

### Structural discriminator on the restored store

`tests/test_publication_boundary_analysis.py` uses two authenticated JSON root
serializations of the same logical definitions, through the existing stager and
single publisher. It changes no child codec, old store or export policy:

- The actual normal writer stages current S2 and opens first committed S1 inside
  the lock. The exact-parent assertion fails at the intended boundary.
- The read-only positive uses the already authenticated exact parent, existing
  `RootSelection.require_current` and unchanged `resources.before_publish`.
  At **0/64 unrelated types**, it forbids new index traversal, facade construction,
  metadata parsing/serialization and semantic derivation inside the lock.
  Both cases pass: **32 consumed files reauthenticated, 26 metadata hash calls /
  12,659 metadata bytes**, zero new traversal/parse/serialization/construction.
- Same-size consumed root/metadata/original mutation and a new physical HEAD with
  the **same logical revision** all refuse. No guard is waived. This test does
  not publish a semantic result or prove cross-client composition.

This proves a bounded **parent-validation unit**, not a full save/no-growth,
latency, allocation or migration pass. The real full-save preparation still
performs the broad family work above. The proposed transaction cannot be
qualified end to end until those actual semantic claims are closed; this is
separate from Richard's still-pending historical migration decision.

Pinned analysis source `7cc71531`: 6 passing discriminator controls, 1 intended
normal exact-parent red, plus 1 observer-fixture failure. The latter expected an
empty read set even though the original guard already authenticates its own
implementation. `22fccd17` compares the observer's set to that actual pre-observer
baseline instead; the focused observer test passes and retains the original
refusal. No budget/guard changes. The original exact-parent red remains.

Phase counters, first-difference paths/callers, commands, source identities and
unavailable measurements are in [restore-publication-boundary-analysis-v1.json](validation/restore-publication-boundary-analysis-v1.json).
No native rebuild, broad qualification, new media or full disk build, normal
adapter revival, legacy migration/access/default change, target/main/FOFT/Pandora
change or merge. Production remains byte-for-byte `04859475`; only tests and
this existing audit/retirement record are extended.

## Exact-parent ordinary publication — bounded preparation remains blocked

Implementation [ac49a119](https://github.com/rmtew/amiga-reversing2/commit/ac49a119)
fixes the existing S2/S1 normal-writer discriminator. It does not integrate
packing, alter historical access or settle migration policy.

The normal indexed writer now selects the **exact** physical parent before
staging. Its operation-owned certificate binds the existing logical claims,
staged consumed/new object sets, generated root/selection envelope and exact
parent separately. Reconciliation is certified outside the exclusive lock.
The lock compares the complete HEAD envelope, checks those same sealed
participants, then uses the unchanged publisher and final backing-byte/tool
checks. A same-logical different physical HEAD cannot be substituted. Comments
explicitly bind their existing source owner, extent descriptor and old text;
opaque guards and old plain HEAD inputs retain full conservative verification.
The unconditional normal semantic reopen/rederive is replaced for this class,
not duplicated behind a new command, cache, authority or storage mode.

Ownership: the exact parent facade is borrowed only for one `OperationFrame`;
the certificate owns small identity tuples and a frozen HEAD envelope, not a
copy of the owner. A facade can predate that frame, so its actual root,
original and tool must be enrolled before borrowing. The first implementation
missed this: a same-size original change published before successor readback
refused. The stronger observer caught it. Enrollment plus the unchanged final
byte guard now refuses both early and final-boundary mutation before HEAD moves.
This is a correctness prerequisite, not authentication work we may elide.
No native layout/cache-locality or peak-memory improvement is claimed.

Focused evidence (unchanged native engine `a32ddc51…65d11`):

- **16 pass / 54.41 s:** original S2/S1, four ordinary raw/disk 0/64 saves,
  all 11 changed-participant refusals. Each certified save forbids any
  `CurrentDefinitions` reconstruction, semantic derive or family dependency
  derivation under the exclusive lock.
- **9 pass / 41.17 s:** save plus actual current readback at both sizes,
  normal raw/disk disjoint and overlapping comment saves, and the native-gated
  disjoint binding versus real shared `Pair.second` conflict. No stale result
  accepted or independent analysis job discarded/retried.
- **3 pass / 17.83 s:** late actual-original mutation controls, and one normal
  canonical-disk caller/body save with fresh reopen, exact inverse and independent
  native/vasm frozen media reconstruction. No repeated full-media build.
- **2 pass, 2 intended red / 13.46 s:** a competing authored namespace claim
  outside the pending reader is preserved and the stale field result refuses;
  the raw/disk keyed-frontier requirements still fail at their intended check.

The old altered-participant test compared JSON HEAD bytes to a bare logical
revision and stopped before fresh reopen. It now compares the exact unchanged
pre-request envelope, a stronger refusal invariant. Its original-mutation
control also passes against the `aac4a558` commit method (3.71 s, only that method
injected into the current module); this is not a second product writer.

### Open prerequisite and fixed-touch result

**Complete ordinary subject contributions** block the keyed-frontier gate.
`source_identifier_records.CONTRACT` explicitly covers only partial base source
records; expression, declaration, runtime-alias and packaging producers are
unqualified. Ordinary type proof records also have neither complete
`policy_reads` nor `label_reads`. `definition_type_scopes._dependency_guard`
therefore correctly retains its full-family claims. A point lookup cannot
certify that an outside declaration does not claim the new generated name.
The real competing-name test demonstrates the required safety dependency.

The smallest next coherent boundary is the existing accepted-source producer
and proof admission: produce complete canonical owner-qualified name/consumer
and keyed policy contributions (including genuine absence), or retain unknown
and widen. Bind those contributions through the same root transaction and
existing `definition_policy_records.bind_proof`/type guard. Merely setting a
coverage flag, refreshing a proof digest, deriving an auxiliary namespace map,
or forcing a second admission would not qualify this ordinary lane. Do not
remove the broad guard until omitted-producer/namespace controls and the
unchanged total-work test pass. This is independent of the pending legacy
history decision; no migration was attempted.

Measured **save plus current readback**, including preparation and actual final
checks (single instrumented observations, not a latency qualification):

| Work | raw 0 → 64 | disk 0 → 64 |
| --- | ---: | ---: |
| Authenticated object bytes | 356,698 → 678,466 | 422,621 → 745,996 |
| Same bytes under lock | 144,473 → 299,077 | 155,395 → 310,676 |
| Parsed object bytes | 174,820 → 324,881 | 190,093 → 351,737 |
| Index lookups | 5,952 → 15,815 | 6,281 → 16,139 |
| File syncs | 88 → 90 | 98 → 103 |
| Foreground / durable / usable seconds | .179/.584/.729 → .146/.773/.924 | .152/.637/.790 → .156/.978/1.112 |

Every row retains **14,638,960 mutable native-tool bytes under lock** and
87,833,760 across save/readback. Native requests are 146 / 695,823 bytes in this
observed scope at both sizes; index page allocation/capacity still grows. Those
are not the historical absolute-allocation witnesses or measured live peak.
Total-work, ancestry, historical allocations and 250 ms remain **red/unqualified**;
we have not moved preparation off-lock and called it bounded.

Receipt, exact reproduction command, source/engine pins, safety observations
and process accounting:
[restore-exact-parent-publication-v1.json](validation/restore-exact-parent-publication-v1.json).
Iteration included observer repair and the actual omitted-original correction;
no native compilation, integrated/full qualification or legacy migration run.
Packing stays rejected. Defaults, input authority, targets, private media,
FOFT/Pandora, main and merge remain untouched. Stop this cut at the explicit
producer/admission prerequisite rather than weaken the guard or add another lane.

## Ordinary shared keyed frontier after 66cc0788

Implementation: `cce1fa3e`. The two unchanged normal raw/canonical-disk
`test_ordinary_subject_requires_complete_keyed_namespace_frontier` reds now pass.
This qualifies the **readonly nominal source class**, not complete arbitrary
identifier coverage, physical/alias closure, or full-work replacement readiness.
`source_identifier_records.CONTRACT` remains partial. No legacy-history policy,
packing, default or authority decision is made here.

### One producer and authority, with explicit unknown

`definition_physical_policy.admit` now accepts the actual native owned-body
replacement from ordinary full admission before the artifact closes. Its
existing primary `source_policy_inputs` relation can describe namespace-only
coverage (`accepted-source-frontier-policy-v3`); independent storage is explicitly
**unknown**, not an inferred empty independent model. Existing v2 independent
owner/extent assertions retain their meaning. A first authored data layout
creates real independent assertions through the existing reducer/full producer.
An initial implementation attempted to read an old storage DTO at that transition;
the real caller/body test caught it and now passes. It was not a byte-oracle pass
until the transition was repaired.

| Contribution / consumer | Authoritative input and invalidation |
| --- | --- |
| Policy/entry | Existing stable custom-type, register-seed and callable keys; selected interval/prefix claims include absence. Finite native policy schema keys are queried directly. Unknown policy columns or unclosed roots widen. |
| Source names | Existing native source labels and producer-qualified namespace rows, including generated nominal declarations and noninstruction nominal expressions. Positive/absent name claims authenticate each support; a different-address claim to the same destination name conflicts. Independent support is not collapsed to one owner. |
| Consumer closure | Existing nominal root/member and incoming-type rows, actual selected source cells, callee imports and exact owned proofs. Full producer certifies the primitive nominal grammar using the existing typed emitter and numeric-body contract. Unknown expressions, runtime aliases, unsupported bodies and unproved ownership do not gain complete coverage. |
| Extent/shared storage | Existing v2 extent joins and dependency contributions remain authoritative. Namespace-only state cannot certify independent storage; unknown memory/alias/context closure uses the existing wider off-lock producer. This cut does not claim bounded physical-binding or general shared-state propagation. |
| Replacement/rebase | The same native `AcceptedRegionResult` supplies old/new source and effect/storage state. Its actual globals, storage and retained opaque state are sealed publication participants. Derived namespace/support changes are recomposed from live owned cells in the one transaction; explicit independent assertions are not treated as derived. |
| Readback/inverse | Existing owned source cells and selected outgoing references read the same committed root. Keyed inverse checks the actual current proof/dependencies; disjoint fields and unrelated labels survive selective undo. Final original/tool/new/consumed-byte guards and exact HEAD binding are unchanged. |

Complete coverage is bound to the actual source generation, withdrawn on
unsupported output, and never refreshed by a reader. The existing explicit
source-routing encoder compares decoded records before rebinding physical
relations; it does not bless stale semantic proofs or select historical roots.
This fixes a real staging blocker in the mutation controls. Old saved partial
proofs retain their conservative path; there is no silent old-store upgrade.

Ownership: one transient typed `Program`/keep-array marshal occurs in full
admission/wide generation for the class check and dies there. Only compact class
coverage, source identity and existing keyed contribution records persist.
Selected operations retain one native result/guard tuple for the request. Actual
live/peak capacity, Python allocation count and hardware cache behavior were not
measured. Native solve requests in this observed operation remain **146 /
695,753 bytes**, not the historical absolute-allocation witnesses.

### Test results and costs remain separate

The final focused receipt preserves the original red, the rejected forced
canonical-admission proposal, actual coarse-rebase and first-layout failures,
observer repairs, unchanged exact-parent controls, genuine shared-dependency
conflict, disjoint field/selective inverse clean oracles, and source-producer
omission/mutation controls. Normal raw/disk independent naming composes with zero
analysis discards/retries; a real same-name claim still refuses. One final
canonical disk caller/body save passed fresh reopen, exact inverse, unchanged
overlay/data source and independent native/vasm frozen media reconstruction.
No native rebuild or integrated/full qualification ran.

Matched **save + current source inspect + outgoing-reference query**, including
real authentication (single instrumented observations, **not latency passes**):

| Work | parent raw code 0 → 64 | candidate raw code 0 → 64 | parent disk code 0 → 64 | candidate disk code 0 → 64 |
| --- | ---: | ---: | ---: | ---: |
| Authenticated object bytes | 415,220 → 1,022,330 | 444,458 → 481,064 | 511,501 → 1,116,971 | 547,525 → 572,340 |
| Parsed object bytes | 201,810 → 492,164 | 222,682 → 234,837 | 227,736 → 531,706 | 257,941 → 272,179 |
| Index lookups | 6,282 → 17,537 | 7,186 → 7,369 | 6,704 → 17,961 | 7,630 → 7,797 |
| Actual file syncs | 88 → 90 | 112 → 114 | 102 → 104 | 129 → 125 |

The former full-family dependency enumeration and legacy source-family write
adapter are removed for this admitted class. This is **not an overall fixed-cost
win**: raw base auth rises ~7%, admission adds a full typed marshal and primary
namespace/source records, and disk unrelated-owner auth growth worsens:
**509,881 → 541,926** before versus **540,565 → 599,964** after. Admission at raw
code64 rose from ~6.0 to ~10.1 s in these instrumented observations. Actual write
bytes/barriers, admission and parsed capacity are retained in the receipt, not
shifted into an unobserved setup phase. The original exact total/lock/hash/parse/
lookup assertions therefore stay red. No padding, ceiling change or excluded
counter was used. Random disposable target identities affect individual index
shapes; no exact cross-run wire-byte or stopwatch comparison is claimed.

Mutable-tool authentication remains **117,111,680 bytes** across save plus both
current reads, including **14,638,960 bytes under lock**. Candidate usable clocks
were ~0.88–0.95 s in that matched measurement, with instrumentation and some
concurrent focused controls; neither 250 ms nor cold CLI is qualified.

### Audit/retirement disposition

| Path / finding | Disposition and closing proof |
| --- | --- |
| `definition_type_scopes._save` old raw source-family serializer and full-family dependency enumeration | Replaced for the closed primitive nominal class by existing owned source cells and static keyed positive/negative policy/name claims. Original raw/disk frontier, reopen/inverse and clean disjoint oracle pass. Old partial/unsupported classes still require genuine wider analysis. |
| `definition_component_merge.merge` derived namespace relation | Replace contributions against live source once, rather than coarse-conflicting an independently edited relation root. Real shared type/seed/name conflicts remain; no second writer. |
| Full typed class marshal / more primary records and publication barriers | **Open measured cost.** Required provenance is now explicit but fixed/admission work regresses. Do not claim hand-made efficiency or adopt as complete replacement based on code-slope reduction alone. |
| Authenticated routing/record ancestry, disk unrelated-owner slope | **Original strict control still red.** Next dependency is a common bounded publication/read-set layout with unchanged corruption/absence/conflict/byte checks, not another keyed-family exception or cache. Packing/migration remain blocked on the pending policy decision. |
| Historical allocations, mutable tool custody, 250 ms/current/cold | **Separate red/unqualified gates.** No change to thresholds, authority or earlier integrated score. |

Reproduce commands, exact source/engine pins, representative red and final
focused assertions, matched full work and stage/process accounting:
[restore-ordinary-keyed-frontier-v1.json](validation/restore-ordinary-keyed-frontier-v1.json).

Pinned `cce1fa3e` focused run: **20 passed, 3 strict total-work failures / 133.03 s**.
All three fail after actual semantic/source/reference/reopen/inverse checks, at
unchanged positive measured hash/lock/parse/lookup equality. The unchanged original
exact-parent suite passes. This is not an xfail or acceptance-score change.
The matched residual is attributable: raw code hash growth is **36,595 index
bytes + 11 definition bytes**; disk unrelated-owner growth is **59,399 index
bytes + 0 definition bytes**. Index payload capacity rises 112,128→125,952
bytes on raw code and 137,216→156,672 on disk owners. These are observed index
page allocations, not total process memory. Replacing whole-family consumption
has exposed authenticated routed ancestry; it has not made that ancestry flat.
Focused mutation controls took 40.20 s; final producer seals 12.67 s;
namespace plus independent frozen byte control 24.32 s. One temporary comparison
script lacked its spawn main guard and was repaired; a disk status observer lacked
member_id and was repaired separately. No native compilation/setup rebuild,
media download, private admission or full qualification was repeated.

## Authenticated routing boundary after 2ed221cb — no runtime adoption

Test checkpoint `336f9709`; product source and native engine unchanged. The two
keyed-frontier greens and original exact-parent publication controls retain their
prior qualification. The original three strict total-work assertions remain
**red**. No migration, packing, default, authority or target change.

The six ordinary raw/disk 0/64 samples use the same normal helper: actual atomic
field+note, current source and outgoing references, fresh-process reopen and exact
inverse. New test-only read-set attribution reconciles **every actually hashed
object byte**, by request phase and node kind. It runs after instrumentation and
before disposable fixture removal; offline shape decoding is not substituted for
measured authentication. The frozen public observations contain counters only,
not another persisted lookup authority. Normal attribution: **3 pass / 63.88 s**;
these are observer assertions, not newly green resource requirements.

| Actual auth bytes | raw code 0 → 64 | disk code 0 → 64 | disk owners 0 → 64 |
| --- | ---: | ---: | ---: |
| Foreground `interpret_batch` | 52,144 → 59,124 | 76,184 → 81,770 | 78,978 → 86,128 |
| Native prepare/publication job | 262,664 → 282,472 | 279,919 → 299,048 | 282,515 → 313,072 |
| Current source inspect | 58,736 → 65,716 | 82,610 → 90,988 | 84,006 → 96,908 |
| Current outgoing query | 70,912 → 73,750 | 94,922 → 99,158 | 96,318 → 109,220 |
| Total | 444,456 → 481,062 | 533,635 → 570,964 | 541,817 → 605,328 |
| Job new immutable bytes | 49,772 → 51,190 | 54,923 → 56,114 | 55,007 → 64,212 |
| Job actual file barriers | 112 → 114 | 124 → 125 | 125 → 142 |

The raw total delta is **36,606 bytes** (correcting the intermediate commentary's
37,616). Branch-page authentication accounts for **36,348 / 37,746 / 60,114**
bytes of the three total deltas; disk-code run bytes shrink slightly. Data-leaf
and owner-header counts stay fixed in each phase. No growing duplicate semantic
projection accounts for these slopes. This does not prove the fixed hierarchy
or all persisted projections optimal.

`definition_project_index._node` already authenticates/decodes an immutable node
once per `OperationFrame`. The many `dependencies`/membership lookup calls walk
those decoded paths, not repeat file hashing for every call. For example, raw
base semantic work touches 133 distinct page paths: 82 old pages initially read,
51 constructed, and 133 backing pages finally rechecked. A request-local lookup
cache cannot remove this byte slope. Current inspect and query independently
promise current evidence; their initial/final authentication lifetimes are not
silently interchangeable. Mutable/tool/consumed-byte guards remain intact.

### One localized candidate, rejected before codec integration

Candidate: use the terminal's already stored complete key as its suffix ownership
proof, rather than a separately persisted run pointing to that terminal. This
would be one primary routing contract, with no side locator. It would still need
versioned prefix ownership, insertion/split, floor, delta and compatibility proof.

The frozen-trace falsifier grants a stronger saving than this candidate can
achieve: **all** run-node reads/writes disappear, including nonterminal runs.
Even that optimistic remaining auth grows:

- raw code **406,702 → 443,205**;
- disk code **489,661 → 527,568**;
- disk owners **498,049 → 558,171**.

The branch topology remains, so this cannot pass the unchanged total-work gate.
Do not implement another runtime codec, claim eliminated fsyncs from a model, or
spend another fixture rebuild integrating this rejected candidate. No production
file or store format was changed. The cheap models/falsifiers pass **5 / 1.67 s**;
they are not normal-workflow or latency adoption evidence.

### Exact equality versus bounded authenticated ancestry

A separate executable counterexample uses the actual current `OwnerIndex`:
selected `owner/selected` is unchanged, `owner/selectef` stays absent, and one new
`owner/selectee` introduces a necessary branch. Cold authenticated work rises
**4,640 → 6,064 bytes**; exact inverse restores the original root and its old
reader remains correct. Adaptive topology cannot promise identical point-proof
work under this insertion. This is not a proof that every possible representation
must grow.

The **existing** fixed uint32 coordinate domain demonstrates one feasible constant
case: **11,410 → 11,410 bytes**, versus literal **4,660 → 6,224**. It costs 2.45×
the cold base read and first-update bytes **5,592 versus 2,330** (actual immutable
reuse is separately counted). It cannot replace arbitrary ordered owner/name/
family prefix and floor queries. This is a cost/contract counterexample, not a
proposal to pad paths, tune radix size, hash away ordering or change a default.

| Audit / retirement item | Disposition and next proof |
| --- | --- |
| Repeated identical index authentication within one request | Not the observed cause: existing `_node`/frame reuse is active. Keep; do not add another cache. Different current requests and final byte checks retain their contracts. |
| Suffix-run/terminal duplication | Candidate rejected by optimistic frozen falsifier on all three axes. No runtime path to retire or keep alongside the writer. |
| Adaptive branch ancestry | Original exact equality remains red. Work is capped by admitted key length and digest-vector width, which differs from equality at 0/64. No acceptance assertion changed. |
| Combined lower fixed cost and flat growth | **Unresolved architecture boundary.** A useful primary replacement must remove hierarchy/participants while preserving ordered positive/negative/range proofs, or a reviewed contract must distinguish capped ancestry from unrelated-payload traversal. Neither is authorized/adopted here. Fixed-depth expansion fails the fixed-cost requirement; no demonstrated localized candidate meets both. |
| Allocation/250 ms, mutable-tool custody, legacy policy | Unchanged independent red/pending gates. No new native or hardware-cache claim; no migration or old-reader retirement. |

Exact source/engine and frozen observation hashes, per-phase attribution,
reproduction commands and model limits:
[restore-keyed-routing-boundary-v1.json](validation/restore-keyed-routing-boundary-v1.json).
No native compilation, independent full rebuild or integrated sweep was repeated;
output code is unchanged, so the prior frozen byte proof stays separately pinned.

## Primary participant consolidation after b0051302 — stop this localization

No production/test implementation change. This pass uses the **existing frozen
actual graph**, not another normal profile, radix/codec experiment or media
admission. A distinct candidate was considered: one primary owner/region
contribution replacing separately routed source/policy/reference family headers
and chunk roots, with independently owned imports and ordered namespace claims
still authoritative. Copying their values into a region packet would not prove
currentness or create ownership; no packet/cache/store was built.

Conditional floors for the existing payload encoding, in authenticated bytes:

| Case | Actual 0 → 64 | Optimistic: every metadata participant/proof free | Retain selected record/header/input bytes, all routes free |
| --- | ---: | ---: | ---: |
| Raw code | 444,456 → 481,062 | 46,709 → 46,720 | 123,495 → 123,650 |
| Disk code | 533,635 → 570,964 | 46,655 → 46,666 | 143,544 → 143,705 |
| Disk owners | 541,817 → 605,328 | 46,655 → 46,655 | 143,544 → 143,552 |

These quantify the large opportunity, **not a feasible implementation or forecast**.
The last column deliberately omits the replacement route, namespace and archive
costs. The frozen trace has total new bytes/barriers but not a complete final
new-object DAG with byte attribution; therefore it cannot justify a numerical
bundle write saving. Real writes remain 49,772→51,190 / 54,923→56,114 /
55,007→64,212 bytes. Promising one barrier or free cold-record reconstruction
would invent evidence. No savings are shifted to admission or readback.

The decisive retained participant is committed-root selection. In the frozen
**disk-owner** comparison every growing lookup call chain is in
`RootSelection.resolve/read_committed` or
`RootSelection.prepare/_prepare_root_selection`, including its batch planner.
The selected owner-local source/policy call chains do not grow on that axis.
Code growth instead affects source predecessor/prefix, label and proof routes.
Consolidating owner-local families alone cannot remove both kinds of growth.
The archive records first committed logical representation and exact physical
membership, including owner roots committed with the project. They are not
duplicate disposable projections, and file/pin presence alone is insufficient.

The already pinned isolated archive calibration at `70a76476` has identical
`OwnerIndex` and unchanged resolve/prepare implementations: cold root auth
7,480→20,548 bytes; publication auth 12,268→28,009; new index bytes 5,756→10,413
at 0/64 unrelated revisions. These are **prior model observations**, not a
numerical decomposition or addend of current normal totals. Current three cheap
retained invariant controls pass in **0.45 s**: staged root/archive is not commit
evidence; a competing B then inverse-to-A must not lose B's archive generation;
non-LIFO logical/exact frozen selection survives restart. Omitting this participant
or guarding only the current logical root would violate demonstrated behavior.

**Decision: stop this localized consolidation branch.** No candidate with a
supported read-and-write cost meets lower fixed work and flat independent growth
under all retained participants. A primary replacement would have to include
committed history/current namespace and prove its full write/admission cost;
an owner packet is insufficient. No new model implementation is justified by
these bounds. This does not prove all future architectures impossible.

The best currently justified model is affected payload/native work plus selected
namespace/input proofs, the union of primary routed paths, committed-root
selection/new-root archive paths, and final byte/tool validation. Its path cost
is capped by admitted key length/fanout, not identical under arbitrary sibling
or history insertion. **Exact flat total-work tests remain red and unchanged.**
The user/reviewer decision is whether to retain that requirement and authorize
a larger primary publication design including archive semantics, or separately
review capped ancestry versus unrelated-payload traversal with absolute budgets.
Neither is approved here; the legacy-history decision remains separate/pending.

Independent cost check: the prior normal cohort authenticates 117,111,680 mutable
native-tool bytes over save and two current reads (14,638,960 under lock).
The existing mmap counterexample defeats device/inode/size/time checks. Explicit
immutable admitted custody already exists and is narrowly qualified; using it is
an explicit authority choice, not a new safe mutable-path optimization. No other
independently evidenced shared reduction is identified within this scope. Do not
repeat tool-watch/metadata shortcuts, silently pin projects or ship a small lookup
cache instead. Allocation, 250 ms, mutation and independent-byte gates stay open.

[restore-primary-participant-floor-v1.json](validation/restore-primary-participant-floor-v1.json)
records exact bounds, actual route call counts, prior calibration pin, safety
controls and reproduction. Zero new normal profiles, admissions, native builds,
independent full rebuilds or integrated runs; no runtime path was added/retired,
and no default, authority, legacy, target, FOFT/private-media or merge change.

## v27 hard index cap — contract first, Richard's explicit decision

Authorized decision: Dec 14 NZDT, `Sentinel_ff9ea4fc33a881919d032b50b34ec167`:
**Use a hard cap for index work.** Zero unrelated payload/analysis/history replay
is distinct from bounded authenticated index/committed-root work. The original
v26 exact-total observations/assertions are preserved as diagnostics; they are
not relabelled passes. No latency/allocation or safety threshold is changed.

Before implementation: `tests/restore_workflow/index_budget.py` defines four
measured requests/safety phases: interpretation, semantic preparation/publication,
current source and current outgoing references. Admission and extra retained
history are separately charged setup. The narrow qualification operation is
one nominal scalar field plus one note in a closed owner, up to eight affected
source cells and 24 policy/name/proof/project/archive mutation paths.

The design budget is 32 schema slots × (4 KiB selected-record allowance + 4 KiB
amortized shared-route allowance) = **256 KiB parsed per phase**. This is a
working-set target, not a worst-case theorem or current-sample rounding. Initial
plus final authentication gives **512 KiB hash per phase, 2 MiB total**;
parse total **1 MiB**; one changed-set write budget **256 KiB**, conservatively
charging *all* new immutable output, not only objects labelled index. Supported
routes have UTF-8 keys ≤512 bytes, ≤16 real branch pages, fixed fanout 16 and
compressed runs; a point path allows ≤34 nodes. Two root states ×32 slots ×4
phases yields **8,704 node visits**; four validation/consumption passes per slot
allows **1,024 point routes**. These are independent caps, not multiplied byte
permissions. A case exceeding any cap fails qualification; no new semantic
permission, silent widening or per-item cache follows.

At most 32 mutation paths ×34 nodes permits **1,088 file durability barriers**;
32 path scopes plus root/HEAD permits **35 directory barriers**. These deliberately
conservative crash-order bounds are not claims of fast I/O: the unchanged 250 ms
usable test must still pass separately. Under the writer lock, only one 256 KiB
final index-byte authentication allowance remains; index parse/write/node work
must be **zero**, with only one HEAD file/directory barrier. Native-tool and
original-byte checks are separately reported and never omitted.

The same normal helper will exercise raw code, disk code, disk owners and
retained history at 0/64. Excess-work and deliberately consumed unrelated native
payload controls must fail their respective observer, independent of timing.
Any baseline red and implementation result will be recorded separately.


The contract uses the current finite schema (30 TargetMetadata fields plus
runtime-alias and presentation keys), not a target-derived list. A 512-byte
UTF-8 key and 16-page route topology are separate qualification bounds; immutable
node decoding still enforces the actual fanout/ownership grammar. These limits
do not cause semantic refusal or automatic broad fallback in production. The
witness exercises a two-instruction reader; up to eight affected source cells is
a budget allowance, not proof of every larger producer. Unknown producers and
real broad changes retain their existing classification.

HEAD is accounted separately: the current/archive root envelope is at most
512 bytes, with at most eight binding decisions per phase. Its JSON decode is
allowed under lock up to 4 KiB; ordinary index JSON parsing remains zero there.
The initial observer retained only raw-object IDs across final checks and could
misattribute a recycled 340-byte HEAD buffer as index JSON. It now retains the
actual raw identity per frame and measures HEAD separately; this was an observer
repair, not a product or cap relaxation. Whole-operation maxima are reported as
maxima, not sums of phase maxima.

### v27 measured result — bounded index pass, not an invented runtime fix

Contract `555516e2` preceded measurement and any contemplated implementation.
The **unchanged** compressed primary index/selected producer/atomic publisher
already meets this scoped hard cap. Therefore no runtime structure is changed
merely to claim implementation progress. Product tree `d4cfa41b…` is identical
to `9dd8d05b`; native engine remains `a32ddc51…65d11`. The opportunity to optimize
ordinary latency is not claimed solved by changing the acceptance contract.

All four 0/64 axes pass the cap and unrelated-owned-payload check. Full baseline:
**6 pass / 78.69 s** (four axis cases plus verdict and real payload controls).
The stronger actual excess-index control performs real extra point traversal
without consuming an unrelated payload; it triggers node/route budget failure.
A separate actual source read at offset 12 triggers locality failure. Final raw
and canonical-disk-owner checks also count **zero** whole-member builds,
checkpoint discoveries, decision-history reads and replay, with exactly two
native instructions/four dependency visits. **5 focused pass / 36.90 s**; this is
not a repeated integrated run. The existing equality-test AST is unchanged.

| Work, 0 → 64 | Raw code | Disk code | Disk owners | Accepted history |
| --- | ---: | ---: | ---: | ---: |
| Index/root hash bytes | 408,647 → 445,255 | 509,815 → 549,828 | 511,579 → 561,682 | 408,648 → 444,078 |
| Index/root parse bytes | 209,648 → 224,470 | 246,051 → 266,996 | 247,312 → 268,564 | 203,870 → 215,228 |
| All immutable bytes written (conservative index charge) | 50,862 → 52,284 | 58,310 → 58,889 | 57,552 → 63,191 | 50,863 → 53,971 |
| Node visits | 7,186 → 7,369 | 7,615 → 7,825 | 7,625 → 7,692 | 7,186 → 7,243 |
| Point routes | 675 → 675 | 743 → 743 | 743 → 743 | 675 → 676 |
| File / directory barriers | 112/4 → 114/4 | 128/6 → 129/6 | 128/6 → 135/6 | 112/4 → 115/4 |
| Index/root auth under lock | 137,358 → 147,970 | 152,571 → 163,430 | 152,124 → 167,681 | 137,359 → 148,467 |

Index parse/write/node work under lock is **zero**, with one HEAD file and one
HEAD directory barrier. HEAD decoding is separately bounded and measured;
680 raw /1,360 disk bytes under lock in these samples, within 4 KiB. Final observed
point-route maxima are 8→9 branch pages and 102-byte keys on raw, 8 pages on disk
owners, below the independent 16-page/512-byte limits. These are wire-work
allowances, **not actual heap capacity or peak measurements**. No CPU-cache,
allocator or layout efficiency gain is asserted from passing them.

The raw history cohort creates 64 genuinely accepted comment revisions before
the measured field operation, not synthetic staged archive entries. Separately
observed setup: **23.79 s / 193 normal requests**. This preparation is not hidden
background completion; the measured field plus both current views is still
~0.79 s. One setup repeat was needed to expose that cost separately. No further
history preparation is repeated at this checkpoint. Other individual instrumented
usable observations are roughly 0.8–0.9 s; **250 ms remains red/unqualified**.
Native work in this narrow fixture is 146 allocation calls / 695,753 requested
bytes, not a substitute for the historical 350/386 or 49/51 absolute controls.
Mutable native-tool bytes remain 117,111,680 across the operation, 14,638,960 under
lock. Authentication/currency checks are unchanged.

The new [v27 focused supplement](contracts/restore-index-work-v27.json) explicitly
inherits the other requirements. The full integrated runner/score remains
separately pinned; no release/cutover/migration status is recomputed. Prior exact
undo/conflict/crash/mutation and independent frozen-byte evidence remains pinned
with identical product source/engine; no new byte receipt is claimed for these
new disposable revisions. Legacy-history policy is still unanswered.

Process accounting and exact repro:
[restore-index-hard-cap-v27.json](validation/restore-index-hard-cap-v27.json).
Observer-before run 46.77 s is classified as an ID-reuse attribution error, not a
product red; pressure/history 38.34 s, report refinement 22.46 s and explicit entry
controls 36.90 s are separate focused runs. Zero full/integrated qualifications,
native rebuilds, new independent media builds, runtime/default/authority/legacy
changes, merges, target or private-media work. Next independent gates are the
actual usable/cold latency and absolute allocation/remaining producer limits,
not another index geometry trial merely to erase diagnostic growth.

### Warm save-to-both-current-views checkpoint after e8c7f805

Gate changed: **actual warm latency is now executable and measured**, rather
than inferred from the v27 work cap. Product source and native engine are
unchanged after rejecting the proposed runtime change. Test-first commits
`64052257` / `f1ef3ff8`; final rejected-prototype checkpoint `cc7ff503`.
[Receipt, samples, phase attribution and reproduce commands](validation/restore-warm-usable-v28.json).
This is a focused supplement, not a new integrated acceptance score.

One real CLI stdio session and one fixture admission per size; five distinct
field+note saves per existing authority mode, each with one native analysis,
exact completion, current source **and** selected outgoing references. Every
save has exact inverse. No full render/build in the loop. Admission, authority
transition, warmup, cold CLI and session startup are separate. Budget remains
250 ms maximum foreground and usable, not median. Uninstrumented results:

| Fixture | Mutable usable median / max ms | Explicit pinned usable median / max ms |
| --- | ---: | ---: |
| raw0 | 301.4 / 310.8 | 206.5 / 219.1 |
| raw-code64 | 325.7 / 328.4 | 239.5 / 275.1 |
| disk0 | 361.6 / 377.2 | 268.7 / 286.9 |
| disk-code64 | 362.8 / 422.1 | 265.9 / 274.5 |
| disk-owner64 | 362.7 / 418.5 | 299.9 / 378.7 |

Only raw0 pinned passes every sample; no general 250 ms qualification. Mutable
median durable acknowledgement is 229–284 ms; pinned 186–269 ms. This is an
observed acknowledgement, not an instrumented exact commit instant. Foreground
medians are 14–39 ms. Historical completion is explicitly not current evidence.
The two independently requested current views remain real safety lifetimes.
Parent CPU clocks exclude the CLI child and are not whole-system CPU.

One separate disk-code64 mutable trace retains nested wall/self and thread CPU
spans. Publication 219 ms inclusive, stage 122 ms inclusive, 127 file barriers
81 ms inclusive, six directory barriers 2.6 ms; eight native-tool checks total
124 ms across request lifetimes. These overlap and must not be summed.
The worker profile also observes 10,440 recursive publication-identity calls.
Profiled worker wall 486 ms is **not** a speed sample. An initial heavy read-set
observer dominated its own trace; replaced once by lightweight spans/profile,
not interpreted as product CPU. No auth check was removed.

Disposition: **reject result-sealing runtime candidate**. One operation-owned
semantic result borrowed by both existing proof derivations cut the combined
reachable producer/proof graph from 180,030 bytes /2,315 objects to 53,458 /539.
This measures reachable Python graph including borrowed values, not allocation
events, owned native capacity, measured peak or processor-cache locality.
The refined matched pair improved raw0 mutable 318→292 ms and pinned221→213 ms,
but disk-code64 mutable384→387 ms and pinned285→304 ms. Full-native sealing also
had mixed results. Keeping it would be a counter-only win with a disk regression.
Production was restored; only a labelled test-only rejected prototype remains,
with no service import or alternative application mode. Five final publication,
mutation, clean-source/reopen and inverse controls pass in14.484 s.

The next boundary is not another proof wrapper: required mutable custody and
per-object durable publication remain material. No further speculative storage
or authority change is selected while legacy policy is unanswered. No runtime
adapter was retired at this checkpoint. v27 cap/no-unrelated-payload and prior
conflict/crash/frozen-byte evidence stay separately pinned on identical product
source/engine; no fresh byte receipt or cap rerun is claimed. Historical absolute
allocation, strict diagnostic, cold CLI, broader semantic/disk and migration /
retirement gates remain open. No current or prior-engine median is inherited.

Focused process costs: baseline8.48+52.45 s, light trace11.118 s, intended
red3.78 s, first controls4.75 s, first comparison34.74 s, refined controls10.23 s,
refined comparison36.18 s, graph4.01 s, final controls14.484 s. These include
fixture/setup and test controls; detailed admission clocks are in the receipt.
Zero native rebuilds, integrated runs, independent media builds, default /
authority / legacy changes, private media, targets, F.O.F.T. pilot or merge.

### One request-owned current source/outgoing view after 170f8330

Gate changed: **normal client composition is qualified**, not the full 250 ms
workflow. Test-first `d90ac692` reaches missing `outgoing_references` through real
CLI stdio at the baseline (3.93 s). Implementation `37e72b44` extends existing
`inspect` with `include_outgoing_references: true`; no new operation, endpoint,
writer, store or wire protocol. [Receipt and reproducible commands](validation/restore-composed-current-view-v29.json).

The selected source row/commands and first 25 anchored outgoing references use
one selected owner and one OperationFrame. Both existing readers still compute
their real outputs; the nested reference page exactly matches independent
`query(kind=references, direction=outgoing, section_index=0, limit=25)`, including
scope, filters, pagination and canonical disk envelope. This does not cover all
routine or incoming/unanchored references. Standalone readers remain supported.
Normal one-shot JSON and the typed live MCP `restoration_inspect` use the same
service implementation. The repeated client session actually requests this
composition; no artificial benchmark-only combined endpoint.

After both results are constructed, one shared-lock final check verifies current
HEAD, disk input proof, consumed bytes and loaded tool. The existing frame marks
that exact checked generation, preventing an identical outer recheck. Nothing
is retained as current protection across requests. The shared final lock may
briefly delay a writer; it is not a lock-free claim. Exclusive-writer counters
remain separate; shared-lock wait/hold/bytes were not separately instrumented.

Two actual connected normal clients prove useful progress before this final
check: while the first read is gated after reference construction, the second
browses and durably saves an independent note; the first then refuses moved
HEAD. Fresh revision succeeds; a real stale write refuses and inverse is exact.
Raw/disk same-size consumed-object and mutable original/media mutations refuse.
A test-only deleted-check counterfactual admits corrupt captured data, proving
the mutation control is discriminating. Mutation of a copied actual native
image refuses, with restored positive. Overlay/linked views retain exact owner
and offset scope. Independent full-source comparisons and a fresh server process
readback pass raw/disk (2 /11.12 s); byte generation/publisher is unchanged.

Matched uninstrumented five-cycle medians / maxima, milliseconds; same fixture,
one admission, distinct outputs, exact inverse, counterbalanced read-form order:

| Cohort | Mutable sequential → combined usable median | Combined max | Pinned sequential → combined usable median | Combined max |
| --- | ---: | ---: | ---: | ---: |
| raw0 | 315.9 → 282.6 | 286.4 | 224.5 → 218.3 | 229.8 |
| raw-code64 | 301.5 → 269.9 | 274.4 | 231.1 → 201.5 | 204.6 |
| disk0 | 333.2 → 293.5 | 305.2 | 260.5 → 227.3 | 244.0 |
| disk-code64 | 354.2 → 320.5 | 364.8 | 251.0 → 228.9 | 274.0 |
| disk-owner64 | 352.5 → 300.7 | 309.2 | 259.7 → 221.3 | 238.7 |

Raw pinned is native-tool-only custody; its original path remains mutable.
Disk pinned seals media and tool. Neither becomes default. Median post-ACK
current reads improve 27–37 ms mutable /5–12 ms pinned. Durable ACK is separate:
combined medians230–275 ms mutable /186–209 ms pinned. Save implementation did
not change; ACK differences are run/order variance, not credited to readback.
All five tests remain red because mutable samples exceed250 ms; pinned
disk-code64 also has a274 ms tail. Cold CLI/admission/startup are separately
reported and unchanged. Parent CPU excludes the stdio child.

One separate instrumented work comparison proves snapshots/checks2→1 and native
calls4→2, bytes58,555,840→29,277,920 for current readback. Raw index auth
117,788→79,760 /lookups482→425; disk166,004→103,936 /676→528. Timing uses no heavy
observer. The original v27 cap and zero-unrelated-payload checks pass all six
raw-code/disk-code/disk-owner base/64 samples (3 cases /41.38 s), with zero whole
build/discovery/history/replay. Full operation mutable-tool bytes87,833,760;
exclusive-writer bytes remain14,638,960. Root ancestry still grows within the
numeric cap; exact-total-equality is still diagnostic, not relabelled green.
History-axis cap and crash/frozen-byte evidence stay separately pinned; no new
fault-injection/media oracle or historical absolute allocation claim.

Disposition: retain this single request-owned composition; stop this lever. It
removes one duplicated normal read/authentication lifetime, not durable commit
cost. Allocation ceilings, real tails/250 ms, cold/large-semantic, broader
reference/producer and migration/retirement gates remain open. No standalone
reader retired, no source producer/publication or legacy-access change.

Process accounting includes intended red3.93 s; two MCP/comment-result fixture
repairs10.59+10.19 s; initial controls20.66 s; all five matched timing reds84.53 s;
10 controls plus a native fixture precondition refusal25.45 s; repaired copied
tool3.09 s; cap41.38 s; scope/deleted-guard5.74 s; wrong-oracle-helper refusal4.05 s;
correct full-source/restart11.12 s. Native fixture repair starts a new configured
DLL/idle-resource lifetime rather than reusing one admitted under another path.
Oracle repair uses the actual non-context fixture, not fabricated context input.
No native builds, integrated reruns, full byte builds, packing, legacy policy,
private media, targets, F.O.F.T. pilot, default/authority change or merge.

### Native resource boundary audit after 53f4fc5b

**Resource redesign stopped at concrete semantic prerequisites; no native
optimization or quota change.** Exact baseline resource controls were not
reaching their allocations. [Receipt, normal traces and reproduction](validation/restore-native-resource-boundary-v30.json).
Test-first `41182cde`; prerequisite/trace implementation `5b1b0296`; unchanged
engine `a32ddc51`. Neither the old350-call nor49-call gate is reclassified green.

At53f4fc5b, both normal raw/disk350-call cases stop at admission's missing
`source_globals/expressions`; both49-call cases stop in fixture import at
`policy/seeded_entities` (4 controls /4.434 s, two failures/two setup errors).
These are precondition failures, not reproduced386/350 or51/49 observations.
The historical test files and numeric assertions are untouched.

| Finding / exact boundary | Disposition and closing proof |
| --- | --- |
| `definition_components.import_current`: full admission installs owned cells/removes expression family, then calls `partition_expressions` on the removed family | Fixed: skip that obsolete adapter only when primary owned cells exist. Raw/disk normal admission retains one source authority; exact full native source fields match. Non-primary compatibility branch stays because it still has callers. |
| `definition_physical_policy.admit`: sparse validated source documents omit optional physical families | Fixed conservatively: remain readable but decline new physical-frontier certification. Do not invent empty families or bless unknown absence. Existing saved roots/proofs are not refreshed. Three admission/absence/independent-source controls pass7.066 s. No legacy history selection/access or migration-policy change. |
| `definition_owned_program.replace` vs `definition_region_storage.prepare` / `AcceptedRegionInput.solve` | **Open semantic prerequisite:** source58 owns physical `abs_0_00001060`, target96, requires-declaration; native before output is empty. Ordinary owned cells without `source_globals/symbol_program` take `source_imports=None`; nominal family output is incomplete for a complete source cell. Preserve refusal. Close with the same physical+nominal import/output contract, exact withdrawal/rejoin/full-source/reopen/inverse; do not merge guessed expressions or weaken preimage checking. |
| Retained `definition_routine_inputs.save` → `definition_record_view._pages(source_selections)` | **Open caller/compatibility prerequisite:** after admission repair the49-call case stops here because normal primary source has retired that family. Migrate caller to accepted owned records with full boundary proof; do not restore a duplicate normal family or call it a stale assertion without proving caller replacement. Then rerun unchanged49 gate. |
| Native node/state reservation and snapshots | **Open:** current measured record77,528 bytes/node, including two33,712-byte states. Direct live-value interface remains prerequisite; prior dense snapshot rejection stands. No per-cell heap, second layout or buffer/cutoff tuning. |
| Six-array canonical source generation | **Not exercised by these ordinary saves:** capture lists empty, `source_import_ffi_bytes=0`. Coallocating it now would optimize a different subset, not this gate. No trial/rebuild. |

After prerequisite repairs, actual normal field+note saves succeed and exactly
undo on raw/disk: **146 successful explicit C requests /695,783 requested bytes**,
two nodes/four visits. One paired bundle accounts for142 /691,476. Current
call-effect raw/disk transactions run11-node writer and3-node outside-reader
bundles, then safely refuse the physical preimage mismatch. Worker total
**374 /2,736,934**; this partial work already exceeds350, but is not completed-save
qualification or a resource improvement over a successful old transaction.
Both failed HEADs remain unchanged. The native producer/emitter/assembler and
publisher are unchanged. No new byte oracle, conflict/crash fault injection or
total lifetime/leak result is claimed from these partial transactions.

The ownership ledger in the receipt follows actual buffers: authenticated raw
bytes borrowed synchronously (zero original copy); Python-owned contiguous FFI
instruction/entry arrays (4,816-byte instruction records); native before/after
parsed policies and imports; object/decode/fact/lookup arenas; one node workspace
reused across epochs;808-byte old typed-access snapshot retained before lookup
destruction; native result string → Python bytes → DOM, with C output/error
freed in `finally`. Native bundle `done` releases workspace/arenas/effects. This
is source-level cleanup accounting, not a new measured allocator-free ledger.

Field nodes reserve155,056 workspace bytes. Typed-state capacity134,848 vs24,256
live fields;32 logical copies move194,048 vs1,078,784 capacity-equivalent bytes.
The11-node producer reserves852,808; states741,664 vs133,680 live;320 copies move
1,971,488 vs10,787,840 capacity-equivalent. Reader reserves232,584; states202,272
vs36,384 live;48 copies296,784 vs1,618,176. Copies already skip inactive tails.
Graph peak-capacity reports182,848 /968,808 /270,184 respectively include only
node/workflow graph ownership, **not total native peak**. Other arena reservations
and FFI/JSON overlap. Successful allocator requests include realloc new size,
not net/live bytes; Python/ctypes/libc-internal allocations are outside the C
counter. No total live/peak, isolated RSS, hardware-cache miss or allocation-free
claim is inferred from contiguous data. Native solve CPU is small; that alone
does not waive the independent memory gate.

Decision: no reuse of retained before facts while complete physical output is
unproved; no canonical-generation allocation trial on an unexercised path; no
repeat of the rejected compact snapshot experiment. The smallest next gate is
complete ordinary owned-cell physical+nominal native input/output parity, and
migration of the real call-context reader to those same accepted records. It
must pass before a resource redesign can claim a normal active-call win.

Actual uninstrumented warm raw0/disk-code64 sequential/composed sessions were
checked separately after the kept admission fixes (two expected timing reds /
34.724 s). Composed mutable usable medians279.7 /317.9 ms, maxima285.3 /335.9;
pinned217.8 /253.8, maxima233.1 /257.7. Durable ACK remains separate. No speedup or
regression is attributed to admission-only changes; no v29 median inherited.
Original cap/zero-unrelated-payload raw-code/disk-code0/64 controls pass
(2 /29.397 s); disk-owner/history remain separately pinned. Allocation ceilings,
250 ms, exact-equality diagnostics and full replacement acceptance stay open.

Process costs: baseline4.434 s; prerequisite plus historical checks18.631 s
(3 pass/four later blocked); two observer attribute mistakes8.894+9.754 s,
explicitly no product evidence; final actual trace13.314 s (field2 pass/call2
intended reds); admission full-source7.066 s; warm34.724 s; cap29.397 s. One direct
admission stack inspection isolated the removed-family caller. No native
compilation, broad/integrated sweep, packing, legacy policy/default/authority,
private media, target, F.O.F.T. pilot or merge change.

## Complete physical/nominal cells and retained entries after 111cb2f9

Functional prerequisite closed at **7d0bdc1d**, native
`7a5a6dfedb1a897c59f6176aff6ffd13368ee683b41645e20e7a6d5b560eb4b5`.
[Test-first9f50f405; implementationf494ad93; composition/capture7d0bdc1d.](https://github.com/rmtew/amiga-reversing2/compare/111cb2f9...7d0bdc1d)
Exact reproduce commands, outcomes and resource ledger:
[receipt](validation/restore-complete-physical-nominal-cells-v31.json).

`definition_owned_program.SelectedSourceInputs` now borrows accepted physical
instruction expressions alongside the selected instruction cells. The existing
`source_definition_records.AcceptedRegionInput` and native
`region_bundle_globals` consume those inputs and emit physical **and** newly
resolved nominal expressions through the same full/selected source producer.
Source58's `abs_0_00001060` is an exact before/after cell, not an invented empty
preimage. Missing physical imports refuse; ambiguous physical/nominal operand
ownership remains conservative. `definition_region_storage` publishes each
changed instruction and its identifier contribution together using the existing
`adopt_instruction` and atomic component publisher. No second source authority.

Retired for primary owned callers: `definition_routine_inputs.save`'s
`_pages(source_selections)` reconstruction. Retained entry/reset uses accepted
cells and validated native output bodies; the same component publisher installs
and strictly retracts optional cold views/ownership on exact inverse. New primary
contexts explicitly name the portable accepted-call claim model; existing
physical-layout proofs are neither relabelled nor refreshed. Initial entry
creation/reset still conservatively prepares a full owner; bounded entry
admission is **not** qualified. Nonprimary compatibility stays pending the legacy
policy decision, with no access change.

Two functional follow-ups were required. Initial disk admission used to attach
canonical owner binding **after** capture; `restoration_current_disk.admit` now
passes the authenticated owner/plan identity into `definition_checkpoint.migrate`
before native capture. The clean disk oracle independently derives that same
binding from the validated plan and compares all source/dependency payloads.
Second, an unrelated accepted nominal seed rebuilt unchanged region records with
a new global entry epoch. Operation-owned claims now replace only that epoch
when complete keyed present/absent entry inputs cover the entire producer/reader
region and still validate. Missing read or selector coverage keeps the strict
epoch; all other contribution, namespace, type and control fields remain exact.
The composer retains proposed proof bytes/old epoch, never stamps a certificate
to the competing head. Diagnostic policy withdrawal similarly keeps its original
epoch: a changed global epoch makes those diagnostics unavailable, not current.

Final pinned checks: **21 pass /107.39s** (raw/disk physical withdrawal/rejoin,
full source/reference oracle, retained entry/inverse, owner/model/omission
negatives, independent comment/nominal composition and real same-writer/callee
input conflicts, memory/escape wider controls). The original job publishes with
zero discard/retry. The old nominal observer expected withdrawn observations;
complete wide capture now retains them, so the test compares **all** provenance
rows to the full native oracle instead of excluding that range.

Original resource tests plus final byte-mutation guards and actual normal native
handoff: **8 pass,4 intended allocation reds /60.90s**. The four previously blocked
tests reach unchanged assertions: raw/disk region378 requests vs350; raw/disk
entry51 vs49 (470,930 requested bytes also exceeds466,630). Completed worker
field146 /695,783 requests/bytes; completed call386 /2,768,552. The region-only
account is378 /2,760,010 including joins6 /8,400. Do not conflate these scopes.
No native allocator/data-layout tuning or new live/peak/cache-locality claim.
Retained buffers are operation-owned ctypes instruction/physical-expression
arrays, synchronously borrowed raw bytes, existing native solver arenas and
returned source cells; no persistent DTO/cache or retained native state added.

Final independent frozen disk proof: **1 pass /5.24s**, same candidate/engine;
native and vasm independently assemble main/overlay/palette and all media bytes,
including opaque coverage, match originals. Earlier first-green proof was at
f494ad93; this final pin follows the canonical capture-binding repair.

Open: historical allocation limits; actual 250ms and cap/strict growth on this
new engine; conservative retained-entry preparation; broader producer/escape
scope; existing routing/cold/mutable/legacy/full replacement gates. No inherited
latency or0/64 claim. Native engine changed and fresh public admission was used;
old saved proof identities are not re-admitted silently.

Iteration accounting: three incremental native builds for actual C changes
(last9.098s), no unchanged rebuild; early producer/entry/inverse and narrow
composition failures were investigated with focused tests. Final controls and
resources ran in isolated concurrent processes, so their elapsed times are test
process costs, **not** normal latency benchmarks. One failed timing wrapper ran
no compiler. No integrated suite, allocator experiment, per-edit frozen rebuild,
packing, legacy migration, policy/default/authority/target change or private
media/F.O.F.T. pilot. The existing final consumed/written byte guards remain.
