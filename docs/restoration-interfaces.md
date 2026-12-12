# Restoration interfaces

## Current-definition integration in the review branch

The review branch can explicitly admit a disposable top-level raw project with
the normal `state` request `{"migrate_current_definitions": true}`. This is a
one-time authenticated migration. Subsequent normal CLI/HTTP/MCP reads, comment
edits and inverses, frozen `export` (optional `revision`), `verify` and exact
comment `review` use the portable component revision. They do not require the
old metadata or journals. Export supports the existing native asset package;
verification uses the existing assemblers on a private frozen owner envelope
and leaves the live owner available. Review receipts certify their exact
revision and do not change source definitions.

Normal scalar custom-type and field add/rename/remove requests dispatch semantic
propagation against an immutable accepted revision. `interpret_batch` can combine
these type intents and exact-row comments in one atomic save. A response with
`pending: true, saved: false` is not a saved edit: poll `state` with `state_scope="job"` and the exact
job ID/canonical owner from its dispatch binding. This historical record reports
completion or failure, never current evidence. Default `state` still authenticates
current input and HEAD. `ready` describes the
currently accepted, browsable revision; a running job never makes proposed facts
appear current. Jobs are disposable: after a server interruption inspect HEAD
and refresh instead of assuming an unacknowledged job committed.

At admission, the existing solver can capture portable boundaries for short,
straight-line, read-only routines with scalar nominal inputs. These accepted
records include positive and absent type lookups. An existing scalar field
change reconciles its current closed consumers; a nominal input add/remove can
use a closed entry with no known inbound. This is not proof that an entry is
unreachable at runtime. Calls, stores, address-register changes, indexed or
pointer/nested inputs and escaping consumers retain the wider path. Old
checkpoints without the required boundaries also fall back explicitly.

Named type cells carry a reproducible reference summary from their actual
schema fields (nested/pointer/inheritance/tag-root relationships). The bounded
field proof checks positive routine type inputs and the presence or absence of
incoming type relationships, rather than every unrelated type's content hash.
Changing a disjoint scalar field preserves the admitted proof; a new incoming
relationship, changed actual routine input, source cell or owned type still
invalidates it. Referenced types retain wider analysis. Ordinary writers derive
the summaries; selected-cell reads and complete export check them against the
current definitions. Missing older summaries require wider analysis, never an
assumed absence. No proof refresh, additional resolver or native cache is used.
Root/index traversal remains visible, separately from bounded native work.

A bounded field edit and its exact-row note share one atomic save. The writer
checks current type inputs, consumer membership (including formerly absent
lookups), source cells, control/alias policy and admitted proof identities.
Independent cells can compose with the retained native result without discard
or retry. A changed dependency or overlapping note refuses. A second semantic
job can run against the same base; busy rejection is not evidence of dependency
overlap. Broader edits still use the whole accepted CFG and report that work,
without original control discovery, source text, packaging or assembly. Optional
converged-input observations are withdrawn where not recomputed; source parity
does not imply complete diagnostics parity. Immutable root/index serialization
still costs its size, separately from the measured bounded solver/copy work.

For fixed-extent scalar bindings on existing, nonoverlapping raw owners, a
native read-only-subject witness can qualify composition. The ordinary solver
records converged source-type origins and positive/absent type lookups; these
are semantic inputs, not a claim about a runtime pointer target. Composition
requires unchanged types, code, independent assertions and address-input graph,
closed direct control and no stores, unknown roots, indexed accesses or
implicit stack operations beyond closed calls/returns. Imported pointer/reference
inputs require wider composition. It refuses a consumer shared by concurrently changed owners.
Source operands, data selections and source-addressed declarations/labels are
three-way patched by their existing identities, never by text substitution.
Creation/removal, changed partitions and unsupported dependencies retain the
whole-subject conflict. Refresh/retry is explicit; no automatic native rerun.
The immutable native result is accepted without discard when this proof holds.
For a batch that authors comments too, each changed note is a dependency;
independent notes can compose only through the checked source-cell writer.
Inverse receipts restore saved semantic decisions, preserving unrelated
comments. A qualified owner inverse retracts only its own accepted definition
and derived source cells, so disjoint bindings can be undone in either order.
An overlapping owner or changed upstream dependency refuses; a prior whole
snapshot is never used to overwrite independent accepted work. Clean comparisons
currently qualify public raw fixtures, not a disk-set or F.O.F.T. pilot.

A custom-type identity move updates schema references together with its
declaration: nominal inputs, declared call inputs, typed storage, nested type
references and custom record bindings. Symbols, notes, evidence and platform
bindings are separate identities and are not text-substituted. Supported scalar
record owners recompose from their independent assertions before native source
reconciliation. Only an equal original-to-final scalar definition can retain
physical ownership through the move; a shape change, pointer/nested dependency
or missing owner provenance still refuses. Chained moves share one atomic
writer and inverse. This wider lane still reports whole accepted-CFG work; it
is not a bounded Main performance qualification.

Retained `target.custom_struct.edit` and `target.custom_struct_field.edit`
commands dispatch through the same reducer and atomic semantic writer. Edit
requires the existing definition/field; it cannot silently create a missing
owner. The normal label catalog also exposes global `label.rename` for an
exact current label, preserving source versus runtime identity through repeated
renames and inverses. That lane currently refuses physical layout owners and
source-local labels. These saves still use whole accepted-CFG reconciliation;
rename dispatch latency is separate from request-to-durable-save latency.

Current scalar/text data seed, data-name and existing code-label assertions use
the same catalog validation, current-definition reducer and native semantic
writer. Add/change/remove retracts the old contribution, including dependent
operands. Register inputs, direct function summaries and absolute storage slots
use this writer too. Their declared roles are distinct from concrete pointer
contents: a storage name alone does not establish the downstream pointee. The
normal harness compares a numeric nonzero-displacement consumer against the
same consumer with an explicit pointer-input and call-identity contract, then
undoes both. Source-backed slot names retain authored label precedence.
Primitive data edits refuse overlapping independent assertions, structured
owners and intentional assets, including an interior start inside such an
owner; they cannot silently refine an asset into inline scalar data.

`inspect` with `row_kind: "data"` returns the exact accepted non-instruction
source definition and extent, with an empty instruction list. It does not
classify a raw selection as understood data or invent rendered assembly:
`rendered_text_available` is false and frozen export remains the native source
view. Other interior offsets and executable selections refuse this row kind. A closed
custom-record array also exposes its exact row starts using the accepted count,
stride and record-size geometry. The response retains its aggregate parent
source definition; no new code/data classification or per-row render is implied. The
same reader is used for raw projects and canonical disk data owners. An absent
entrypoint stays absent during shared seed validation; a real entry at zero
still blocks a conflicting data assertion.

Exact component inverses restore the original immutable references and can
retract groups introduced by the saved edit. They require matching root
metadata and explicit dependencies for every removed group. Unrelated notes
survive where excluded from that read set; stale semantic or root changes still
refuse. This preserves even older equivalent component representations without
reserializing them into a different revision.

`query` with `kind: "definitions"` and an exact collection path such as
`policy/target_equates` reads the authored current definitions at the reported
revision. A known absent optional collection is explicitly empty; unknown
paths, non-collections and unsupported filters refuse. Disk queries resolve the
selected canonical owner, including linked views, independently of overlays.
This is an authenticated component read, not optional native diagnostics or a
source render.

Current layout descriptions and element renames use the same owner reducer,
independent policy composition and atomic reconciliation as other owner edits.
Omitted bounds/elements/references survive; unknown owner/element columns refuse
rather than disappear through the codec. Absolute reference admission requires
an exact complete byte/word/long element, authenticated source literal, canonical
target and matching source/runtime domain. Other domains retain wider admission.
References expose the accepted source spelling where available, without counting
the same planned edge twice, and honor source-only/disabled xref modes.

Row element set/bind/clear, row description/reference interpretation, and range
element set use the existing listing codecs before the same current owner reducer.
The server rechecks each immutable locator, source evidence and selected boundary;
supplied parameters cannot redirect an edit to another owner or widen its span.
Raw and canonical disk-owner row routes share this validation. General disk
range-catalog discovery remains explicitly unavailable, not a legacy fallback.
These owner mutations still materialize/reconcile the canonical owner; neither
the fixed native work nor a fast synthetic example qualifies project-scale latency.

Execution-view add/edit/remove, pointer-only observation-view add/remove and
runtime typed-range add/remove use current declarations, the shared catalog /
reducer and the existing native solver/writer. Reads through `definitions`
retain stable IDs, coordinates and declared provenance. None of these records
attests that execution happened or that RAM retained original bytes. Existing
pointer-only execution rows keep their use/provenance across migration and edit.
Removal can resolve an exact current ID; catalog preflight uses its saved
coordinates. Contradictory supplied coordinates, unknown IDs, overlapping
incompatible maps/ranges, invalid record strides and out-of-input spans refuse.

A control-enabled view changes reachability only through the existing native
root queue. It withdraws old absolute edges and rebuilds the canonical owner's
reachable graph from its current roots, preserving unresolved effects and
refusing genuinely indirect/unclosed control. Names/comments do not trigger that
root rebuild; pointer-only scopes cannot grant executable roots. All these saves
still reconcile the accepted owner, and control-map edits traverse wider code.
They are not a bounded local edit path or a project-scale latency qualification.

Literal LEA consumers use the shared unique mapping resolver with an explicit
pointer-target permission; ambiguous identities remain unknown. The actual
literal is preserved when the same source has another placement. A declared
runtime allocation can provide an exact custom-record count/stride/cursor at a
literal address outside mapped source, without supplying memory contents or a
source-byte origin. Loaded pointer contents remain unknown without independent
proof. Other pointer producers, competing source aliases, unknown/shared effects
and broader dynamic lifetimes remain outside this qualified slice. Field/type
changes referenced by runtime ranges take wider reconciliation; deletion or size
changes that leave a dangling/inconsistent range refuse atomically. Legacy
unresolved debugger range declarations remain readable but grant no inferred
type. No extra semantic constructor is used for ordinary reopen or frozen export.

Equate add/edit/representation/rename/remove and bounded plain RSSET region
add/edit/rename/remove use the existing definition reducer, ordinary projector,
native reconciliation and atomic writer. Omitted attributes survive edits;
missing, ambiguous or colliding declaration identities refuse. Equate rename
moves exact explicit symbolic operand references; removal retracts them to the
original numeric source. It never invents a reference from equal constants.
Value changes with explicit consumers, composite expressions, typed RSSET
storage and unknown/overlapping extents retain explicit wider-reconciliation
limits. These are wider accepted-CFG saves, not a new bounded declaration solver.
The appended value oracle assembles into the existing raw section and retains
its complete original-bytes-plus-value comparison.

An explicit `query` request with `kind: "instruction_inputs"` reads recorded
converged memory-operand inputs when they cover the exact current definitions.
Nominal types and established physical targets are separate fields. Omitted or
unrecomputed snapshots return `available: false`, never a fabricated unknown
value. Independent source composition preserves its closed source/dependency
proof but retracts these optional model snapshots; it does not claim a clean
solver's coalesced array extents. Ordinary browsing still omits optional full
native diagnostics.

`query` with `kind: "source_diff"`, `base_revision` and `revision` compares two
explicit immutable source revisions. Disk requests also select `member_id`;
linked views compare their canonical owner and report the view bias. Both
revisions must bind the same original, owner, context and backend. The result
compares changed accepted instruction/data decisions, symbolic operand
expressions and annotations without full render, analysis or rebuild. Operand
`references` name accepted expressions; `physical_target: null` establishes no
pointee. `source_decisions` retains changes outside this symbolic subset.
Routine attribution uses the admitted boundary index; unproved/ambiguous
coordinates remain `unassigned`. An old result never certifies a newer head.
The frozen harness compares the exact affected set to independent full rendering,
including a deliberately omitted-change negative control. Whole root descriptor
comparison remains visible; unchanged definition objects are not opened.

Raw layouts support create, display-name change, end resize and removal, plus
dense scalar custom-record array bindings and their replacement/removal. Owner edits
use the existing intent reducer and effective-policy projector. A portable
`source_policy_inputs` group preserves independent assertions separately from
their derived wire rows, allowing the old contribution to be retracted before
the current owners are composed once. This is current definition provenance,
not a native cache or edit log. It binds original/schema/backend and the exact
projected families; it contains no input bytes. Original imported owners without
that provenance refuse edits pending a one-time migration. Unknown definition
columns refuse rather than disappearing during composition. A new type, its
first owner/binding and an annotation can share one atomic batch; changing an
already-bound type still requires the wider path. Source export uses
the accepted source decisions and does not run this projector.

Explicit code-root add/change/remove uses native `CODE_START` provenance and
the existing reachability pruner. Control targets are edges, not independent
roots after their caller is withdrawn. Current policy roots replace their old
contribution; retained acceptance is rebased on a live proof and uniquely owned
instructions, references and generated labels retract. The ordinary queue only
discovers newly reachable code. A shared-callee control preserves a second
root, unrelated data/type/comment definitions, fresh reopen and exact inverse.
Root names are fallback source names; explicit authored declarations still win.

This first control boundary covers a single unrelocated source owner with one
complete runtime mapping and decoder-proved direct edges. Relative dispatch,
dynamic/copy provenance, indirect control, unjustified accepted regions and
unowned independent roots refuse conservatively. It validates the prior root
closure as well as the changed one; both provenance scans are counted. Source
reconciliation still visits the accepted CFG, so fixture timings are not a
Main-scale incremental-analysis qualification. Ordinary lexical saves and
frozen exports do not use this control path.

Review-only disk migration now uses one atomic immutable project manifest over
existing canonical owner components, rather than per-member mutable HEADs.
`DiskSet.input_definitions()` preserves original hashes, recipes, coordinates
and links; the project manifest pins every canonical code and data-only owner.
Data-only admission has no executable entry. Linked views resolve an owner plus
an offset; same-address overlays remain separate. No portable definition stores
original payload, generated packages, private input locations or edit history.
Each owner header also binds the exact input-plan revision; changed phase or
placement definitions cannot reuse old accepted facts. Unprefixed runtime-absolute
owners are the currently qualified address scope. Private media locations live
separately. On Linux, the existing server process authenticates the complete
originals once with watches installed before recovery. Subsequent reads and
owner publication require uninterrupted kernel change-watch coverage plus
file identity checks; timestamps alone cannot authorize reuse. Writes, path
replacement, deletion, metadata changes, unknown/lost watches or queue overflow
invalidate the proof. A held writer refuses rather than rehashing under its
lock; the next read may authenticate afresh outside it. Restart always requires
full authentication. Watch support is optional: unavailable platforms retain
canonical full authentication on every access and publication. That portable
fallback is safe but is not a bounded-work qualification. These private input bytes are disposable process state,
not checkpoint authority or analysis results. Explicit independent full-media
verification retains the canonical recovery/assembly/placement checks. Ordinary operations never
reopen legacy metadata, journals or source packages.

The normal disk contract exercises linked-view comment and semantic code-label
save/inverse, fresh-process readback after deleting legacy files, independent
overlay preservation, matching/stale/wrong-owner review receipts, frozen old
source export after a newer save, and interruption before/after the single HEAD
replace. Completed jobs keep their committed project revision after later saves;
they are never relabelled as newer conclusions. The frozen source uses the existing emitter/package code and the same
native/vasm assembly, codec re-decode and full-media placement gate; an input-only
re-encode is not a replacement rebuild. The qualified codec is `byte_ranges` on
public synthetic Amiga inputs. IPF admission, all retained disk commands and
real-game qualification remain separate gates; unimplemented operations refuse.

On the opt-in current-definition disk route, normal `build` requires
`expected_revision` and a fresh private `output` directory (plus authenticated
`media_paths` when not already configured). It consumes the exact saved project
and canonical owner revisions, renders through the same exporter, then uses the
same independent native/vasm assembly, placement and re-decode gate as `verify`.
Unlike `verify`'s temporary output, `build` retains the rebuilt member binaries,
media images and revision-bound `receipt.json`. No member selector is accepted:
`verify_member` remains the explicitly narrower proof. A later save may proceed
while a frozen build runs; the result still names the older frozen revision and
cannot certify that later save. Failed builds may leave diagnostic files in their
fresh output directory; they do not return an exact receipt. Neither operation
is required by ordinary editing.

Current disk `regenerate` requires `expected_revision`, `member_id` and explicit
fresh private `output`. It publishes the whole frozen source/INCBIN tree through
the existing emitter, without changing facts or the legacy source directory.
`build` may consume that actual directory with `source_directory`; its bound
revision/owners/package and files must match before independent assembly/media
verification. Publication alone is not verification. Interrupted staging never
exposes a partially populated final directory. This is not a power-loss claim.
Legacy `regenerate_member` still refreshes unadmitted bundles in place;
`DiskSet.regenerate` / `_regenerate_values` compare those owned source files.
Their migration-only callers remain until saved owners and real file consumers
have moved, with exact tree/media proof. Neither path belongs on ordinary save.

Current `history` requires `mode: "legacy_audit"`. It reads the optional frozen
pre-admission archive; old IDs are not current review/undo authority, and Git owns
subsequent durable history. Existing admissions without an archive refuse rather
than recapture a journal. Unadmitted owners retain their real legacy history.
`native_cpu_v1` behaviour/probe is supported for explicitly bounded raw owners;
it does not qualify Pandora memory/DMA comparisons or Copperline machine/disk
evidence. Newly authored predicates cannot self-accept semantic meaning.
The [v24 caller dispositions](contracts/restore-workflow-v24.json) distinguish
supported effects, required migration-only callers and specific review decisions.
The harness's `migration_preview` is diagnostic only; it cannot authorize or
perform a pilot, old-path retirement, migration of real projects or default switch.

The test-only [v8 acceptance contract](contracts/restore-workflow-v8.json)
consolidates repeated browse/reopen/export proofs into the reference, durable
undo, changed-record rebuild and frozen-verification scenarios. It preserves
v1–v7 contracts and frozen receipts; useful compatibility tests remain safety
nets, not replacement credit. The [retained-capability contract](contracts/restore-retained-capabilities-v8.json)
requires a real behavior witness and actual command/alias routing. Its verdict
controls the runner exit: green representative scenarios cannot hide an
unexercised retained capability. Reasoned UI/advisory/derived-layout exclusions
are explicit, not silent passes or removal of those features.

Run the normal-entry suite against the pinned `cff85898` implementation:

```sh
PYTHONPATH=. python -m tests.restore_workflow.run --implementation current --compatibility --receipt /tmp/restore-v8.json
```

A nonzero exit is the expected **red baseline**, not a runner error. Each case
logs start/completion; failed or missing operation timings stay unqualified.
The receipt separates source correctness, latency, retained routing, and
compatibility. Distinct equate/RSSET, runtime-view/range, hardware-input, asset,
output-policy, scoped-data and member-input cases cannot earn credit from
legacy tests. The authored-definition query used by these tests is an explicit
required current-state read, distinct from optional full diagnostics; missing
it is red. Shared target/raw/disk reducers reuse behavior tests, while actual
linked/overlay/data-owner and member-only input differences keep full tests.
All retained rows remain fail-closed until their effect and route are witnessed.
This suite is not a F.O.F.T. pilot or permission to retire the old workflow.
Those later gates are specified separately in v8 and remain unrun.

Cold scale tests hold the six-byte reader and field removal fixed while varying
unrelated roots, disjoint definition chunks, canonical owners and media bytes.
The same fresh-process server measures actual recovery, image reads/hashes,
codec extraction, component-object hashing/parsing, actual owner-revision checks during project
validation and lock-held time by request
and background-save phase. A calibrated positive control and deliberate bad
counter inputs prevent absent measurements from passing. Native solver visits,
dependency visits and copied-definition bytes must be measured, not inferred
from source length or owner count; the pinned implementation does not provide
all three and remains red. Clean comparison, sibling preservation and exact
inverse are checked independently. Whole-owner export and legitimate broad
control work are reported separately from bounded saves.

Contract v7 also makes ordinary semantic work at scale a hard pre-pilot gate.
A fixed nominal field removal and dependent-operand retraction are measured with increasing unrelated accepted code
and data. Foreground response, durable completion, export and one-time admission
are separate. A fast small example is still red if it materializes/reconciles
the unrelated accepted CFG. Current row/input counters expose that work; they
are not estimates of bytes copied or a claim of bounded native analysis. Broad
root changes may legitimately require wider work off the foreground path.

This integration is **partial and review-only**. Data decisions withdrawing
accepted instructions, pointer or
composed record owners, narrower dependency propagation, complete disk command coverage and
remaining UI routes still refuse explicitly. Unsupported catalog commands are
disabled; admission never silently falls back to history replay. Existing
unadmitted projects retain the production workflow. Qualification is governed
by [the executable workflow contract v7](contracts/restore-workflow-v7.json),
including red operations and latency failures, rather than the availability of
individual fast operations.
The v1/v2/v3 contracts and their receipts remain frozen. V3 adds actual field
consumers for both owners and independent inverses in both orders. It qualifies
dependency concurrency only when both independent semantic success and genuine overlapping
dependency refusal/recompute pass; a busy refusal is historical safety evidence.
V4 additionally executes both retained type-edit commands on existing definitions
and tests repeated data-alias and source-entry renames. Each harness result emits
a candidate-pinned `replacement_checklist`: completed replacement dispatch in a
passing scenario, not yet proven, explicitly retired, or out of scope. Legacy
compatibility tests and merely mapped command IDs do not count as replacement
proof; pending/failed jobs do not count as saves. Raw and disk-set operation
proofs remain separate, and correctness never hides a missed latency budget.
V5 adds independent data-definition and code-label lifecycles, actual
caller/shared-storage operands and recorded-input checks, and a genuine opaque
indirect-call refusal. It keeps code reachability and disk-set replacement red
until their own assertions pass. Client timings include process/handshake costs;
the receipt separately records the actual domain-route duration and remaining
client time where an exact same-process match exists. Native semantic duration
and request-to-durable completion remain separate measurements.
V6 additionally requires normal code-root admission/change/removal and the
shared-callee retraction control. Existing and newly admitted indirect calls
must both refuse without moving accepted state. Work counters report actual
native provenance-edge visits and discovery queue iterations, separately from
the retained/admitted/retracted instruction counts.

Current-definition reference queries page accepted source operand bindings and
pointer expressions, including nominal symbols with unknown physical targets.
They use the shared limit/cursor contract and reject stale cursors after a save.
Native runtime/manual data-reference detail is not yet imported; responses state
that scope explicitly. Missing references never establish dead or unexecuted code.

## Hash-verified disk members without mounted media

Disk-set Restore defaults to its existing full-media mode. For offline analysis
of an already available member, explicitly supply `input_mode: "member"` and
`member_paths: {"<analysis-owner-id>": "<private-file>"}` instead of `media_paths`.
The selected `member_id` retains its manifest address context and ownership.
A linked view requires its complete analysis owner's file, not a separate copy
of that view. Exactly one owner binding is accepted. The file is read afresh,
bounded by the manifest length, and its actual SHA-256 and length must match the
pinned member. A supplied digest, an existing cache, a filename, or equal file
size is not evidence of the bytes. Private input paths are not journal facts.

This mode supports normal inspect/query, scoped interpretation, history,
regeneration, review and undo/redo. Existing revision, source-window, owner,
journal replay and effective-metadata snapshot checks still apply. Candidate
changes regenerate the selected owner's source and require both native and
independent vasm output to equal the verified member. Other owners remain
unchanged; shared member slices retain their single analysis owner. These checks
establish member-byte equality, not media extraction provenance.

Use the separate `verify_member` operation with `member_id`, `input_mode:
"member"`, `member_paths`, the current `expected_revision` and a fresh private
`output` directory. It checks deterministic member regeneration and both
assemblers, and persists a `disk_set_member_source_verification` receipt bound
to the owner, current revision and source package. Member-mode review accepts
that source-only proof. The result explicitly reports `verification_scope:
"member"`, `media_verification: "not_performed"`, and null `media_exact` and
`all_placement_coverage`; it contains no disk coverage or image-equality claim.

The existing `build` and `verify` operations remain **disk-mode operations**.
They require original `media_paths` and reject member mode. Only their original
decode/reinsert/independent-redecode path authenticates physical placements,
unknown/special tracks and whole-image byte equality. A member-only receipt
cannot certify disk-mode review. Supplying both kinds of bindings is refused;
there is no automatic fallback from unavailable media to member mode.

## Explicit field presentation for a bounded record

`range.data_block.records.declare` accepts optional `field_presentation: true`.
It uses the existing checked field projection instead of compact homogeneous
array formatting. This is useful when a proved WORD-based record would
otherwise retain an inherited BYTE or string presentation. The complete type,
field widths, count, stride, owner/member bounds, revision and provenance are
validated exactly as for an ordinary record declaration; this option admits
no new range or type reinterpretation.

The durable binding stores the explicit projection and scalar-name-preservation
flags. Re-declaring the same shape can opt in while retaining the original
binding identity and provenance. Ordinary historical declarations remain
compact, and later declarations without the option do not silently erase it.
New field-presented record-array declarations retain a unique existing **typed scalar**
name when section, full leaf extent/unit, struct, field and primitive type agree.
A single imported primitive path prefix (`/word`) and primitive-name case are
normalized; custom struct/field names remain exact. Pointer/domain annotations,
partial overlaps, incompatible types and competing identities gain no guessed
name. This is spelling preservation, not a type or lifetime refinement.
The durable `record_preserve_compatible_scalar_names: true` contract is written
by new declarations or normal shape-preserving reauthoring. Earlier serialized
bindings retain their old deterministic projection until such a journaled
upgrade; the before-snapshot guard is unchanged.

New field-presented record-array declarations also write the versioned
`record_preserve_runtime_scalar_names: true` contract. A unique existing canonical global runtime
label can name a scalar field, including the first field, only when an independent
original scalar proves the exact section, extent/unit and compatible scalar role,
and complete static execution/descriptor views map the field and address uniquely
in both directions. No address subtraction heuristic or code admission is added.
Partial/incompatible leaves, pointer fields and ambiguous/missing views supply no
name; competing explicit names refuse. Observed overlay views do not authorize
this static name transfer. Original labels, extents and provenance remain intact.

Historical bindings without this flag keep their previous projection. A normal
same-shape record declaration upgrades the presentation while retaining binding
identity, prior provenance, revision checks and ordinary journal undo/redo.

Undo/redo uses the existing journal. False, numeric and string substitutes are
rejected; this is an explicit opt-in, not a new formatting default.

Field presentation alone does not assert where an adjacent string begins.
For a checked numeric WORD/LONG record leaf followed by independently declared
ASCII text, native prefix precedence can retire an unowned inherited string
guess beginning inside that leaf. The original fact remains in metadata and
history. Pointer and enum fields, imported records, conflicting boundaries,
and independently named, commented or validated string facts retain their
existing protection. Declare the text's actual bounded range separately;
do not widen a record or discard an annotation to obtain the desired output.

## Replacing an imported comment

`comment.edit` remains additive by default. To supersede a specific imported
entry comment, pass its exact text as `replace_imported_comment` alongside the
new `text`. The inspected row exposes `imported_entry_comments` from its base
metadata. Selection requires one matching comment at the exact source section
and point; duplicate texts with distinct provenance are ambiguous and refused.
Manual comments and adjacent comments cannot be selected as imported facts.

The existing comment action stores the complete original metadata record as
`replaces_imported_comment`, including its citation and source identity. Replay
must find that exact record at the authored point before excluding it from the
current projection. Other comments at the same point remain. The original base
metadata and earlier journal entries are unchanged; normal undo/redo restores
or reapplies the replacement, and a later edit can select the same immutable
identity. Scoped members use the same catalog and projection, with their
existing revision, ownership, candidate-build and atomic publication checks.

## Scoped source labels

`target.code_label.add` accepts `scope: "local"`, a `.name` spelling, and
`owner_offset` in the same source section as `hunk`/`addr`. The owner is an
explicit earlier source coordinate with one named global. The annotation keeps
that owner identity; projection keeps canonical `owner\.name` identities.
The renderer emits `.name` definitions and references while that owner is the
actual lexical global, retaining explicit qualification across intervening globals
and source scopes. Comments/quoted data are preserved. Different globals may reuse `.name`. Qualified references are
safe across intervening globals and routines; a lexical `.name` in native input
belongs to the preceding global and cannot silently bind an earlier scope.

For example, a local at source offset 18 under the global at zero uses:

```json
{"hunk": 0, "addr": 18, "name": ".next", "scope": "local", "owner_offset": 0}
```

The existing `label.rename` row command accepts the same `scope`/`owner_offset`
parameters. Local row renames retain source coordinates even when the selected
row displays a runtime address. Changing spelling or promoting a local to a
global preserves its source address; use an atomic rename/scope-change batch
when both must change together. Saved local spellings are replaced rather than
left as stale aliases. Qualified symbol names must fit the native 63-byte name
limit. Invalid owners/duplicates refuse before the log append. Runtime-local
annotations require explicit source binding; no numeric domain fallback occurs.
Cross-routine public targets should remain global even though explicit qualified
references are supported. Macro-local isolation and `$`-suffix local syntax are
outside this implementation.

An explicit source global may restate an imported bare label with the same
name, section and offset to own locals. Replay retains an existing identical
code-label declaration once, with its provenance. This admits no code. Typed
or bounded data, runtime aliases, and same-name declarations at other locations
still collide; a matching name alone does not establish identity.

Scoped row renames retain the declared address domain as part of label identity.
Source code/data declarations match exact section, source offset and spelling;
runtime aliases match the native row's runtime address and spelling. A name
that resembles `abs_...` cannot override a matching source declaration, and a
renamed runtime alias cannot silently become a source alias. No load-base
subtraction or nearest-label inference supplies the coordinate. Missing runtime
mapping, coincident source/runtime identities or conflicting annotations refuse
rather than choosing a domain. Existing explicit journal domains replay
unchanged. A runtime restatement does not create a source-local owner; locals
still need their explicit source declaration. Renaming imported data preserves
its extent, type, pointer interpretation and immutable original evidence.

## Custom prefix inheritance

Native custom-structure metadata retains `base_struct` and `base_offset`.
An inherited **custom** parent is a prefix at offset zero; field offsets remain
relative to the root. `base_offset` marks where the declaration's own fields
start, as in an extension after its parent; zero also permits filling declared
parent holes. It does not shift the inherited fields or the register value.

One policy resolver serves scalar, partial, pointer, nested-field and static-field
identity queries. Typed accesses retain both the derived root and actual parent
owner, with inherited provenance and the parent's field symbol. No duplicate
parent fields are inserted into canonical facts. Import, policy copying and
render admission reject unknown parents, cycles, truncated prefixes, overlapping
overrides and invalid own-field extents. Parent order in metadata is irrelevant.
Custom-to-platform inheritance and overlapping field overrides are refused in
this slice; generated platform hierarchy support is unchanged. Known custom
pointer types at CFG joins retain their nearest declared common prefix, including
sibling types. Subtype-only fields are lost. The same policy-aware merge serves
registers, saved values, cells and call inputs; it adds no per-node ancestry state.
Existing cursor/array-position guards and unknown-path absorption remain in force.
An actual unknown predecessor also absorbs an incompatible-known-type conflict
packet. Such a packet records the known inputs' disagreement, not a stronger
must fact than unknown; placing that case first keeps three-way joins independent
of predecessor order. Two incompatible known inputs still report their conflict.
Unrelated roots and already-conflicted packets remain conservative. A common type
does not imply equal pointer values, stronger producer provenance or safe lifetime.
Compact aggregate macros retain their existing inherited-schema refusal.
This is field/ownership projection, not automatic proof of a target subtype,
array bound, lifetime or valid caller contract.

An opaque leading gap in a bound custom record retains that record's address
identity and its original leaf extent. Its bytes acquire no field name or
meaning. Later gaps do not become new record origins; existing cursor, conflict
and unknown-write/call checks still govern accesses through the retained root.

Typed memory projection and unresolved diagnostics use the shared decoded
contiguous footprint. Fixed-width bit forms retain their BYTE width even without
an instruction suffix; multi-register transfers use the whole register-list
span, including predecrement. A typed non-stack MOVEM cursor retains its record
position only when the whole span fits and the base register is absent from the
register list. Loaded registers lose their previous types; they do not inherit
the container type. Unsupported striped spans remain unresolved rather
than gaining a contiguous scalar interpretation. Address formation retains its
existing symbolic-address behavior and is not a physical memory read.

A typed access names a field at the effective starting address; `field_size` is
the declared field size, **not** proof that the whole transfer fits that field.
An exact-start `MOVEM` may therefore retain the first field's address symbol.
Interior partial-field resolution still requires containment. Consumers needing
full coverage must combine the actual instruction footprint and enclosing owner,
not count rendered symbols. `operand_facts.width_bytes` is per-element for bulk
transfers; use its register list/bulk role or the shared footprint helper for the
total span. Unresolved `access_size` records that contiguous span when supported.

## Guarded writable-record fields

`target.custom_struct.add/edit` accepts optional `tag_offset` and `tag_value`
on a same-sized custom child. Together they declare that equality of the
inherited WORD field selects that layout; they do not derive an invariant from
initial bytes. Siblings must use one selector with distinct unsigned WORD tags.
Unknown parents, non-WORD/interior selectors and resized layouts refuse import.
An optional `tag_root_struct` explicitly places the discriminator in a same-sized
inherited ancestor namespace, allowing compatible intermediate input views to
select a leaf layout without duplicating inherited fields. Omission retains the
immediate-parent namespace. Unrelated roots, incompatible input views and
ambiguous overlapping matches refuse refinement; all existing invalidation
rules still apply.

Typed flow transports the existing read handle through register copies. An
equality edge or an exact full-WORD MOVE of one known tag value can establish
the transient field view. Values come from the existing raw/WORD domains;
relocation placeholders, partial stores and unknown/conflicting values cannot
establish it. Field accesses use `tagged_layout_contract` provenance; the
underlying pointer type never changes.
Register value relations retain decoded constant LEA differences modulo 2^32,
full-width copies and exchanges. Equality consumers still require zero
difference. Joins keep only agreed pairwise differences; partial writes,
unmodelled control-register effects and traps discard the affected knowledge.
Existing generated stack effects supply frame-register writes to the shared
decoded-write mask.
This extends the existing register relation by sixteen 32-bit deltas, not a
second address classifier or a new memory-cell array. Auto-updated registers
remain conservative rather than acquiring guessed cursor deltas.
Different joins, tag/partial writes, possible aliases and unknown calls discard
the view. A same-root, same-element write may retain it only when the shared
decoded footprint proves disjointness from the tag. A live captured-record
register may also establish that proof through a decoded relative EA, without
an app/source-base assumption. Circular span comparison includes 24-bit bus
aliases and whole MOVEM/predecrement footprints. A moved cursor/array element
cannot reuse the view. Unknown stack writes also refuse; this adds no stack/input
separation promise, indexed-field coverage, exhaustive tag domain, lifetime or
initialization guarantee. The sparse policy/read descriptors add no flow-node
value slots. This adds no interrupt or supervisor/user stack-mode model.
Regression cases: `tests/test_writable_tagged_layout.py` and
`tests/test_runtime_relative_tag_alias.py`.

## Scalar field constants

Custom scalar BYTE/WORD/LONG fields accept optional `equate_group`, naming an
explicit target-equate group. Whole-field immediate assignments/comparisons and
bound data leaves use the unique encodable constant in that group. Inherited
fields retain their declaring owner's group. Ambiguous encoded aliases, runtime
addresses, expression equates, arithmetic operands and partial-field accesses
remain numeric; manual representations take precedence. This is source
presentation, not a runtime value bound or a pointer/type inference. Uniform
single-field grouped arrays retain one typed range and its declared
count/stride while C formats each scalar at its original width. Mixed schemas
and explicit per-value presentations retain the existing leaf projection.
Single-field grouped records state their role once per visible run; labels, authored comments and format changes restart it. Their directive
already names the value, so generated comments do not repeat that expression.
Regressions: `tests/test_scalar_field_equates.py`.

## WORD index guards

The existing finite/known-bit WORD packet can retain modular bounds from
consecutive immediate-compare/test edges. Signed and unsigned predicates use
the shared compare flags and generated condition truth tables. Only a closed,
adjacent compare/branch edge refines the packet; alternate entries, changed CCR,
partial-width comparisons and incompatible paths do not acquire those bounds.
Register copies retain the packet. Small intersections materialize within the
unchanged eight-value limit. Larger ranges do not become larger index arrays.
Different incoming bounds are discarded conservatively at joins; unknown or
unsupported writes retain the existing invalidation rules.

Scalar memory cells currently retain known bits, not these range constraints.
Masked WORD definitions also use the existing register-relative cells within a
known record. The independent WORD solve borrows shared instruction-entry type
context and keeps sparse numeric packets, not another per-node record state.
Joins retain only agreed bits. Base-register writes, possible aliases, overlapping
decoded footprints (including MOVEM), unknown calls and traps discard the cell;
plain same-An disjoint writes can preserve it. Unknown records and app-base
fallbacks supply no numeric invariant. No allocation separation or cross-call
lifetime follows. Regressions: `tests/test_scalar_word_cells.py` and
`tests/test_colour_pair_source_binding.py`.
Direct calls retain a register packet only when the existing valid call summary
explicitly preserves that D-register. Unknown/clobbering calls still discard it;
no new call summary is inferred from the range or from the routine's name.
Extending a consumer through a memory cell still needs shared storage transport,
not an assumption from unchanged original bytes.
Regressions: `tests/test_signed_word_index_ranges.py`.

Typed field accesses can project the existing register known bits and
non-wrapping bounds without enumerating a larger finite set. This lane accepts
nonnegative, unscaled Dn.W indexes and power-of-two record strides whose low
bits fix one field residue. Every possible address must fit the declared owner
and the complete scalar access must fit that field. `bounded_cfg_mask` evidence
retains the bit constraints and bounding interval; `indexed_mask_range` is an
explicit overapproximation, not a claim that every intervening byte is read.
It adds no register state or value cap, loaded-pointer identity, immutable-byte
promise or caller bound. A modular bound can project to one ordinary interval
only when independent known-bit extrema exclude its other entire arm. Both
live arms, negative indexes and varying residues retain the existing finite/loop
paths or remain unresolved. No signed guard becomes an unsigned guard. Regressions:
`tests/test_masked_word_index_fields.py`.

Indexed-field rendering retains a scalar EQU identity only from an explicitly
represented immediate assignment or equality guard. WORD/LONG register copies
carry it; joins require the same identity, and mutation, partial writes and
unknown calls discard it. The signed WORD contribution must exactly match the
symbol before it can compensate a field displacement. Equal-valued unrelated
EQUs never supply a name. Without a usable identity (including An indices,
multiple values or compound array terms), the original displacement remains in
the operand and the resolved field is a comment-only reference. Neither display
form strengthens the access proof or removes the live index.
Logical immediate values reuse the simulator's generated signedness metadata;
raw encoded literals remain separate. This includes negative MOVEQ values in
both WORD indexing and full-register scalar transport, without a mnemonic-based
sign-extension rule in analysis.
Regressions: `tests/test_typed_index_symbol_compensation.py` and native
`logical_immediate_uses_generated_signedness`.

## Zero-fill WORD shift values

The shared scalar WORD domain uses generated direction/fill metadata for both
left zero-fill shifts and logical right shifts. Finite values shift exactly;
known-bit masks shift with the zero-filled result bits. WORD wrap, current
input-contract provenance, unknown-call invalidation and the existing count
scope (a single proved count from zero through fifteen) remain unchanged.
This adds no LONG upper-half facts, BYTE transfer, sign-filled ASR/rotate rule,
CCR interpretation, table-size guess or larger finite set.

Combining this with the existing closed compare-edge bounds can validate a
masked/shifted/capped array index across its actual merge. The resulting
`bounded_cfg_mask` is an address/footprint proof, not a loaded pointer value,
callable target set, memory-preservation or lifetime contract. Regressions:
`tests/test_word_index_logical_right_shift.py` cover both signed modular arms,
unknown/clobbered values, widths, counts, insufficient arrays, source-record
fields and exact native/vasm round trips.

## Indexed primitive-copy address anchors

The existing bounded WORD-index proof may name the start address of a copy that
covers multiple complete primitive fields. This is distinct from resolving the
copy as one scalar or pointer field. `word_index.address_anchor_only: true`
marks the distinction; `primitive_span_fields` and `primitive_span` retain each
covered field's root-relative offset and byte size. Listing and instruction
queries preserve that witness. Field-use queries enumerate each component and
identify its common `address_anchor_field_offset`, so the second WORD is not
lost from field lookups or pagination. The operand keeps its live
index and exact encoded displacement. Its symbol names the first field only
as an address anchor; the original instruction width still describes the copy.

All existing incoming-state, index-domain, whole-array, per-record extent,
base-update and ownership checks apply. The added partition must cover complete
adjacent BYTE/UBYTE/WORD/UWORD fields under the same declaration owner, with no
gap, partial field, overlay, nested or pointer-bearing component. The span
never supplies a pointee, a wider loaded-field type, a callback target or new
code admission. Pointer-value recovery continues to use the single-field path.
Finite index sets use the same partition check as bounded bit-mask domains;
an unproved neighboring field cannot be borrowed from the first matching leaf.
Unknown array roots, clobbered indexes and cross-record accesses remain raw.
An otherwise untyped retained WORD/LONG view can match UWORD/ULONG record
leaves at the same complete physical cell width. Explicit C types, constants,
value domains, pointer interpretations, semantic roles and alignment/overlap
conflicts remain exclusions; no signed-value interpretation is discarded.
The original primitive view and its provenance remain intact.
The source-array coverage sweep also reuses the existing `LEGACY_OPAQUE`
provenance distinction for preliminary imported BYTE remainders. Such a span
adds no coverage and is not removed; every record byte must still be supplied
by compatible declared leaves. Authored, named, validated, commented or
evidence-owned opaque interpretations, and all pointer/table/value contracts,
remain conflicts. This aligns array-root derivation with existing rendering
precedence without inventing a new owner or dropping the inherited facts.
This is derived analysis over existing record declarations, not another manual
reference or an inferred array extent from an AND/shift sequence.

An explicitly declared scalar BYTE/UBYTE span may supply its exact bytes in
that same coverage sweep. Its size does not turn an undeclared gap into a field;
all leaves, owner boundaries and conflicting interpretations are still checked.
Existing fixed-array count/index/cursor facts can then name a later row's field
without replacing the row type or adding an enclosing wrapper. Newly recovered
cross-row memory transfers must fit their row; address formation has no transfer
footprint. Existing in-row and compact-array exact-start address anchors keep
their prior rendering contract. Padded/incomplete records and wider WORD/LONG spans do not
gain this BYTE-storage rule, and it establishes no loaded-value or lifetime fact.

## Explicit source-global points in disk members

An independent member's generated or runtime-only global label can use
`label.declare_source_global` with only `name`. This explicitly records the
inspected section/source point through the existing Manual Action Log label
fact. It does not rename or convert a runtime alias, accept address/range
parameters, classify any bytes, seed registers or close indirect targets.
Already declared source globals use normal rename instead. Locals, ambiguous
points, linked views and points outside the selected owner are refused.
Imported/manual source names, runtime aliases and equates
remain namespace conflicts; the operation cannot silently move those facts.

The same point-only command is offered at an anonymous canonical **data-row
start**, when no native label already exists there. Its inspected data locator
and extent remain unchanged; the authored fact names only the start, not the
row's bytes or type. Interior offsets without a native row, arbitrary address
parameters and linked analysis views are refused. A protected scalar, string or
record still owns its bytes. Code classification is not offered on the data row:
after regeneration, inspect the new source label and use the separate existing
code-entry action only if its unchanged ownership/admission checks allow it.
`tests/test_scoped_data_point_declaration.py` covers naming/replay/undo, separate
native classification, retained scalar ownership and stale/scope/offset refusals.

This point-only action requires a distinct source spelling when a runtime alias
already owns the requested name. It does not establish alias bindings from a
load offset or guess their meaning across execution views. Existing explicit
source/runtime binding workflows are separate.

Normal scoped revision, byte-bearing member, candidate-build and atomic history
checks apply. Undo/redo retains the original declarations and provenance. A
fresh inspection can offer the separate existing code-entry action only after
the source identity exists; its instruction/data ownership and native admission
checks are unchanged. A protected scalar/string/record remains data even when
an explicit source name is added. Member-only receipts still make no disk claim.

## Classifying a proven member code entry

An independent disk-set analysis owner can use the existing `row.seed.code`
catalog action on one inspected, global source label. This is an explicit
authored classification: cite the actual control-flow evidence, rather than
assuming an address-looking value or RTS word is executable. Native analysis
then discovers instruction/control boundaries from that point with unknown
incoming register state. The action does not declare an entire byte range or a
closed indirect-target set.

The selected label must be an even, zero-width source point inside its owner,
not an existing instruction, local label or runtime-only alias. Linked views
must select their analysis owner for this graph-expanding operation. Any
overlapping declared data layout or scalar/string/type/value contract keeps
ownership; a name-only import does not itself classify data. The action takes
no address/name/range override parameters and preserves the existing label.
Revision, locator, member identity and source-byte checks remain mandatory.

This reuses the existing Manual Action Log code-entry fact and native decode,
ownership, exact regeneration and independent assembly gates. A truncated entry
or failed candidate is refused before publication. History, review, undo and
redo use the normal paths. Member-only verification still makes no disk claim.
No runtime entry is forced and no native permission/ownership check is disabled.

`tests/test_scoped_code_entry.py` covers an independent synthetic member,
protected scalar/string/record/layout owners, adjacent header boundaries,
already-code/odd points, stale and other-member locators, same-size wrong owner
bytes, native refusal, receipt scope and append-only replay/undo.

## Known indirect jump destinations

Typed flow consumes the same accepted, source-bound, same-section indirect-JUMP
control-target facts exported by the canonical CFG. It does not infer targets
from address-looking data or convert a table/base reference into a destination.
The CFG's unknown destination remains explicit: transported input facts are
scoped to the known edges, not a proof that the target set or all incoming paths
are closed. Independent address exposures still supply unknown entry state.
Indirect CALL return/preservation inference and cross-section jump transport are
not added by this path; existing absolute-address/domain refusal stays intact.

A compact graph-owned successor pool replaces the fixed five slots per typed
instruction. The worklist, predecessor index, hardware and counter-range passes
share these successors; there is no second transfer engine or byte-sized fanout
limit. Construction deduplicates provenance using temporary indexed lists and
generation stamps. Per section the added indexing and deduplication cost is O(N + R + E), for N
instructions, R frozen code-start facts and E emitted successor edges, on top of
the existing ordinary address-domain resolver in two count/fill passes. The scratch index is
released after construction; retained storage is O(N + E). This is not an
unbounded control-flow, lifetime or arbitrary-index safety claim.

`target.data.seed` classifies an evidenced source range before a listing can be
rendered (for example, inline dispatch tables incorrectly reached as code).
It takes `hunk`, `addr`, exclusive `end`, `name`, and `unit` (`byte`, `word`,
`long`), plus optional `role`. The normal revision-checked target command appends
the existing required data-seed fact; ordinary `target.seed.remove`/undo apply.
It does not establish pointer targets or semantic truth, and partial units refuse.
Use a data-block layout separately for structure and interpreted references.

Optional `data_role` selects `raw` (the unchanged default), `bitmap`,
`sound_sample`, or `opaque_data` for that complete explicit range. Classified
binary roles require byte units and use the same existing native facts as the
listing commands. The free-form `role` remains a purpose annotation. This does
not force INCBIN output or bypass ownership, reference, label or relocation
guards. A range command's locators select those individual listing rows; two
endpoint locators do not classify the intervening rows.

`target.data.name` takes only source `hunk`, `addr` and `name`. If exactly one
bounded anonymous data declaration starts there, it receives the name in place,
preserving every non-name fact and its saved provenance. Already named, ambiguous
or interior points retain the existing point-label behavior. It adds a
name without declaring a type or extent. Inferred data-row renames use this same
extentless identity: a rendered slice is not an ownership range. Renaming an
explicit seeded entity still retains that entity's declared bounds.

`target.string.seed` uses the same source coordinates and optional `role`, with
ASCII byte encoding instead of raw units. It appends the existing required
`data_role: string` fact used by row/range string commands; no new persistence or
rendering lane is involved. Its range may start or end at an odd byte address.
Unsupported encodings, non-byte units and invalid ranges refuse. Content,
terminator and boundary interpretations still need evidence and exact rebuilding;
the command does not discover strings or establish that every caller is safe.
Use it for already evidenced text extents when selecting many listing rows would
add unnecessary materialization overhead. Ordinary seed removal/undo applies.

## Absolute runtime layout-base holders

`target.absolute_storage_slot.add` can declare an evidenced four-byte `pointer`
with `semantic_type: "layout_base:<base symbol>"`. The base symbol must belong to
an existing RSSET layout (the app default is `__amiga_app_base__`), and
`pointer_struct` must be empty. This reuses the ordinary revision-checked
storage fact, MAL persistence and native platform-state propagation; it is not
an OS library, a source pointer or a relocation request.

A full LONG memory load from that exact runtime slot establishes the declared
base identity. Partial loads, LEA/address-of/immediate expressions, other slots,
unknown layouts and conflicting declarations do not. Subsequent register writes
and automatic address updates invalidate unchanged-base identity. Stored numeric
contents do not establish a base, and the annotation does not prove unknown
indirect writers or arbitrary replacement inputs obey its original-use contract.
Inspect original producers/consumers before declaring the role. Provenance remains
a declared canonical contract propagated through register state, not a new runtime
observation or universal entry-path proof.

## Listing range commands

A range resolves its locators against one current projection. For an owned native
artifact it uses the existing source-coordinate lookup instead of normalizing the
whole listing for every selected row. Suppression annotations share one metadata
snapshot per range; the next request reads fresh metadata. The materialized-row
fallback remains available. Per-locator target/identity checks, unique stale
identity recovery and ambiguous/duplicate refusals are unchanged. This does not
introduce a cross-request metadata cache or relax command revision checks.

## Retained bootstrap layout contracts

`target.bootstrap.add` appends a versioned `retained_prefix_copy` contract through
the ordinary revision-checked catalog/MAL path. One contract owns the original
input SHA256, image region, staging address/file size, copied prefix, low helper
copy coordinates, continuation and comparison instruction location. Named layouts
reference its `contract_id` with `bootstrap_contract_id` and explicitly select
`bootstrap_variant: native` or `forward_disjoint`. Undo uses ordinary append-only
history. There is no bootstrap-stripping or replacement operation in this slice.

The native exporter checks input identity, materialized image extent, exact helper
view and loader/Chip bounds. The helper can be suppressed as a *separate rendered
ORG* while its copied bytes remain represented inside the image. A moved image
requires the reviewed disjoint-high-destination variant. That variant permutes
the two direct address-register operands of the contracted two-byte instruction
inside the frozen plan, using the Motorola-derived encoder; it does not replace
source strings or guess pointer constants. Changed input, wrong register shape,
unsupported direction, missing instruction or inconsistent views refuse export.

All other initializer instructions remain, including hardware quiescence, image
and helper copying, app clearing, CPU/stack/vector setup and original timing work.
The loader-only file suffix remains distinct from the copied prefix. Contracts
record reviewed original behavior; passing their mechanical guards is not a
proof of semantics, timing, runtime reachability or OS-safe lifecycle. Their full
contents and selected variant participate in the native layout-plan projection.
Source previews remain runtime-unqualified until the target integration gates pass.

Normal layout exports carry both `layout_plan` and `layout_plan_sha256`. The
Pandora runtime adapter in `amiga_reversing.tools.pandora_layout_walkthrough`
consumes these typed placements, checks original input/canonical-metadata and
package identities, and assembles the package with C and vasm. It does not
recompute placements or run the legacy source-patching builder. Runtime results
remain separate from source-export/assembly status. The only observer is
`pandora_layout_runtime`: legacy experiment config admission, string repairs and
the alternate build CLI are removed. Shared Copperline launch offers explicit
`a500ocs_512k` (default) and `a500ecs_1m` diagnostic profiles plus bounded WAV/stem
capture paths; CLI/MCP scenarios cannot supply arbitrary process options or phase
callbacks. Local raw captures, legal ROM
and the qualified compiled controller route stay private prerequisites.

A region may declare an explicit `loader_seed` with file `source_offset`,
`region_offset` and `size`. Native planning requires an identity-bound bootstrap,
a source within the staged file and an original-address alias matching that
loader. The projected plan names both staging and placed destinations. This is
an initialization dependency, not an inferred pointer or a classification of
surrounding bytes. The bounded runtime adapter refuses rewritten seed source
bytes and unsupported seed phases.

The direct loader reserves backing before disk I/O and executes the seed copy in
the guest shim before HAND and payload entry. Handoff verification only reads it
back; it does not inject the seed from the host. An explicitly declared comparison
family reserves and initializes the same union of declared seed destinations in
both runs, including otherwise unused alternate seed backing. The selected
layout's required copies and the common guest program are recorded separately.
This makes the guest shim identical, not a proof that disk I/O or pre-entry
timing is identical. Exec's eight-byte ownership
rounding does not establish a purpose for the rounded padding. This contract does
not replace the game's retained initializer or establish historical loader intent.

Selected-layout export uses that same native service through HTTP's `layout_id`,
`restoration export --layout-id <id>`, MCP `restoration_export(layout_id=...)`,
and the command palette's **Export Memory Layout** action. Discover configured
IDs through the existing `memory_layouts` query. The palette's named-layout
export is deliberately separate from changing the canonical source view; it
does not persist an alternate layout as the default. Refused exports remain
refused and produce no download. Layout exports remain runtime-unqualified.
The real MCP stdio suite passed nine tests in an isolated SDK 2.3.0 environment;
the UI forwarding/refusal handler was executed with Node.js, not a browser E2E
run. Layout-only workspace/display placement exports can now reuse the same
native frozen semantic plan in a resident process. Native typed declaration tags
rebind bases; Python does not parse source or solve placements. The disposable
owner is serialized by the target lock and invalidated by core facts/input changes.
Image/materialized-code, bootstrap/profile changes conservatively rebuild;
structure-macro exports use the clean path. Loaded implementation or backend file
changes refuse with restart required. Invalid layouts refuse without a misleading
successful rebuild. Profiles separate the current `layout_projection` counters
from the historical `baseline_analysis_profile`. See the
[measured Pandora receipt](../runtime/observations/pandora-layout-reuse-performance.json)
for exact outputs, latency, memory cost and remaining limits.

The UI, CLI and MCP adapter use the same resident project server and restoration
operations. Native facts, Manual Action Log and Decision Journal remain the
owners of state. The adapters neither parse rendered assembly nor maintain a
second semantic store.

## Run locally

```sh
uv sync --extra mcp --no-dev
make -j4
uv run --no-dev --extra mcp python -m amiga_reversing.tools.disasm_server --host 127.0.0.1 --port 8123
```

Open `http://127.0.0.1:8123/<target-id>`, select a source row and choose **Restore**.
The panel exposes bounded exploration, inspection, catalog-backed interpretations,
exact verification, configured runtime probes, review and undo/redo. The existing
Navigate panel also fetches references on demand with explicit next-page controls.
A rejected or stale change retains the interpretation form; inspect the new state
before deciding whether to resubmit it.

The `oracle` extra is separate from portable development dependencies. It resolves
public PyPI `machine68k`; it does not reproduce the former repository-local patched
Windows wheel (`0.4.2.dev0+g61600df53.d20260308`). That wheel was absent in this
cloud checkout. Moving the optional dependency does not assert compatibility of
version-specific oracle tests.

Persistent native row and window responses project exposed `bytes` from each
row's canonical source offset, including later lines of grouped scalar arrays.
The byte cache is bounded; missing or incomplete bytes are not full-field proof.
The forward-only preview can retain a parent span for grouped data lines, so its
metadata must not be used as per-line byte evidence. Use the persistent lookup
for source-value validation and catalog mutations.

Queries and history use the returned `next_cursor` for pagination. An input
`offset` is rejected rather than silently starting again at the first page;
native artifact queries retain their separate internal offset API.

`query --kind gaps` filters cached native review items by `section_index` and
source location before pagination. With `end_offset`, it returns ranges that
overlap the requested half-open interval; a lone `source_offset` selects ranges
containing that byte. Unlocated items remain visible in an unfiltered query.
Other filters and empty/reversed intervals refuse instead of silently returning
unrelated items. This is review navigation, not additional code/data admission.

`query --kind field_gaps` pages the native unresolved field-access records
directly. Source coordinates, `struct_name` and `field_offset` filter the same
identities exposed by `fields`; resolved accesses and listing materialization are
excluded. `access` transports the generated operand role (`address`,
`memory_read` or `memory_write` when known); absent metadata stays absent.
`access_size` keeps the existing decoded span or nominal address-formation width.
An `address` role does not read that span, prove an array bound or admit a field.
The role is not a complete RMW effect stream, CPU bus trace or DMA observation.
The gap inventory separates address formation from physical outside-record
accesses without changing native field admission or pointer-state propagation.
The optional `source_zero_write: true` records a scalar MOVE whose
written bits are zero in the shared singleton value state under source entry
contracts. It currently requires unrelocated input and a contiguous BYTE, WORD
or LONG transfer. Ambiguous values, pointer packets, unknown partial writes,
read/modify/write and unsupported bulk transfers retain their ordinary status.
The field remains unresolved: this witness supplies neither its purpose nor
complete record initialization, runtime lifetime or alias coverage. The gap
inventory distinguishes these writes from unexplained field holes without
inventing field names or retaining scalar RAM in the pointer state.

## CLI

```sh
python -m amiga_reversing.tools.restoration --target TARGET state
python -m amiga_reversing.tools.restoration --target TARGET query \
  --kind symbols --query descriptor --limit 20 --expected-revision REVISION
python -m amiga_reversing.tools.restoration --target TARGET query \
  --kind references --symbol SYMBOL --limit 20 --expected-revision REVISION
python -m amiga_reversing.tools.restoration --target TARGET inspect \
  --section-index 0 --source-offset 0x6676 --expected-revision REVISION
python -m amiga_reversing.tools.restoration --target TARGET query \
  --kind functions --section-index 0 --source-offset 0x6676 \
  --relation unresolved_transfers --expected-revision REVISION
python -m amiga_reversing.tools.restoration --target TARGET query \
  --kind typed_pointers --struct-name TYPE --exceptions-only --limit 20 --expected-revision REVISION
```

Poll `state` until `ready` before querying. Stop if its job reports `failed` and
inspect the retained error: status reads do not retry a failed build for the
same revision. A changed revision or an explicit listing-build request can
start a new build. Responses include `revision`,
`subject_revision`, explicit scope and unknowns. Pages contain `items`, `total`
and `next_cursor`; send that cursor with the same query and revision to continue.
The server rejects stale cursors rather than joining different snapshots.

`typed_pointers` selects canonical bound fields with explicit pointer semantics.
Use `struct_name` and/or `section_index`, with optional `source_offset` (inclusive)
and `end_offset` (exclusive), to inspect a source family. Interval bounds require
the section and select **field starts**; returned fields retain their complete
native extent even if an upper bound cuts through one. Selection happens before
native row lookup, so unselected families do not inflate work or counts. Cursors
bind the complete filter set and refuse reuse with another interval.
Its total and outcome/reason
counts cover the entire selected population, while field details are paged.
With `exceptions_only: true`, `total` counts unresolved/invalid fields and
`population_total` retains the full denominator. The UI's **Pointer exceptions**
button uses this same operation; resolved and null fields need no individual action.
The native render plan owns each resolution; the report does not infer pointers
from names, comments, or numeric values. Source boundaries, missing mappings,
conflicts and missing native results remain explicit. For a standalone summary:

```sh
python -m amiga_reversing.tools.typed_pointer_report --target TARGET --summary
```

Instruction query records also expose native `operand_facts` (EA shape, base,
displacement, index, generated width and operand role), `app_slot_refs`, typed and
unresolved typed accesses, address observations and platform address uses. These
are structured analysis evidence, not parsed instruction text or runtime events.
App attribution can use the analyzer's A6 fallback; it does not establish an
all-path base value. Analysis and listing `app_slot_refs` expose `base_evidence`:
`register_state` (tracked state, including declared inputs), `use_site_binding`
(an explicit operand contract), `library_extension` (the existing library-private
slot convention), `a6_fallback`, `declared_layout_a6_fallback`, or `unspecified`.
The two fallbacks are assumptions, not proved effective addresses. A declared
app region can disambiguate an unknown A6's numeric custom-register offset only
when it covers the decoded data width (or one byte for an address-only use);
this is not a complete bulk/sparse footprint proof. Unrelated registers/layouts, partial
extents and known hardware bases do not gain app references via this fallback. Such a fallback
does not create the `base_evidence_id` needed for automatic binding admission.
A named operand in a different layout also need not be an app access.
Hardware families retain their offset set and input-contract
flag with no invented concrete address. MOVEM widths are per element; the
`bulk_transfer` flag prevents treating them as a complete footprint. Form roles
alone do not independently enumerate every read side of read-modify-write uses.
Consumers requiring a complete inventory must refuse truncated previews and join
only pages from one revision. Operand evidence also exposes native direct
registers, expanded register lists, immediate values and normalized EA updates.
The exact-one-instruction native evidence entry point reuses this serializer for
retained identity-checked bytes; it supplies no platform attribution or callee,
exception-frame, register-flow or gameplay proof by itself.

Canonical app `struct_instance` declarations also supply the pointee type when
`LEA` forms the exact object's address. Rendering and typed propagation share
one read-only inline-region projection; this does not insert an inline object
into the pointer-cell cache or type its first stored LONG as a pointer. Existing
register and stack value transfers retain the type. Conflicting views, foreign
bases, incomplete extents and interior/one-past address formation do not acquire
that object type; larger backing alone does not imply an array. Existing app-base
assumption provenance and library-extension rules are unchanged. This projection
currently covers the default app layout, not arbitrary phase selection. Direct
`PEA` address construction still lacks the corresponding typed value transfer;
`LEA` followed by the existing LONG stack transfer is covered instead.

`base_candidates` complements declared app/typed accesses with **non-admitting
leads** from fixed-displacement or plain-indirect A6 operands, only when canonical
regions register the default app namespace. It reads accepted instructions and
existing native evidence; it does not infer slot meanings, effective addresses,
new ownership or executable code. Reported typed/platform/hardware contexts and
existing derived/ranged app references retain their own catalogues. Indexed and
updating EAs are outside this query's scope. It does not replay register flow:
an absolute base absent from the frozen catalogue can still appear as an
unproven fallback candidate. Candidate coverage is not all-path attribution.

Each row retains source coordinates, operand identity, signed displacement,
access role, full contiguous instruction footprint when supported, existing
symbol/base evidence and coverage (`undeclared`, `partially_declared` or
`unknown_footprint`). Coverage uses the union of declared storage extents; it does
not infer shared owners. Address-only formation may name one-past without
claiming storage. MOVEM uses its complete register span; unsupported striped
footprints remain unknown. A write role can also read its destination.
`admitting:false` applies even when a base has tracked evidence. Missing or
conflicting context is not repaired by the configured fallback hint.

The normal coordinate, `field_offset` (displacement) and namespace `symbol`
filters apply. Text filters match coverage or the existing symbol, not rendered
assembly. Pages count operand candidates, not instructions. Temporary sorted
region/evidence indices take O(R + E) memory and O(R log R + E log E + N log E)
work for R regions, E evidence rows and N instruction operands (plus duplicate
operand evidence); no full analysis/navigation JSON or rerender is requested.
Use the candidates to investigate producers/consumers before revision-checked
canonical promotion. No generated inventory file is required.

`query` text is a case-sensitive literal substring of symbol names for `symbols`
and generated instruction text for `instructions`; it does not normalize numeric
values or search instruction annotations. Function queries match names and retained aliases without
case sensitivity. Nonempty text queries for `references`, `fields`, `edges` and
`gaps` are refused. Use their supported symbol, field or coordinate filters.

`inspect --row-kind label` selects the label catalog at an address. Function
relations include `callers`, `callees`, `ranges`, `owned_blocks`,
`unresolved_transfers`, `entry_evidence` and `name_evidence`. Ownership is a
conservative candidate, not proof of a complete function boundary.

Function names include source-bound label declarations from the frozen native
render plan, so accepted late renames agree with the source export. The native
`name_is_generated` flag keeps generated display aliases from replacing an
existing descriptive name. Equates and mismatched source identities cannot name
a function, and labels cannot create candidate entries. Original aliases and
both kinds of name evidence remain inspectable. This does not strengthen CFG
ownership, reachability or function-boundary claims.

Native CFG queries include accepted traced destinations for indirect transfers,
using each code-start fact's source section and instruction offset. A resolved
destination edge identifies a known candidate; it does not close the target set.
The unresolved edge remains alongside candidates because discovery does not
establish completeness across mutable stores or all callers. Table addresses,
cross-section aliases and unaccepted instruction starts are not destinations.

A source-only code root can expose direct absolute `jsr`/`jmp` edges without
establishing a runtime phase. The native binder requires a policy view covering
both caller and destination and agreement across all active address views.
Rejected (`conflicting_discovered_copy`) candidates remain diagnostics and do
not veto that identity. Accepted copy aliases still do. Admission also requires
a bounded, exact-decodable instruction prefix free of structured-data ownership,
instruction interiors and overlap. Discovery starts with unknown register state;
source identity does not establish execution or a callback ABI.

`source_inventory` additionally emits `control_reference_audit`: native
source-bound `branch_target` operands from accepted code, deduplicated by source
operand and destination identity. Its `accepted_code` and
`non_code_destination_requires_review` counts expose referenced destinations
still rendered outside accepted code. An indirect operand's symbolic base is
reported separately as `expression_base_not_a_destination`; it cannot seed code
merely by appearing in an operand. Comment-only and unaccepted-source rows are
excluded. `indirect_sites` and `indirect_site_status_counts` retain the separate
native dynamic-transfer inventory, including unresolved sites.
`recovered_target_references` checks the accepted-code ownership of destinations
already linked to those indirect sites by native code-origin facts; it does not
invent missing candidates. Cross-section
code ownership uses the destination section. Symbol
spellings are never parsed into addresses. This is a coverage audit of native
bindings, not a claim that unbound numeric or dynamic transfers are closed.

The source-only prefix proof ends at a validated direct call/branch as well as
a non-fallthrough transfer or existing code. Calls and conditional branches end
a basic block even though they have a fallthrough successor; scanning the whole
function to find a return incorrectly exhausted the 64-instruction prefix budget
for valid long routines. Encoding, target, structured-ownership and overlap
guards run before accepting that block boundary.

Folded indexed pointer dispatch is also recognized from accepted decoded IR:
a PC-relative table base, two WORD register doublings, a WORD addition into the
base, a LONG pointer load and an indirect call/jump. The first forward handler
pointer supplies a finite initial prefix boundary; all entries up to the nearest
forward handler must be aligned, map uniquely, stay outside the prefix and
validate as exact instructions without structured-data ownership. The whole
prefix is validated before any new handler origins are queued. Null/invalid
entries, unknown bounds, unsupported scaling or clobbers refuse this path.
The prefix is limited to 128 entries; tables whose first handler lies before the
table need different bounds evidence. Register names and call-site/handler order
are immaterial; source offsets and encoded runtime pointers stay separate.

These sites have status `initial_pointer_candidates` (10),
`target_set_scope: initial_image_pointer_prefix`,
`runtime_target_set_closed: false` and code-origin kind
`initial_pointer_control_target` (23). Counts and extents describe the validated
initial prefix, not the complete physical object or a proof of selector bounds,
future stores, execution or ABI. Handler discovery starts with unknown registers.

Native orphan reporting independently scans word-aligned return instructions
using generated decode/flow metadata and exact re-encoding. Previously reported
terminal positions and accepted code bytes are excluded. New `return_probe`
(reason 3, context `terminal_probe`, confidence 10) records identify a terminal
position only; they do not identify a function entry or extent and never enqueue
code. Data-owned probes are suppressed, unowned probes remain unresolved. The
review scorer retains report-only navigation/data-review actions unless separate
durable inbound evidence exists. A return-shaped word inside data cannot become
code merely by increasing a syntactic confidence score.

Callback-store discovery now matches `(source section, complete LONG storage
slot)` rather than `(address register name, displacement)`. Proven aliases in
different registers and equivalent base/addend expressions can match; unknown
owners or different objects cannot. Numeric runtime addresses require agreement
across active mappings, and normalized handler offsets are never translated a
second time. The current scope is in-image storage and same-section handlers.
A single valid stored handler is sufficient to contribute a candidate.

Both store-value and load-owner slices are bounded to 48 accepted sequential
instructions. They stop at known entry/join boundaries, calls, branches and
other transfers. A callback load may precede the call through harmless
instructions, but an intervening overwrite of its control register refuses the
link. Unsupported forms remain unresolved. Storage-linked sites have status
`callback_storage_candidates` (9), `target_set_scope: accepted_code_stores` and
`runtime_target_set_closed: false`; they are not jump-table proofs. Candidate
handlers start with unknown registers. Store order, future writes, all aliases,
execution and callee ABI require separate proofs, not a register-name match.

The receiver collector also transports an already discovered callback candidate
across two adjacent LONG copies when its four bytes straddle their boundary.
The supported pair has one stable signed WORD data-register index, a uniquely
resolved in-image source base and a concrete destination, with contiguous source
and destination spans. Both eight-byte access spans must fit the section.
A bounded, uniquely entered sequence of LONG moves connects the copies; calls,
branches, source-base/index changes, EA updates, unknown writes and writes to the unread source or
already written destination half refuse the relation. Exchange writes to a
source half already read are allowed. A known selector must agree; an unknown
selector remains unknown, so candidate transport does not prove a bound,
reachability, record ownership, the pointer's current value or a closed target
set. Each candidate retains one complete source value, never a Cartesian product
of independently discovered halves. The second copy is a completion anchor,
not an asserted full-pointer store. The existing decode/re-encode, ownership,
code-target admission and unknown-input policies remain in force. This does not
model register-carried fragments, two indexed destinations, intervening calls,
or callback memory preservation.

Native discovery recognizes bounded sentinel-terminated record walkers whose
handler LONG is loaded immediately before an indirect call/jump. It derives the
record base, fixed positive stride or header-WORD stride, handler displacement
or header-WORD field offset, mismatch edge and zero-WORD terminator from decoded
IR. No target-specific names, addresses, opcodes or manual table classifications
are required. Each complete valid initial-image record contributes an
`initial_record_control_target` code-origin fact (kind 22), in source coordinates
with the original runtime pointer retained. Runtime views must map a pointer
unambiguously; an unmapped runtime integer cannot fall back to a file offset.

Recovered sites use status `initial_record_candidates` (8),
`target_set_scope: initial_image_records`, `runtime_target_set_closed: false` and
`record_stride_kind: constant|header_word`. Physical `table_entry_count` includes
duplicate handlers; `target_count` counts distinct handlers. Variable stride has
`table_entry_size: null`; `table_size` excludes the terminator. These are initial
handler candidates, not a closed jump table or evidence of observed execution.
The source inventory includes their possible synchronous edges; constant-register
platform projection still enters these handlers with unknown state.

The current recognizer requires a PC-relative base, accepted contiguous prefix
of at most 64 instructions, WORD record headers/indexes, positive even 16-bit
strides, LONG nonzero handlers, and an in-image sentinel within 128 records.
Opaque calls, base/index/stride clobbers, unsupported indexing, ambiguous runtime
views, code-overlapping records, mid-instruction or invalid handlers and missing
terminators prevent admission. Recognized invalid tables report
`rejected_record_layout`, `rejected_record_target` or `rejected_scan_limit`;
no partial collection is promoted. Other shapes remain unresolved. Writable
record ownership/lifetimes, all incoming aliases, future callback stores and
caller index domains need separate data-flow proofs; this bounded recognizer
does not infer them from plausible initial pointers or physical extents.

Discovery also recognizes an inline resume producer: an address register holds
the source instruction immediately after an unconditional transfer to shared
code. Its continuation provenance travels through the bounded work queue,
including previously accepted code and indirect table destinations. At most
eight distinct states are retained per instruction. Register overwrites and
opaque calls discard the affected provenance; an opaque call return clears all
register/cache values in this extended trace. Ordinary discovery retains its
existing short replay. Multiple traced producer destinations are reported as
`per_caller`, rather than as a jump-table proof. These are known paths, not an
exhaustive caller, lifetime, or callback-effects contract.

For mutation parameters use `--request request.json` (or `--request -` for stdin).
`target.code.register_seed.add` and the row's `semantic.register.struct_ptr`
accept optional `array_length` (1..65535 records). It is a bounded typed-prefix
contract, not allocation ownership or proof that a dynamic index stays inside
it. The count and source section survive normal MAL replay/undo and native
import; fixed record members can resolve while indexed and out-of-prefix
accesses remain explicit. Omit the count to retain the existing type contract
and any independently inferred array bounds. Only struct pointers accept it;
omitted counts retain legacy metadata serialization.
RSSET region renaming requires an explicit `size` from the current declaration.
An omitted extent can otherwise become four bytes and cover neighboring fields.
Existing add/edit defaults and historical records remain supported.

`target.data_block.layout.rename` takes an active manual `layout_id` and `name`.
It reuses the existing sparse layout-edit action, preserving the ID, range,
role, elements, type bindings and interpreted references. Unknown or removed
IDs are refused before append. A committed metadata owner is loaded into the
normal edit overlay with its existing elements and bindings; unrelated owners
stay unchanged. This requires a stable layout ID, not an inferred source range.
Labels derived from the owner follow its name; unrelated explicit source labels
still use inspected `label.rename` actions.

On a scoped member, an inspected global source label at the exact named layout
root also carries that layout's durable ID into `label.rename`. Replay retains
the root name when projecting typed fields, preserving field names, interior
aliases, bindings and provenance. A missing or mismatched owner is rejected.
Historical labels without this explicit identity keep their saved projection;
reinspect and rename normally to adopt the checked owner contract. Runtime and
local identities do not silently become layout-root edits.

`target.data_block.layout.resize` changes only an active raw section-0 owner's
exclusive `source_end`. Supply `layout_id`, inspected `expected_source_end` and
new `source_end`, as well as the service revision. Start, identity, role, fields,
bindings and interpreted references remain unchanged. It refuses empty/out-of-file
ranges, stale endpoints, excluded fields/references, overlaps and runtime views.
Other source formats are explicitly unsupported; no section bounds are inferred.
Undo/redo and review use the normal append-only histories. This operation corrects
a proved source ownership boundary; it does not establish allocation or lifetime.
Partial projected fields retain pointer domains, owner spans and evidence links.
An explicit change from pointer to scalar clears the previous pointer contract.

Known compatibility limit: legacy MAL source-style numeric strings are not fully
normalized by resize and can be refused (or raise `TypeError` for a string start).
Canonical integer entries, including Pandora, are unaffected. Numeric-string
normalization remains a bounded follow-up; other edit guards are unchanged.

`target.data_block.layout.describe` takes an active manual `layout_id` and a
nonempty `role`. It uses the same sparse edit/history path as layout rename,
preserving name, extent, unit, elements, type bindings and reference identities.
Use it to refine a resource's discovered uses without replacing its owner or
rewriting history. Unknown identities and stale revisions refuse the edit.

Current native boundary: an untyped layout element copies its owner role into
the seeded-entity subtype field, whose parser accepts at most 63 bytes. Use a
short role category and retain longer explanations in interpretation evidence
or source comments. A longer role can be accepted on an empty owner but will
fail native preflight when its first element is added; that failure appends no
action. General support for longer free-form roles remains open.

A row `label.rename` explicitly supersedes its predecessor name at the same
section/address within its address domain, including an older manual label
with a different ID. The renamed declaration takes precedence; unrelated
same-address aliases remain available. Repeated row renames retain their name
chain through replay and undo/redo. Original metadata and action history are
preserved. This avoids an accepted rename silently rendering the older name.

`target.data_block.elements.rename` accepts 1..1000 explicit `{layout_id,
offset, name}` selectors. It changes only names of active manual elements,
preserving their widths, types, binding IDs, binding provenance and reference
owners. Duplicate identities, unknown elements and non-name edits refuse the
whole append. Normal undo/redo applies to the single bulk action. This is useful
for propagating a reviewed owner identity without recreating every typed element.

`target.data_block.element.interpret_ref` accepts `base_displacement_range` for
a packed range of 1..65535 WORDs or LONGs within one existing element. Here
`width` is the entire byte span and `entry_width` is 2 or 4 bytes; omitted
`entry_width` retains the historical WORD default. Explicit `signed`, positive
uint32 `scale`, and `base_locator` define `target = base + decoded_cell * scale`
in the same source section. `source_value` and `target_offset` pin the first
cell and its target. The native reader decodes every remaining cell from the
identity-bound binary,
checks every target before admission, and publishes each raw value, signedness,
scale, source position and precise base/target coordinates. A declaration uses
one policy slot; it does not expand the scalar-reference policy capacity.

Ranges require matching-width scalar/array storage or complete declared scalar
WORD/LONG leaves of a resolved type; padding, mixed-width fields and overlapping reference
owners refuse admission. Existing fields, type bindings and resource owners
remain intact. Native queries expose both expression roles and honor the usual
xref mode. Symbolic rendering uses bounded source owners with explicit addends,
so interior references do not manufacture resource boundaries. A scaled form
uses an exact same-section label difference divided by a literal stride; the
native assembler rejects relocatable, cross-section and inexact label divisions.
When base and target share one owner without an independently named record, an
index retains its original numeric cell instead of emitting a cancelling
`owner-owner` expression; both coordinates and the scale remain available in
native references.
Missing compatible owners, address mappings or arithmetic capacity retain numeric
output. This is a source-encoding contract, not a pointer lifetime, allocation,
DMA extent or runtime reachability claim. The existing `base_displacement`
scalar form remains restricted to a signed, unscaled WORD.

Canonical RSSET declarations remain in the source even when inferred fields at
the same base/origin conflict. Each authored layout keeps its name and extent;
normal declaration deduplication still applies. This does not select a phase
view, permit cross-layout ownership or turn an ambiguous access into a named
reference. Conflicts continue to affect attribution and diagnostics separately.

RSSET aggregate extents support 1..32767 bytes through the catalog, metadata
projection and native policy; absolute-storage slots retain their separate limit.
The file is an object of operation parameters, without `operation`. For example:

```json
{
  "expected_revision": "REVISION_FROM_INSPECTION",
  "command_id": "comment.edit",
  "context": {"kind": "row", "locator": "USE_THE_ACTUAL_CATALOG_CONTEXT"},
  "parameters": {"text": "Concrete evidence-backed interpretation."},
  "evidence": {
    "question": "Which behavior does this source implement?",
    "reason": "Describe the inspected facts and the remaining uncertainty.",
    "source_evidence_status": "hypothesis",
    "source_evidence_refs": ["s0:00006676:instruction"]
  }
}
```

The context above is schematic: use the current native locator and element ID
when applicable, plus a command discovered in the catalog. Do not invent locators
or arbitrary manual payload kinds. Supported evidence status is `hypothesis` or `analysis_proven`.

Native policy storage permits 32,768 structured-data items and 32,768 named
labels, allocated on demand. Overflow is refused before history append; the
bounded counts still fit the existing 16-bit native counters.

A custom structure bound to an explicit `kind: array` retains that array kind.
Packed arrays of uniform scalar BYTE/WORD/LONG fields project as one typed
native range, retaining the shared field schema and canonical count/stride.
Native static-data analysis derives record indices and interior field cursors
from the range; source rendering keeps ordinary references and authored
interior labels through the existing range planner. Logical fields do not each
consume a policy label or item. This path supports 1..65,535 records, exact
record strides, complete field coverage and default/hex scalar presentation.
Embedded custom records also qualify when every declared record has its exact
declared size and the complete recursive layout has one scalar width. This
retains composition (for example, a cell containing rows) without expanding
all logical fields or inferring an array from an oversized embedded field.
For multiple records the public declaration shows `ARRAY type[count]` once;
collecting its data into an asset does not repeat its owner name as a comment
for every row.

Typed pointer-table entries into a bounded source owner render as the owner's
name plus an offset. Their canonical reference targets remain the actual source
locations. This avoids introducing automatic interior labels that split bitmap
assets; explicit interior labels retain their authored source boundary. Pointer
expressions still have to reproduce the stored numeric value exactly.

Explicit `kind: struct` presentations remain expanded. Mixed widths, pointers,
unknown/cyclic or size-mismatched embedded records, gaps/strided padding,
value-specific representations and authored
expressions depending on generated field aliases also keep the existing leaf
projection. Expanded leaves still count against the native capacities. This
preserves field-specific rendering rather than dropping its semantics to make
an array fit.

An absolute operand explicitly bound to a runtime-domain EQU does not inherit
a source-image structure merely because its numeric address overlaps an image
load view. The runtime namespace and a mapped source identity remain distinct;
ordinary value constants and accepted source identities retain their existing
analysis paths.

Disk-set member `inspect` accepts `row_kind: "data"` and an exclusive
`end_offset` to inspect a bounded data span (at most 65,536 bytes and 1,000 native
rows). The selected bytes must all have native data coverage. A display row may
group several fields: `source_span` records the selected interval separately
from the unchanged native `locators` and their evidence keys. CLI `--end-offset`
and MCP `restoration_inspect(end_offset=...)` expose the same selection.

The scoped catalog supports `range.data_block.layout.create`,
`range.data_block.element.set`, `row.data_block.element.set` and
`row.data_block.element.interpret_ref`. `row.data_block.layout.describe` edits
or clears the inspected layout's optional caption without removing its elements
or references. Scalar edits require an existing,
unambiguous owner layout and exactly the inspected byte/word/long span.
Absolute references require the selected original bytes to resolve uniquely to
the specified source offset in the same analysis owner. An unscaled signed WORD
`base_displacement` may bind two source points in that same runtime-absolute
analysis owner: the stored bits must encode the exact source delta, and both
endpoints must map uniquely at their declared runtime addresses. This uses the
existing base-relative reference model and preserves WORD width. Runtime-only,
ambiguous, cross-owner, scaled and range displacement interpretations remain
unsupported by this scoped path; they are not inferred from numeric resemblance.
Layout and scalar actions retain the existing Manual Action representations and
validators.

`range.data_block.records.declare` binds a bounded fixed-stride record array
inside one existing member-owned layout. Supply `record_type`, `record_size`,
`record_count`, `record_stride`, and explicit `fields` (`name`, `type`, `offset`,
`size`). The contract accepts flat BYTE/UBYTE, WORD/UWORD and LONG/ULONG
scalar fields. BYTE/UBYTE fields may also describe a fixed, positive byte span:
their `size` is the byte count, using the existing custom-field representation.
Such a span can start at an odd byte offset and has no implied string encoding,
terminator, immutability or pointer interpretation. WORD/LONG array fields are
not inferred from larger sizes. Overlap and complete owner containment are still
checked; alignment follows the primitive unit, so records with WORD/LONG fields
still require even coordinates and stride. Four-byte LONG/ULONG/APTR address fields additionally require
`value_kind: target_pointer` and an explicit `pointer_address_domain`:
`mapped_source`, or `runtime_only` with a `pointer_symbol_group`. These reuse
the existing ABS32 mapping rules; null, unmapped and ambiguous values remain
literal. An address field does not declare a pointee, immutability, a closed
target set or a code entry. Runtime writes retain the existing native write
barriers; typing storage does not turn its initial bytes into constants.

The stride must equal the record size and count × stride must equal the
entire inspected span. Unknown gaps remain raw bytes. Nested, inherited,
struct-pointer and padded-stride records require their existing richer paths;
they are not inferred here. Multibyte fields require even coordinates.

The declaration reuses the existing shared custom type and bound ARRAY rendering
path. One journal action owns the type declaration and binding together, so
review, replay and undo retain their relationship. Identical existing types keep
their provenance; conflicting types and overlapping element contracts fail.
The bound shape is checked again on replay. Member identity, revision, ownership,
source evidence and native admission checks still apply, including through a
shared member view. This is declaration-driven rendering, not automatic record
inference or code-entry admission.

An already-bound array can explicitly add proved fields in its unknown gaps
with `extend_fields: true` on the same operation. Supply the complete requested
shape, including every unchanged old field. This is a distinct
`extend_manual_record_array` journal transition, not a relaxation of ordinary
declaration conflicts. The type name/size, array identity/count/stride/extent,
old field names/types/offsets/address domains and original binding provenance
must remain identical. Normal alignment, non-overlap, member ownership,
revision, freshly authenticated input and native/assembly checks still apply.
No-op, replacement, resizing or reinterpretation requests fail atomically.

The operation currently requires one exclusive array binding for the custom
type: a single selection cannot revise another binding's exact witness. It
preserves the original binding and creator, records the prior semantic binding,
full prior custom type and added fields, and revalidates them during replay.
Repeated extensions form an ordered provenance chain; review/undo/redo use the
normal journal path. Undoing an earlier extension while a later one depends on
it is refused. Optional `field_presentation: true` retains its existing meaning.
Adding a pointer field still needs the explicit ordinary address contract and
never admits code or infers pointee/value closure. Member-mode verification
remains member-only; an extension receipt cannot certify media placements.

A complete unbound packed primitive ARRAY can also be regrouped by this command
when every record field preserves exactly one existing BYTE, WORD or LONG leaf
and the fields densely cover each record. This requires the identical full
extent; partial selections, gaps, wider/narrower leaves and previously typed
arrays are not refinements. An intact LONG grid may additionally acquire
explicit four-byte LONG/ULONG/APTR `target_pointer` fields in the `mapped_source`
domain. Scalar LONG columns stay scalar; all fields must still densely preserve
one original four-byte cell each. The prior ARRAY and annotations remain in the
same refinement provenance. Runtime-only domains, missing domains, separate
pointer-table contracts and conflicting prior references remain rejected. This
neutral source-address interpretation can name already recognized code or data,
but neither admits code at an unrecognized target nor closes writable callback
values. At uniquely mapped bytes without an existing source owner, an explicit
mapped address field can request a source anchor through the shared render-plan
declaration path. The existing instruction-byte, relocation-payload and
named/typed-owner checks still apply. The anchor gives no allocation, pointee
type or code entry. It is not the separate data-target-only pointer-table declaration.
Explicit display representations
also remain rejected because a structure emits its own fields. Existing
whole-array names survive. The exact inspected element is retained under
`provenance.primitive_array_refinement`, and replay checks its semantic grid
against the actual prior journal state. Original citations and history remain
available, and undo restores the primitive array. This is an explicit evidenced
record declaration, not inference from plausible values or a general overlap
override.

The native render walk preserves complete uninterpreted WORD/LONG storage
cells before and after a narrower primary owner. It emits presentation fragments
of the retained fact, rechecking primary ownership, alignment, code, relocation,
anchor, string and label boundaries per cell. An incomplete cell remains raw;
an interior label does not swallow later complete cells. No source fact, owned
extent, journal or receiver type is rewritten. Comments stay at their original
start and existing labels remain independently addressable. Pointer/table
contracts, explicit value types, constants, domains, consumers, interpreted
references and authored owner spans keep their existing paths; this is not a
general overlap override or inference of a scalar value from storage width.

The data-role catalog also exposes `range.seed.data.opaque_data`. Scoped Restore
accepts this only for an inspected, bounded native data span, with byte seeds
that exactly partition that selection and do not overlap a typed layout. It
records an explicit classification, not a guess from the byte values. Under the
existing binary-assets output policy, an independently evidenced opaque prefix
can therefore retain its INCBIN ownership beside typed fields. The existing
native asset checks still decide whether a span is eligible for extraction.

An interpreted runtime LONG reference with an explicit source locator can render
as a source label without an authored name. The native render plan requires a
unique materialized mapping in both directions, agreement with the stored bytes
and emitted source address, and a target outside instruction or relocation
interiors. It then creates the required point declaration through the ordinary
source plan and records the reference. Shared targets reuse the same anchor;
interior data points retain their exact coordinates. This does not infer a data
owner, type, code entry or semantic name. Unmapped or ambiguous views and
different source placements retain their runtime expression. Redundant generated
EQU declarations disappear only when no selected expression still uses them.

Disk-set `regenerate` refreshes all source-bearing analysis members using their
existing metadata and journals. Select a member and supply `expected_revision`
and private `media_paths`, as for an edit; no dummy annotation is necessary.
The transaction verifies journal continuity, exact native/vasm member builds and
complete media-placement coverage before publishing the new source package.
It preserves annotation and journal bytes. CLI `regenerate` and MCP
`restoration_regenerate` expose the same owner operation; sealed members retain
their existing source package.

Scoped data ranges also expose `range.seed.data.string`, using the existing
Manual Seed representation. It requires the exact inspected span, printable
ASCII followed by one final NUL, no embedded NUL, and no overlap with a typed
layout. It cannot include accepted code or cross a member boundary. This allows
a string body after a separately typed header to retain readable assembly;
seeding a string does not interpret embedded script operators as literal output.
Interior label rows may partition the catalog into several seeds. The command
requires those source intervals to exactly cover the one inspected string,
then retains the text fragments and point declarations under the common span
evidence. The final NUL belongs to the complete selected string, not every
presentation fragment. Other encodings, unterminated selections and typed-field
replacement are outside this narrow command. Existing revision, journal, build and media gates apply.

In the native presentation, an authored ASCII span also takes precedence over
overlapping weak imported opaque BYTE classifications. Only its exact extent is
subtracted from those provisional footprints; uncovered bytes and authoritative
metadata remain unchanged. Named, commented, validated, typed or evidence-owned
facts are not eligible for that subtraction. Explicit interior source labels
and comments split the rendered text without inventing extra NUL bytes, and
undo/redo restores the corresponding projection. Imported string guesses alone
do not acquire authored precedence.

Disk-set members support the same `interpret_batch` operation for these scoped
catalog actions, plus `comment.edit` and `label.rename`. Put `member_id`, `media_paths`
and `expected_revision` on the outer request only; entries cannot override them.
All entries are checked against one fresh member analysis under the owner lock,
then appended and regenerated together. The existing transaction requires exact
member builds and complete media-placement coverage before publishing state.

Use `interpret_batch` for a nonempty connected set of interpretations from the same
inspected revision:

```sh
python -m amiga_reversing.tools.restoration --target TARGET interpret_batch --request batch.json
```

Interpretation and review batches have no fixed action-count ceiling. They are
prepared and published atomically as one request, subject to available memory
and the existing per-action validation and transport constraints. A large batch
does not bypass evidence, scope, revision or exact-rebuild requirements.

`batch.json` has one top-level `expected_revision` and an `entries` array. Each
entry contains `command_id`, the actual catalog `context`, `parameters` and
`evidence`, using the same shape as the singleton example above. Entries must
omit `operation` and `expected_revision`. All evidence references and command
contexts are checked against the same native artifact before any write. Identical
contexts reuse their resolved rows and catalog only within that preparation; each
command and its parameters are still validated independently. Catalog availability
uses the already validated context rather than resolving it a second time.
Displacement-use witnesses share one native scan within that locked preparation,
keyed by project/projection and artifact identity. This temporary index is discarded
before append, including failed preparations; it is never reused by another request.
The Manual Action Log validates the complete batch and appends it atomically; an
invalid final entry or stale revision leaves both histories unchanged. The
service applies the actions and invalidates the projection once, then returns
`actions`, per-entry `commands`, and the resulting revision. Inspect and verify
that resulting revision before review. Batches do not observe earlier entries
as fresh catalog state, so dependent commands require a new inspection.

For an already-discovered element command, the minimal context is
`{ "kind": "element", "locator": NATIVE_LOCATOR, "element_id": NATIVE_ELEMENT_ID }`.
The batch endpoint resolves that current native element and checks its catalog
before append. A separate client catalog read per operand is redundant when the
command contract is unchanged; preserve native identities and the inspected
revision rather than synthesizing operand values or silently refreshing state.

`target.function_summary.add` also accepts the canonical optional `results`,
`effects` and `note` fields. Explicit register effects must partition all sixteen
general registers; omitted effects remain unknown. The command validates the
complete summary before appending it. `inputs: []` is valid for an effect-only
leaf with no typed pointer arguments; an identity result or input-relative effect
still requires an existing input index. Empty and malformed input arrays remain
distinct. Native metadata reading accepts compact
and indented JSON for these arrays without changing the contract or ABI.

Native callee-effect inference includes concrete entries already accepted as
resolved indirect **call** targets. Each gets the same entry-owned summary and
ordinary body/SCC proof as a direct-call entry, with a reverse use at the original
call site. This is an effect audit of existing accepted code: it does not admit
new targets, follow address-looking data, treat an indirect jump as a call,
intersect a partial target set into a callable summary, or remove the site's
unresolved edge. Authored entry summaries retain precedence. Individual entry
summaries use the existing `direct` callable kind (a concrete entry rather than
a table contract); that kind does not assert that every incoming call has a
directly encoded destination.

The ordinary caller-continuation proof requires generated `PC_ONLY` return
restoration with no explicit stack-adjust operand. CCR/exception-frame and
stack-adjust returns remain unsupported for this contract; their code stays
accepted where it was already accepted. Unknown nested calls and unknown write
subjects retain their existing conservative effects. A per-target summary is
not a proof that a writable dispatch exhausts its targets, preserves a specific
caller buffer, or returns in an actual run.

Bounded native callee inference may also publish a generated `hardware_base`
register result with a stable `hardware_base_id`. The proof starts without
caller hardware values, follows original register transfers, and requires the
same full address on every reached normal return. Such a result establishes a
fixed return value; it does not assert that the entry register is preserved.
Partial writes, unresolved calls, conflicting returns and proof limits retain
unknown state. This generated result is not a new target-metadata result kind;
reviewer-authored results remain restricted to `identity_input`. Hardware value
domains consume validated native address uses, including call/CFG proofs,
instead of requiring a second linear lifetime proof. Existing manual operand
representations take precedence over newly inferred value-domain expressions.
An already symbolized decoded immediate also exposes `representation.hex`,
`representation.binary` and `representation.character`. These change presentation,
not reference admission. The native literal/width/operand identity is retained;
an explicit numeric choice outranks automatic address or SDK names. Relocation-
bearing instructions conservatively refuse numeric replacement.

For a scoped disk member, `inspect` accepts the native instruction `element_id`
and returns a revision-bound element context for those three commands only.
Apply reselects that exact element in the authenticated owner's native artifact;
the instruction extent, member containment, source bytes, revision, journal and
candidate assembly checks remain mandatory. Other symbol kinds, arbitrary
representation styles and caller-supplied literal substitutions are not admitted.

`representation.hardware_offset` binds a decoded address-register displacement
to a registered SDK base's offset domain. The caller supplies `base_symbol`;
the command takes the encoded offset from the native listing element. Native
policy admission requires a known base and field, and rendering checks that
the instruction still contains that displacement. This preserves expressions
such as `aud0+ac_len(a6)` when A6 selects a channel with a runtime stride.
It asserts the literal's meaning, supplies SDK dependencies and access notes,
and creates no runtime address, register identity, or call-preservation fact.
The same SDK access notes also consume validated native hardware address uses,
so explanations survive call and CFG proofs alongside operand names. Pointer
notes inferred from a destination field yield to existing pointer-provenance
notes. Unknown calls and conflicting values remain conservative.

`target.code.hardware_indexed_input.add` declares an explicit entry precondition:
an address register equals a registered hardware base plus `stride` times the
low WORD of a data register. Its `hardware_indexed` object contains
`base_symbol`, `index_register`, `stride` and a sorted closed `index_values`
list of at most eight nonnegative members. The command also requires an entry
address, section, destination register and precondition note. Native admission
checks the registered base, register classes, set capacity and offset extent
before history is appended. Source comments say `INPUT contract`, rather than
presenting the destination as a fixed address or a recovered game struct.

The bounded hardware solver tracks low-WORD constants, moves, zero-fill WORD
left shifts and multiplies, ADDA.W, and DBF's separate backedge/exhaustion states.
Left-shift value transfer uses generated operation/direction/fill metadata, so
ASL and LSL share it without conflating their CCR effects. Known counts retain
the existing 0..15 supported range; BYTE/LONG, unknown and other shift forms
remain conservative. It unions
closed sets at joins and discards unknown or overflowing sets. Its fixed point
is independent of typed-memory propagation; an exhausted hardware proof budget
publishes no family facts. Calls, unmodelled/partial writes, memory loads and
address autoupdates invalidate the affected domain. Each member must resolve
to the same SDK register-family field before an automatic symbol/note is added.
The resulting `hardware_register_family` facts expose `relative_base_offsets`
and `proof_scope: analysis_entry_contracts`; `address` and `effective_address`
are null. `requires_indexed_input_contract` records whether such an explicit
indexed precondition supplied the bounds, including after scalar transfers and
joins. Literal offset interpretations remain valid fallbacks where these
bounds are unknown. An accepted input precondition is not proof that every
possible indirect caller or opcode supplies it.

Native policy storage accepts up to 16,384 structured data items and 16,384 named
labels after array fields expand. The merged pending interpretation is checked
against the actual binary before any Manual Action Log append; overflow refuses
the whole batch. These checked policy collections use owned heap storage and
retain their `uint16_t` count guards. The authoritative source-analysis arena
remains unbounded; exceeding its optional policy mirror does not discard facts.
When an interior boundary splits a valid typed field into raw rows, the first
fragment retains its field name and states how many of the field's bytes it
contains. Labels, relocation boundaries and bytes remain intact. Conflicted,
out-of-bounds or code-overlapping fields do not receive this fragment annotation.

Run `interpret`, inspect its new revision, then `verify`. Verification returns a
`receipt_id`; review acceptance requires that receipt for the current subject.
`review_batch` reviews a nonempty list of unique `action_ids` with one decision, reason and
current verification receipt. It validates every action and the complete
decision chain before one atomic append, including supersessions. Its bounded
response contains decision identities, one compact proof and the fresh revision.
A bounded `probe` associates its configured scenario with an explicit question
and verification receipt. “Not observed” records the tested conditions; it is
not proof of unreachability. `history` preserves decisions and shows whether
verification is current. `rollback` takes `action_id` and optional `redo: true`;
it appends through existing history rather than deleting annotations.

On the opt-in current-definition review branch, newly authored raw
`native_cpu_v1` contracts require a separate explicit conditional review:
`review_scope: "bounded_predicate"`, `action_id: "predicate:<contract_id>"`,
`decision`, `reason`, exact `expected_revision`, `evaluation_id` (a persisted
positive behaviour evaluation) and `verification_id` (exact source proof).
Evaluation never grants acceptance. `defer`/`reject` withdraw the selected fact;
changed predicates, model/code or engine identities invalidate it. Unrelated
comments do not. This is one bounded context, not all-input function semantics.

Current `probe` also accepts canonical direct-payload Copperline scenarios from
frozen raw/code-owner definitions, using the same source identity compiler and
owned runner. Disk callers select the complete canonical `member_id` and its
exact `verify_member` project/owner receipt. Linked views, data-only owners,
loaded overlays, function injection and original-media-prefix scenarios are not
qualified by this route. Runtime requires a legal local ROM and reviewed
executable. Receipts name the captured scenario, contract hash, payload proof,
source/owner revision and actual machine result. An observation may finish after
an unrelated save, but then reports `is_current: false` with its old
`frozen_revision`; it cannot certify the newer revision. Direct-payload handoff
is explicitly distinct from an original-media cold boot. Existing Pandora
CPU/DMA wrappers and their placement review are unchanged.

Scoped row edits reuse an active durable label ID when name, source section,
point offset and global scope match exactly. Catalog-specific ID spellings do
not create a second identity for that same point. Runtime aliases, local scopes,
ranges and different names or source locations are not merged. Original action
records and optional label attributes remain in history.

Member mutations must leave annotation replay unblocked before any regenerated
package is published. For a legacy snapshot blocked solely by two exact global
source-point duplicates, normal `rollback` may undo an active label-creation
action named by every blocker. It stages the undo privately and still requires
clean replay, matching input snapshot, exact builds, complete media coverage and
the current member revision before publication. Other blocked states and redo
that would recreate the conflict remain refused; this is not a general blocked
journal override.

Normal target source output is configured through the revision-bound catalog command
`target.source_output.configure` in target context, with `mode` set to `inline`
(default) or `binary_assets`, and optional `minimum_asset_size` (default 256).
The Manual Action Log owns this presentation policy; undo/redo restores it.
Normal regeneration uses the same native asset planner as ZIP export and publishes
relative companion assets, SDK dependencies, and `source-package-manifest.json`.
The native planner uses the selected source symbol for both the asset label and
filename, with a separate target-scoped section/range identity. Unnamed assets
retain provisional names; portable collision handling belongs to that same
native planner. Python validates and publishes its inventory without deriving
asset purpose or boundaries.
Native manual label facts currently accept names up to 63 bytes; widening that
input capacity is separate from preserving names already present in the render
plan.
The manifest guards owned files against edits and removes only obsolete owned
companions. Classification, meaningful tables, pointers, relocations and ambiguous
ranges remain governed by native analysis. First adoption requires the current
canonical source to match freshly rendered inline source. Explicit ZIP export
continues to select its own presentation independently.

Forward EQU expressions over source or asset labels are not supported end to end
by the current C assembler, even when vasm accepts them. For a proved address
value, a numeric named EQU avoids that forward dependency while the evidence
retains its canonical owner/offset relationship. Extending forward dependency
resolution is separate work; do not accept a slice on vasm equality alone.

For Pandora's declared `pandora_OS_hosted_ecs1m` layout, `source_export` with
`--layout pandora_OS_hosted_ecs1m --binary-assets` includes both the canonical
game source and the authored AmigaDOS allocation/startup/cleanup sources. Native
plans generate the typed runtime binding tables. The package includes its SDK
include closure and a standalone `build.py`; Python's standard library and vasm
build `bin/Pandora` and `bin/Pandora.payload` outside this repository. No manual
post-render game-source edits are involved. Four fixed OS-acquired ranges remain
explicit in its manifest/README; this is not unrestricted dynamic loading.

`--verify-package` checks the complete current package against a fresh canonical
export, builds the game and loader, and requires vasm game bytes to equal the
native assembler's expected bytes. Hosted results distinguish `build_verified`
from original-binary `exact` and from `runtime_verified` (not established by
assembly). Missing prerequisites, stale packages and mismatches do not pass.
Original byte-exact output remains a separate export without this restored
application profile. See the
[hosted source-package receipt](../runtime/observations/pandora-hosted-source-package.json)
for measured external-build and runtime-evidence identities.

Custom pointer fields can explicitly declare `pointer_address_domain` as
`mapped_source` or `runtime_only`; omission retains the existing `legacy`
behavior. `mapped_source` requires a unique eligible source mapping and an
expression whose encoded value matches the original. `runtime_only` requires
`pointer_symbol_group` and never falls back to a source mapping. The normal
EQU command can declare a runtime address symbol with `address_domain: runtime`,
`group`, and a positive `extent_bytes`. These extents describe address symbols,
not allocated memory, pointee types, DMA safety, lifetime, or phase exclusivity.
Schema edits propagate through all bound instances; evidence remains required.

Optional structure macros are an export view of the same canonical schemas.
Compact scalar arrays retain `ARRAY Type[count]` at their public source label,
including `count=1`. A singleton has no expanded field comments, so the label
annotation preserves its declared layout. Expanded structures keep their
individual field annotations.
Choose **vasm + structure macros** in Export Source, or use:

```sh
python -m amiga_reversing.tools.source_export TARGET --structure-macros -o compact.s
python -m amiga_reversing.tools.source_export TARGET --structure-macros \
  --binary-assets --verify-package -o compact.zip
```

The HTTP export, restoration client/CLI and MCP export accept the same
`structure_macros` boolean. Expanded source remains the default; export reports
eligible instance and fallback counts. See [macro capabilities and limits](structure-macro-source-export.md).

## MCP

Launch the adapter through an MCP host's stdio configuration:

```json
{
  "mcpServers": {
    "amiga-restoration": {
      "command": "/absolute/path/to/amiga-reversing/.venv/bin/python",
      "args": ["-m", "amiga_reversing.tools.restoration_mcp", "--server", "http://127.0.0.1:8123"],
      "cwd": "/absolute/path/to/amiga-reversing"
    }
  }
}
```

The project server must already run. The adapter opens no listener and only
connects to a local HTTP origin. Its domain tools mirror state, export, query,
inspect, interpret, interpret_batch, regenerate, verify, probe, review, review_batch, history and rollback. Read operations
are annotated read-only; mutations require explicit revisions. HTTP domain
refusals surface as MCP tool errors, without automatic retries.

For an already admitted current-definition project, keep this adapter running
through the analysis session. It shares the existing `RestorationClient`; do not
start a new CLI process just to poll a dispatched edit. One-off CLI use remains
supported and its benchmarks are unchanged.

`interpret` / `interpret_batch` may return `pending: true`, `saved: false` and a
`job.job_id`. Keep that exact token and `job.binding.canonical_owner`. For pure
completion use `restoration_state(project, state_scope="job", job_id=...,
member_id=...)`, omitting `member_id` for a raw project. Do not pass `media_paths`,
`expected_revision` or migration options: those belong to a current-source read.
An alias/linked view is not the stored canonical owner; wrong owner, project and
unknown/expired tokens refuse without admission or replay.

Historical scope returns `authority="dispatched_job_record_v1"` and
`current_evidence=false`, without a top-level current revision or readiness.
It reads only the server's dispatched record, even if original/tool/HEAD has
since changed or disappeared. A completed `job.result.revision` names the saved
revision, which may already precede HEAD. A failed job has
`publication.status="unreported"`: failure can happen after durable publication,
so it does not prove unchanged HEAD. Refresh current source before new evidence,
edits or any retry. Do not automatically retry an unacknowledged operation.

Default `state` (also explicit `state_scope="current"`), inspect, edit and export
retain their input/tool/revision checks. A current-state call can include
`job_id` to compare the historical result with freshly authenticated HEAD, and
`expected_revision` to refuse a stale view. Foreground browse and independent
edits may continue during propagation. Disconnecting the adapter does not cancel
the server-owned job: reconnect and query its exact token. Restarting the server
loses disposable records, not definitions; refresh HEAD after an unknown token.
Neither job record nor its result replaces independent verification/review.

Client startup, first state, foreground response and observed durable completion
remain separate costs. Completion no longer reconstructs source snapshots or
re-authenticates original/tool bytes. Current-source reads and saves still do;
keep existing CLI/source-work failures separate from pure-completion samples.
There is one state operation/client/writer, not a second authoring path.

The adapter uses the official `mcp>=2.3,<3` Python SDK, structured tool results and
stdio lifecycle: [SDK documentation](https://py.sdk.modelcontextprotocol.io/) and
[transport documentation](https://py.sdk.modelcontextprotocol.io/run/).

## Retained selection routes (review branch)

The v10 workflow contract groups the 58 unproved entries at `4ab2e0be` by
actual entry point and effect. This is a pinned audit, not a second inventory
or analysis store. Missing family evidence stays red even when an unrelated
representative scenario succeeds. Legacy tests and catalog presence are not
replacement credit; every retained row/range spelling still needs real routing.

Primitive row/range seeds (`raw`, `named`, `byte`, `word`, `long`, `scalar_table`,
`lookup_table`) validate exact current locators and applicable data subranges,
then carry the catalog's validated seed to the existing definition reducer and
native reconciler. Only the selected name is a user override; hidden kind,
role, unit or coordinate changes refuse. Existing physical owners, composite
records and intentional assets retain their guards. This is wider accepted-CFG
work, not a newly bounded semantic lane or a claim about an asset's game meaning.

The `target.source_export` UI descriptor invokes `exportSource`, which uses
`GET /api/projects/<target>/source-export`; it is not an `interpret` mutation.
The harness tests that actual current-definition endpoint against the normal
CLI's frozen source/asset tree and fresh reopen. Transport credit is restricted
to this read-only descriptor and a passing effect witness. The tested scope is
canonical vasm and packaged vasm; this does not qualify Devpac or macro variants.
No new alias to the legacy dispatcher is introduced.

## Current-definition memory-region references (review branch)

Normal `target.memory_region.add` and `target.memory_region.update` use the
shared region validator and atomic current-definition writer. Exact inverse
withdraws the declaration and its report. Raw and disk routes select the same
canonical owner; linked views share that owner, while same-address overlays do
not. Region size, address, alignment, lifetime and DMA policy are authored
assumptions, not observed RAM contents or proof of allocation/relocation safety.

`query {"kind":"memory_regions"}` reads a disposable native reference report
captured during admission or semantic reconciliation, with ordinary immutable
revision pagination. It does not construct an analyser on browse. Reports bind
the original input, backend, non-comment policy and accepted source definitions;
changed or missing bindings return `analysis_not_ready`, never an empty proof.
Unrelated comments preserve the report, but their new revision invalidates old
pagination cursors. Complete semantic-source fingerprint checks and whole-owner
native reconciliation remain visible costs; this route is not a bounded Main
performance qualification. Native reports preserve overlap, pointer-path,
stack/liveness and unresolved obligations rather than asserting global closure.

Indexed hardware contracts use the same register-input reducer, native solve
and atomic writer. The optional input recorder retains the converged native
relative-hardware domain and finite D-register words (sets, masks, bounds and
input-contract flags), separate from typed pointees. Unknown and unavailable
remain distinct. Overwrites and joins are native results, never policy echoes.
The `hardware_indexed` shorthand is exposed only at the authored entry when the
native sets match; downstream marginal sets do not prove index correlation.
Diagnostic relative packets do not feed ordinary transfer or effect identity.
These are conditional static input assumptions, not observed hardware values.

Frozen raw verification uses the normal revision-pinned export, including its
chosen asset package, rather than independently choosing inline presentation.
The receipt binds that exact tree hash. Saved output policy supplies export
defaults; explicit options remain scoped to the requested export/proof. Policy
changes and inverses use the shared writer, not another source generator.

Current disk `input_mode: "member"` uses existing canonical-owner member hash
admission, without recovering unavailable media. Linked views resolve to their
complete owner file; partial child and wrong-owner files refuse. `verify_member`
renders only that saved owner and reuses the independent native/vasm verifier;
its receipt explicitly omits media identity and placement proof. Full `verify`
and full-disk review cannot accept member-only inputs or member receipts.
Member paths remain private request inputs, not portable definitions.

## Runtime memory regions and derived artifacts

[Proposal 046](proposals/046-canonical-memory-layouts.md) describes the proposed
canonical multi-region/layout and normal-export successor, including migration
and deletion gates. Proposed first-delivery acceptance includes image, workspace
and display modelling plus an independently moved workspace or display block,
not only image rebasing. The operations below remain the implemented narrow contract;
the separate successful Pandora source-patched experiment does not extend their
admission capabilities.

`target.memory_region.add` records a stable region identity, original
address, size/alignment, CPU placement, persistent lifetime and DMA requirement
through ordinary revision-checked interpretation/history. `query` with
`kind: "memory_regions"` projects native instruction references and bounded
pointer-path obligations. Definitions do not assert relocation safety.
Region definitions now also accept optional `region_kind` (`storage`, `image`,
`workspace`, `display`) and `parent_region_id`; old records retain their original
meaning. `target.memory_region.update` replaces a definition under its existing
identity through append-only history, with normal undo/review handling.
`target.memory_layout.add` records schema version 1, `layout_id`, explicit
`chip_bytes` (512 KiB or 1 MiB) and region placements. `query` with
`kind: "memory_layouts"` uses the shared native placement resolver and paged
service in CLI/MCP/UI. Child placements inherit parent translation and expose
their original offsets; cycles, missing/out-of-range parents, unrelated overlaps,
unsupported independent child placement and illegal destinations refuse.
`placement_valid` is deliberately paired with **`export_ready: false`**: reference,
bootstrap, encoding and runtime obligations are not discharged. Selected source
previews now use the normal exporter with `layout_id` (CLI `--layout`), vasm only.
They bind the selected native placement-plan hash and explicitly report
`layout_status: source_only_unqualified`, `layout_runtime_qualified: false` and
`non_verification: true`. This does not admit a derived executable or prove its
bootstrap/reference closure. Typed runtime references and runtime ORGs use region
base/offset expressions; source coordinates and scalar constants are not rebased.
The normal package path shares one owned native artifact between inline and asset
projections rather than analysing twice. The legacy single-region
artifact builder refuses hierarchical/non-storage definitions rather than
silently losing their contracts.

Distinct region identities may overlap: the native projection reports their
exact shared interval and offsets in `overlapping_regions`, with a
`coordinated_source_placement` obligation. A single-region plan refuses with
`overlapping_source_regions`; no joint-move or phase-based split is implemented.
Persistent storage does not mean immutable contents or exclusive ownership.
`source_domain: "mapped_source"` additionally requires a unique contiguous native
materialization for the initial bytes. Plans retain PC-displacement encoding when
the new signed displacement fits; indexed and PC-relative pointer producers remain
refusals. Logical byte extent is distinct from the padded eight-byte Exec lease.

`memory_plan` takes `expected_revision`, `region_id`, integer `destination` and
`memory_class` (`chip` or `slow` for the first A500 contract). Unsupported encoding,
placement, alias, control/frame or access paths remain explicit refusals. The
first proof covers accepted 68000 references and brief addressing forms only;
unclassified bytes, synthesized pointers and future callback changes stay outside
its scope. Lack of references never proves free storage.

`memory_build` additionally requires a current exact `verification_id`. A closed
native plan writes an immutable derived payload and exact instruction rewrite
ledger/manifest under `.runtime-state/restoration/derived/`; original source and
binary identity remain unchanged. The manifest binds both whole payload hashes,
region definition, placement, analysis subject and native plan. Mapped regions
also bind exact source initialization bytes. Runtime binding
recomputes the native proof and validates every changed byte. UI placement/build
controls, CLI operations and MCP tools use these same operations. Pandora's first
keyboard move currently refuses five obligations, so no relocated target artifact
has been built or executed.

Pointer references also expose `frame_prefix`: canonical entry, bounded relative
SP effects, path/state counts and an explicit `absolute_sp: null`. Balanced native
save/restore and direct-call prefixes can support a borrowed normal return;
unknown aliases and other frame effects still refuse. Relative balance does not
establish absolute stack ownership or separation from application/object writes.
[The next proof capability](proposals/044-runtime-memory-relocation-proof.md)
records address provenance and interrupt/context requirements. Conditional build
or runtime guard enforcement is not implemented.

Operand symbol presentations may select a canonical source declaration as well
as a platform symbol or target equate. Immediate target EQUs must match the
decoded unsigned or signed value before append. Decoded bit-number immediates
carry no byte width; equal-value EQUs remain valid for these operands. A requested
presentation can replace a generated immediate-address name; explicit source/SDK names remain
protected. A value EQU keeps resolved address-analysis facts but creates no
unused source-label obligation inside an asset. The append preflight resolves one native
render-plan declaration and persists `source_symbol` with `section_index`,
`source_offset`, `runtime_view` (0/1) and `encoded_value`. It checks the current
native operand value/width and address view before writing history. No Python
load-address arithmetic or generated-label parsing participates. Ambiguous,
missing and mismatched choices refuse the entire batch. The native renderer
checks the identity again and derives the current name from its coordinates,
so renaming a label preserves both the expression and its xref identity.

An explicit data layout with role `opaque_data` and a raw element can be
packaged as an INCBIN through the existing binary-assets output mode. This
classification preserves bytes with unknown purpose; it does not assert media
format, unused storage or relocation safety. Unclassified bytes remain excluded
from automatic asset extraction, and existing label, expression, fixup, ORG and
range-overlap guards still apply.

Typed record cursors support bounded ordinary source reads and destination
stores through postincrement or predecrement EAs. Generated access/width metadata
determines the field address and signed cursor step. Field references on these
modes are comment-only so their encoded syntax and bytes stay intact. A7,
multi-register transfers, multiple EA updates, conflicting base uses, pointer-table
cursors and accesses outside the known record keep their conservative boundary.
This is type/field evidence, not memory ownership or alias-exclusion proof.

The shared counter-loop induction also covers non-scaled WORD-indexed LONG
reads from declared source record arrays. It retains WORD copies (including
An.W indices), constant left shifts and same-root addition/subtraction in the
existing interned entry-value component. Bounds, signed contributions and
homogeneous field offsets are checked without enumerating a large index set.
Lost unrelated roots cannot supply ranges; counter and stack identities remain
mandatory. Unknown/clobbered counters, conflicting paths, partial fields and
owner overruns retain refusal. This slice requires an invariant source base.

These structural facts expose `word_index.evidence = bounded_counter_index`
and a compressed `loop_domain`, rather than a list of index values. The
memory-layout `indexed_access_envelope` explicitly describes strided possible
accesses; an outer loop count is not a physical read count when paths skip the
access. The encoded displacement and live index stay unchanged. Naming a field
does not prove its contents or a loaded pointer. Source-pointee domains still
require the separate alias/code-stability and canonical target checks; neither
the exact-candidate cap nor the eight-value WORD set cap is raised.

Closed source-record predicates also retain the compared WORD for immediate
equality tests, including direct memory comparisons and transported register
reads. CCR joins must agree on both the read identity and the comparison value;
mutation, stale roots, partial widths and unknown calls retain refusal. A
validated directory can contribute even when every discriminator is nonzero.
Equal values are grouped before merging their declared types, so a base record
with the same value absorbs a child rather than proving its extension. Admission
uses an O(N log N) grouping pass when zero/nonzero alone cannot refine a type;
it does not enumerate an expanded register-value set. Only branch edges whose
condition establishes equality or inequality consume this predicate.

This still requires the existing unchanged source snapshot and canonical owner
domain. An abstract writable object tagged 12 is not thereby a known steered
projectile layout. Runtime tagged-layout inference would separately need an
evidenced discriminator-to-layout contract and invalidation when writes or calls
can change that discriminator. Initial bytes and a table's length supply neither.

A bounded record cursor may retain its one-past-end value after reading the
last field. A later predecrement can reenter that same record and resolve its
fields, including after the cursor is stored as an address. Reads or writes at
the endpoint remain unresolved; an invalid extra postincrement drops the cursor.
The final declared array element follows the same rule without inventing a next
element. Byte, WORD and LONG accesses retain their encoded auto-update syntax.

Known app-address cursors also expose exact scalar and contiguous MOVEM memory
footprints inside a declared app owner. The shared decoded footprint supplies
element width and register count: predecrement subtracts the whole span before
the access and postincrement advances after it. The converged cursor retains
the resulting address, including a one-past endpoint; endpoint memory accesses
still require their own covering extent. This does not infer a trip count or
the values saved in individual MOVEM slots.

For these derived app references, `base_displacement` is the incoming cursor;
`operand_displacement` is its effective EA adjustment, including implicit
predecrement. `data_access_size` is the complete span, while `element_width`
and `transfer_count` retain its decomposition. Instruction syntax stays intact.
Unknown/clobbered bases, hardware or library contexts, A7, indexed/striped spans,
ambiguous shared updates, EA registers included in a MOVEM list and uncovered
footprints retain refusal. App-base evidence is transported without promotion:
a one-past address alone cannot disambiguate unknown A6 from a hardware base.
This app-span projection does not extend the separate typed-record MOVEM lane.

The existing qualified RSSET use-site index also names an owner's exact start
or one-past end for address formation. Its zero-width address expression claims
no bytes at the endpoint. Actual memory accesses still require a full covered
span, interior member naming stays with the typed-field resolver, and different
adjacent/alias owner names remain ambiguous. Unknown A6 and foreign bases do
not acquire identity from an endpoint coincidence.

Brief address-register indexed operands expose their encoded signed-byte
`indexed_displacement` as an element. `representation.symbol` accepts only an
equal-valued canonical target EQU; the native renderer checks the actual decoded
displacement again and preserves the base register, index register, width and
scale. This names the fixed displacement only. It does not resolve the dynamic
index, infer a structure field, or prove array bounds. PC-indexed and full-extension
forms are outside this command's scope.

Fixed `d16(An)` operands similarly expose a signed-word `displacement` element.
Its symbol presentation requires an equal-valued canonical EQU and a second
native decoded-value check. The encoded word and base register remain intact,
including an explicit word extension for zero. Plain indirect, auto-update and
PC-relative operands do not offer this fixed-displacement command.

Function-summary commands also accept type-neutral `abi_pointer` inputs in
single-register or register-tuple locations. Combined with `identity_input`
results, these express shared save/restore wrappers without imposing a fixed
pointee type on every caller. Register preservation alone retains the existing
conservative treatment of storage-derived types across opaque memory effects.

Presentation edits replace the previous active style for the same native owner:
section, byte span and optional operand index. The action log remains append-only;
undo restores the preceding style and redo restores the edit. An explicit manual
edit also replaces a matching legacy metadata presentation. Different operands,
sections and spans remain independent, and conflicting raw metadata remains an
error rather than silently picking a winner.

Typed custom-structure fields inherit an owning layout's explicit `bitmap`,
`sound_sample` or `opaque_data` role for the existing binary-assets export.
Other descriptive roles do not become media classifications. Inline analysis
retains every typed field. The package projection omits an exact generated
field-name comment when coalescing its numeric bytes into INCBIN; manual, role
and additional comments survive. Interior labels, expressions, fixups, ORG and
overlap guards continue to bound or prevent extraction.

## Read-only completeness accounting

```sh
python -m amiga_reversing.tools.restoration_accounting --target TARGET \
  --verification-receipt RECEIPT.json \
  --json-output accounting.json --text-output accounting.txt
```

This offline report builds one native artifact from the current canonical
metadata; it needs no running server. It reads the Manual Action Log, validates
the Decision Journal and asset identities, and rejects canonical inputs that
change during collection. Only the requested report files are written; target
facts, source and review decisions are unchanged. The optional receipt is reused
only when its original, source and package hashes match and both C and vasm
reported exact original-layout output. Accounting never runs or substitutes a
new verification gate. The native source-plan DTO includes canonical stored and
allocated section extents, keeping BSS and allocation tails out of payload totals.

The JSON (`restoration-accounting/v2`) and compact text view separate:

- Disjoint native payload classification, provisional/conflicting claims and
  unknown gaps, with coordinate identities and native evidence anchors.
- Base-relative workspace envelopes, aliases, overlaps, unknown gaps, declared
  runtime regions and absolute observations. Coordinate spaces have no additive
  grand total; mapped-source views do not create extra payload bytes. Hardware,
  vectors and external cells are separate, including observations of unknown width.
- Discovered function candidates, declared data owners, explicit array/typed
  record counts and asset emission chunks. Their complete semantic denominators
  and unproved function/resource boundaries remain unknown.
- Purpose/confidence, native field and reference resolution, presentation signals,
  original-layout verification, final review and relocation readiness.

Native accepted classification is not semantic acceptance. Purpose/confidence now
has a minimal typed `PurposeAssessment` fact, replayed from the same Manual Action
Log projection as other target facts. `target.purpose.assess` and
`target.purpose.remove` are normal target catalog commands; creation/removal and
undo/redo use the existing append-only replay path. There is no second tracker.
The facts do not enter native analysis/rendering policy or assembly comments.

An assessment declares `coordinate_space` (source with `section_index`,
base_relative with exact `layout_name`/`base_symbol`, or absolute), nonempty
`start`/`end`, a purpose category, concrete `purpose`, explicit low/medium/high
`confidence`, `coverage` and `limits`. `whole_scope` concerns the stated purpose
throughout that interval; it does not assert complete fields, all writers,
reachability, control-flow closure, resource boundaries or relocation safety.
`partial_scope` deliberately leaves byte-level purpose coverage unresolved.

Restoration interpretations carry the existing canonical row evidence and reason.
The existing Decision Journal owns acceptance, deferral and rejection; its normal
current-subject exact-verification requirement remains in force. Only accepted,
evidence-bearing whole-scope claims support purpose byte accounting. Confidence
is never promoted by acceptance. Unreviewed, deferred, rejected, partial,
unmapped and overlapping claims remain explicit; overlaps are review obligations,
not summed coverage or automatically averaged confidence. Untouched regions remain
unassessed even when names, comments, schemas or INCBIN already exist.

The report separately inventories native asset encoding classes and declared
schema instance counts. This exposes bitmap/sample evidence underneath the coarse
`structured_data` ownership class without bulk assigning game purpose. The owner
IDs, scope coordinates, MAL action IDs, journal decisions, native entry evidence
and listing links retain the evidence trail.

RSSET accounting uses native normalized layout/base identities. Its observed
minimum/maximum envelope is not a proved workspace allocation bound: unknown
prefix/suffix extents remain outside the denominator. Missing declarations or
observed accesses never prove unused storage. Data-layout `padding` elements
retain their explicit classification; workspace reserved/padding/unused intent is
reported unavailable where the canonical model does not encode it. Dynamic field
indices, unresolved references and indirect sites remain separate obligations.
Unresolved operand records are grouped by native classification and root layout,
with source listing links. Each can link to an explicitly assessed enclosing
instruction purpose while retaining its original unresolved status. Such context
does not prove the dynamic index, field selection or owner bounds. The text view
also shows supported workspace purpose bytes and the separate native bitmap,
sample and opaque asset inventories; none of these dimensions are additive.
Generic names are review signals only; each has a canonical source-coordinate
listing link. Unknown workspace gaps include links to named neighboring field
uses and navigation facts; neighbor use does not prove that the gap is used.
These URLs are relative to the resident project-server origin. No overall
percentage is computed.

The Pandora baseline is in [pandora-completeness-baseline.json](targets/pandora-completeness-baseline.json)
and [pandora-completeness-baseline.txt](targets/pandora-completeness-baseline.txt).

### Reproducing canonical Pandora layout captures

With the resident restoration server running, export each configured profile's
full response through `restoration export --layout-id <id> --binary-assets` to
private JSON files. The standalone source-export CLI's `--json` prints metadata
without package contents and is not that full-response fixture. Pass the same
three `--family-export-json` files (original, image, cursor) to each control:

```sh
python -m amiga_reversing.tools.pandora_layout_walkthrough \
  --layout pandora_cursor_e0000_ecs1m --export-json /private/cursor.json \
  --family-export-json /private/original.json \
  --family-export-json /private/image.json \
  --family-export-json /private/cursor.json \
  --output /private/fresh-run --run --scenario /private/compiled-route.json \
  --rom /private/kick13.rom --copperline /path/to/copperline \
  --phase-locked-boot --capture-pcm
```

Omit `--phase-locked-boot` for an unheld cold run. A bounded settled title uses
`--stop-after title_menu_loop --title-frames 180`. Independent cursor comparison
uses `pandora_rebase_output_compare --control canonical_image_cursor` with the
image-only control and cursor candidate plus their settled-title captures. That
mode requires an unchanged image/bootstrap and every non-cursor region; it does
not qualify the original-to-image transformation. The default original-control
comparison retains its strict HAND-clock refusal. Proprietary prerequisites and
raw captures stay private; published receipts contain identities and limits.

The hosted runtime observer reuses the existing completion scenario through
`pandora_OS_application --game --run --route-scenario <compiled.json>`; omit the
route option for the short fire/F7 lifecycle probe. `--audio-stems <private-dir>`
records separate master/Paula/drive WAVs. `--title-capture` instead observes the
original foreground title-loop instruction after 180 natural frames, with no
inputs; termination of that prefix is explicitly not an OS-return qualification.
ROM/Copperline paths and the installed `xdftool` remain explicit local prerequisites.
Generate the existing route with `pandora_finale --stage complete --output ...`
and compile it through `copperline_session.compile_scenario`; observers consume
that compiled scenario rather than inventing a different walkthrough.

`pandora_OS_output_reference` builds a temporary native ASM control from observed
owner bases and compares every byte with a private post-fixup input snapshot,
normalizing only the explicit typed external import. It does not create a ninth
saved layout, patch rendered strings or certify the shared OS wrapper. The offline
`pandora_hosted_output_compare` uses installed Python/Pillow and the existing
strict PCM comparison, with `--reference`, `--candidate`, optional paired
`--title-reference`/`--title-candidate` directories and `--output` for a receipt.
The native project's Python environment remains required for collection/native
planning and the existing bus parser. Missing prerequisites never imply a pass.
See the [bounded output qualification](../runtime/observations/pandora-hosted-output-qualification.json)
and [remaining fixed-memory gates](proposals/046-canonical-memory-layouts.md#minimal-continuation-remove-the-four-fixed-dependencies).

`query --kind expressions` pages the native frozen reference decisions. It retains
source/target/base coordinates, effective pointer domain and width, symbolic
outcome/reason, and generated encoder extension coordinates for instruction
operands. It is a diagnostic inventory, not runtime fixup admission; standalone
immediate prefixes can require the emitter's field-span query rather than the
older EA-only extension-count helper. Source and target coordinate filters and
literal reason/target-symbol text are supported. Pages are revision-bound through
the same service used by CLI/MCP/UI; the UI calls these “typed source references”.
Do not bulk-export the entire source plan merely to enumerate its references.

`workspace_audit.audit_owner_family` inventories duplicate and overlapping field
contracts under an existing declared storage-owner family.
`plan_owner_family_factoring` produces normal catalogue commands that host exact
compatible duplicates at their lowest common ancestor. It requires reviewed
canonical owner evidence and refuses rebased inheritance, incompatible descendant
contracts and invalid extents. It does not infer physical ownership from register
names, unify independent roots or replace phase-specific views. The command path
checks the exported native field capacity before appending history; the current
bounded codec permits 64 fields per custom struct.

Native source-analysis sections expose `conditional_controls` separately from
CFG edges. An admitted `absolute_jump_operand_installation` retains writer,
patched JMP/operand, stored and installed target coordinates, exact write width
and refusal/condition information. Writer order, execution and exhaustive writer
coverage remain unknown. `numeric_code_address_store_candidate` records are
unadmitted diagnostics with no established control condition; consumers must not
turn them into edges or code ownership. The current recognizer requires already
accepted code at both control endpoints and unambiguous policy bindings.

Native `vector_store_control_target` entry references are conditional asynchronous
roots, with `entry_kind`, `execution_proven`, `installer_state_propagated` and
`activation_condition` fields. They must not supplement synchronous reachability.
ST MFP slot metadata lives in `knowledge/atari_st_vector_controller.json` and its
generated runtime helper. Known direct byte MOVE writes select VR's table base;
unknown selection retains the documented ST layout as a condition. Installer
register/controller trace state does not cross asynchronous entry. Unmodelled
configuration and nondefault handler context remain explicit provenance gaps.

`source_inventory` policy v2 excludes vector installations from synchronous
adjacency and reports asynchronous, conditional and unexplained accepted code
separately from raw candidates. Its roots and counting policy are explicit.
Canonical scoped counts use native symbol-origin identity/address pairs; absent
origins produce an unknown count. The existing CLI accepts `--analysis-json` to
reuse a native snapshot without rebuilding a listing, hashes that input, and
leaves unverified snapshot provenance explicit.

`python -m amiga_reversing.tools.progress_scorecard` reports deterministic progress
from `--analysis-json` and a hash-bound `--provenance` receipt without building a
listing. Optional `--metadata`, `--package-manifest` and repeated reviewed
`--workspace-root` selectors enable their evidence domains. The report records
counting policy, source/analyzer/package identity, roots, denominators and explicit
unavailable causes. `--detail` adds native-backed inventories; `--compare` plus
`--format delta` emits concise changed primary measures for relevant commit bodies.
It adds no mandatory analysis or full verification gate. Package coverage alone
does not assert inline eligibility, and text ownership does not assert raw emission.

The native `m68k_platform_symbols` contract layer resolves independently proved
numeric address/base/access bindings into disjoint CPU, Amiga Custom and ST MFP
namespaces. It reuses existing sourced metadata and exposes collision checks and
deterministic EQU-only definition text for include/inline consumers. The explicit
profile mask controls permitted domains; names do not establish ownership or entry
roots. Native MFP vector installation proof and its base condition remain distinct
from CPU vector identity. Retail plan projection is a separate dependent slice.

### Sourced platform symbol projection

`CListingArtifact.platform_symbol_projection_payload(profiles, inline=False,
minimum_asset_size=256)` projects an already-built native plan using profiles
`cpu`, `amiga-custom`, and `atari-st-mfp`. It returns the normal native package,
used EQU-only includes, and individual binding/refusal evidence. It does not run
analysis or mutate discovery facts. The underlying native API is
`platform_file_facts_v2_listing_artifact_platform_symbols_json_alloc`.

`source_package_payload(..., platform_symbol_profiles=(...),
inline_platform_symbols=False)` opts into that projection; empty profiles preserve
the existing exporter. `collect_native_package_includes(payload, include_root)`
passes generated definitions through the normal owned package inventory, including
collision/shadow checks. Include and inline output share exactly the same used
symbol definitions, with disjoint platform namespaces and unconditional headers.
Unsupported, ambiguous, conflicting or manually represented operands retain their
existing/numeric spelling; names never establish hardware or code identity. See
`docs/validation/starglider2-platform-symbol-projection-2026-11-17.md` for scope,
coverage, provenance and native wrapper limitations.

Source-local owner lookup prefers a unique explicit source-global declaration at
its source coordinate. Entry-seed descriptions and runtime aliases supply the
existing fallback only when no source-global declaration exists; they do not
become competing scope owners after a saved annotation snapshot. Multiple explicit
source globals still refuse ambiguous ownership. Lexical rendering remains a
separate decision. See `docs/validation/starglider2-scope-owner-snapshot-2026-11-17.md`.

### Optional numeric control-text emission inventory

The progress scorecard accepts `--source-plan-json` (or `build_scorecard(...,
source_plan=...)`) using the frozen plan retained from the existing listing.
The CLI requires its `source_plan_sha256` in provenance. The versioned domain is
the union of accepted native `string_control_stream` owners, joined only with
source-mapped literal BYTE data statements. Known numeric bytes, wholly numeric
ranges and unresolved numeric-emission bytes remain distinct. Missing inputs are
unavailable; quoted/mixed/unsupported or contradictory mappings stay unresolved.
This does not discover text or establish complete global raw/quoted text coverage.
`--detail text` provides the evidence inventory. See
`docs/validation/starglider2-control-text-emission-2026-11-17.md` for domains,
refusal fixtures, SGII's 588-byte result and retained-input workflow.

### Read-only orphan-link hypotheses

`python -m amiga_reversing.tools.orphan_link_report --analysis-json <snapshot>
--manifest <manifest> [--output <report>]` compares audited source positions with
explicit assumed entry families using native accepted code, CFG edges and
same-section control-origin facts. The manifest supplies `section_index`, even
in-range `case_source_offsets`, and `entry_groups` mapping names to even source
offsets. Roots must already be accepted native block starts in that snapshot;
the helper never discovers or promotes code. Snapshots from private experiments
must retain their assumed-root preparation and input identity separately.

The deterministic report preserves overlapping families, refused roots and
shortest native block-path witnesses. Terminal positions are distinguished from
other positions inside accepted code; native terminal edges include traps, so
return identity requires separate decoded evidence. Asynchronous vector stores
and cross-section origins do not create call edges. The CLI hashes both inputs,
refuses overwriting them, and writes only its explicit output. No target is
loaded, no MAL decision is accepted, and no runtime execution, function extent,
selector closure or ABI proof is inferred. See the
[F.O.F.T. investigation](validation/foft-orphan-links.md) for a concrete use.

### Counted record searches and indexed stub coordinates

Initial-record discovery also recognizes a bounded `DBF` search whose conditional
match edge leaves the loop for a LONG field load and indirect call/jump. It
requires a PC-relative cursor origin, constant counter initializer, decoded
postincrement header read, read-only sequential loop body and constant mismatch
advance. The header width and extra advance establish the stride; the load
establishes the pointer field. Calls, memory stores, cursor/counter clobbers,
unsupported induction, ambiguous match edges and out-of-record fields refuse
this form. Limits are 128 initial records, 32 body instructions, 16 initializer
instructions and a 128-byte window between match guard and load. Zero keys are
ordinary records under a counted bound, not assumed sentinels.

The complete counted collection must have even, mapped, exactly decodable target
starts outside its own record bytes, structured data and accepted instruction
interiors. A pointer into the first instruction of an independently direct-called
entry is also refused when that entry is still awaiting code admission. An
invalid member refuses the collection without publishing a partial handler set.
Results reuse `initial_record_candidates`, `initial_record_control_target` and
`initial_image_records`; the detail identifies a counted traversal. They describe
initial-image candidates and keep `runtime_target_set_closed: false`.

Register clobber checks resolve generated EA updates, including postincrement,
rather than reading only a generic instruction form's static update field.
Direct indexed stub scanners return source offsets; their enqueue path now uses
resolved-source admission and derives an optional runtime view separately.
Overlapping numeric source/runtime ranges cannot cause a second translation.
Duplicate discoveries with no runtime binding retain the same normalized origin.
See [FOFT counted-dispatch verification](validation/foft-counted-dispatch.md).

### Staged pointers and anchored record fields

Native discovery can join a zero-terminated initial record walk that exports a
LONG field to a concrete staging slot, a LONG read from that slot into an indexed
record field, and an indirect call/jump loading the matching field family. The
key is `(source section, anchored root, stride modulus, field)`, never register
spelling or displacement alone. WORD/LONG data-register indices and equivalent
folded `adda` forms normalize to the same family. The modulus is a proved index
congruence, not a physical object extent or a closed index domain.

The proof uses bounded forward-only accepted CFG witnesses. Calls and unknown
transfers stop a path; unsupported register writes invalidate owner/alignment
state. Known incompatible writes overlapping the staging LONG refuse the chain;
zero initialization is allowed, but a later known overwrite on the bounded
constructor path invalidates that path. Foreign roots, different fields,
ambiguous surviving owners, unaligned indices and budget exhaustion remain
unresolved. This first domain supports direct memory-to-memory staging reads;
register-mediated staging values, interprocedural preservation, loop invariants,
address-register indices and scaled/full-extension indexing are not inferred.

Producer limits are 128 records, 64 loop-body instructions and 16 initializer
instructions. Owner witnesses use a 512-byte window, at most 128 states per
anchor and 4,096 processed states, with field moduli 4–256. All initial pointer
members must map uniquely to same-section, exactly decodable, non-data starts
before any are enqueued. Unsupported/partial collections do not seed code.

Results have status `staged_record_candidates` (11), code origin
`staged_record_control_target` (24), scope `staged_record_field_writers` and
`runtime_target_set_closed: false`. Both JSON surfaces expose the source offsets
`pointer_producer`, `staging_slot`, `record_writer`, `record_root` and the numeric
`record_modulus`/`record_field`. The canonical writer is the lowest matching
writer offset. These are may-flow candidates: ordering between functions,
unresolved aliases, future writers, all receiver states, execution and ABI
remain separate obligations.

Source-bound absolute-control discovery now also publishes its proved operand
binding. This permits normal symbolic rendering after the existing policy-view,
prefix, ownership and overlap checks; it does not establish runtime lineage.
The control-reference audit additionally reports `operand_binding_gaps` and
`operand_binding_gap_counts` from native direct-control origins with no symbolic
operand. This covers the discovery/rendering gap without parsing address text;
unresolved indirect expressions and non-control origins are excluded. Such a
report is evidence for review, not authorization to override numeric display
choices or ambiguous address views. See
[FOFT SCP verification](validation/foft-staged-record-flow.md).

### Receiver-aware callback candidates and memory-binding validation

Native callback discovery now follows concrete LONG storage identities across
accepted CFG paths and direct call entries. Different register spellings can
refer to the same image slot; equal field displacements on different objects
cannot. Call continuations require a bounded proof that every explored helper
path preserves the tracked address register and returns with ordinary `RTS`.
Unknown calls, return-stack edits, register clobbers and nonstandard returns
stop that witness. Branch assignments retain their pointer-definition coordinate
so receiver and callback alternatives are not combined as a Cartesian product.

Explicit LONG pointer-table extents can supply initial callback values when an
aligned indexed read installs them into one concrete slot. Known selectors
select only their indexed member. All selected members must map uniquely to
valid, exactly re-encodable, non-data instruction starts. Concrete LONG field
copies and callback self-updates can contribute further candidates at the native
fixed point. Pre/postincrement uses the generated EA update and width model.
These are open `callback_storage_candidates` from `accepted_code_stores`, not a
closed runtime target set, execution observation, callee ABI or record extent.

The probe is deliberately bounded: 64 values, 4,096 backward query states, three
call-entry crossings, 128 helper CFG nodes with two nested helper proofs, eight
local copy passes, and a 1,024-byte/128-node pointer-definition correlation window.
Budget exhaustion refuses that query. Unknown loaded receiver pointers,
unsupported indexed object families, ambiguous address views and unsupported
writes stay unresolved. Loop strides are not guessed from register names or a
nearby return word. Anchored strided-field propagation remains a separate model;
joining it through arbitrary mutable object copies is still unsupported.

`source_inventory` now exports `memory_operand_bindings`, joining native accepted
absolute image-memory observations to native operand bindings and rendered
symbol targets. It reports missing bindings, conflicting native/rendered targets
and bindings without symbolic operands independently. Numeric immediates,
including address-domain comparisons explicitly tagged `operand_is_immediate` by
the native decoder,
and external/platform-owned accesses are excluded. Observations alone do not
resolve ambiguous temporal views or override an intentional numeric display.

```sh
python -m amiga_reversing.tools.source_inventory --target amiga_raw_foft \
  --analysis-json /private/path/current-native-analysis.json \
  --output /private/path/source-inventory.json --check-bindings
```

`--check-bindings` writes the report and exits nonzero for memory binding
exceptions or proved control origins missing symbolic operand bindings. Run it
against a freshly generated, identity-checked snapshot; an arbitrary supplied
snapshot has caller-supplied target identity. Failures require inspection, not
automatic code conversion or fabricated labels. Normal inventory generation
remains report-only.

A source-global declaration and a runtime alias may share a spelling when a
runtime-absolute raw input and every applicable declared execution view bind
both to the same source byte. Label-conflict validation preserves this pair
instead of suppressing the source owner as a duplicate. Runtime-only aliases
still cannot own source-local labels: the explicit source declaration is
required. Different source bytes, hunks, unmapped/ambiguous aliases, unsupported
input address models and additional conflicting declarations remain conflicts.
If a third declaration disagrees, the review identifies every peer, including
an earlier alias pair, so no hidden owner survives an ambiguous name.

An exact source-global row rename of a uniquely named seeded data declaration
updates that declaration's name in place. It preserves its extent, schema,
field/pointer interpretation, source-owner span and provenance instead of adding
a competing code-address label that can erase static-data pointer inference.
The previous spelling and exact section/address are required; interior locations,
other sections, runtime-only aliases and lexical-local declarations do not take
this path. Multiple matching data owners refuse rather than selecting a view.
The new spelling is recognized when replaying a saved projection. A name change
alone neither admits code nor changes the object's type or bounds.

Custom-field renames also update imported seeded data leaves that refer to the
uniquely resolved declaring field. Lookup follows the declared custom prefix
ancestry, preserving the leaf's type, extent, source owner and provenance. A
foreign type, missing field or shadowed/ambiguous field name does not acquire a
guessed identity. This keeps a renamed schema and its original bound data leaves
consistent instead of silently losing static-data field inference.


LONG relative ranges retain `dc.l` storage and expose four-byte reference widths
through native queries. Encoded unsigned bits and signed decoding remain distinct.
Native policy validation, analysis, source-image guards and rendering use checked
scaling before source-coordinate addition; target wrap and multiplication overflow
refuse admission. A split or incompatible source owner can retain numeric data;
rendering never combines cells across an interior label, code or relocation.
The existing signed single-WORD `base_displacement` form is unchanged;
`entry_width` belongs to the packed-range form only.

`target.data_block.layout.describe` accepts empty or whitespace-only role text to
clear a provisional role. It appends an ordinary layout edit with `role: null`;
existing layout bounds, typed elements and interpreted references remain intact.
Derived role captions disappear from the source. Layout names still require
nonempty text, and non-string role values refuse. Replay and the existing undo
history retain both the original description and its clearing action.

## Disk-set owners

The common sealed disk-set slice uses these same operation interfaces. One
target owns media and scoped members; members are not child projects. Query
`kind: members` for inventory, then use explicit `member_id` and private
`media_paths` for native facts. `build` accepts `expected_revision`, a fresh
private `output`, and those media bindings. `verify` additionally checks native
source regeneration. Both independently assemble all source owners and require
complete actual write coverage, exact re-decode and whole-image identity.
Source export returns the entire persisted vasm bundle. No emulator runs.

Members with explicit editable state bindings support `inspect`, `interpret`
(`comment.edit` and unambiguous `label.rename`), `history`, `rollback` (undo and
redo), and `review` through these same interfaces, including CLI request JSON
and MCP member parameters. For acceptance, run `verify` with `member_id` and
pass the returned `verification.receipt_id` as `verification_id`. The receipt
binds the canonical analysis owner and the current disk-set revision to exact
regeneration, dual assembly and aggregate placement coverage. A shared view
and its owner use the same receipt scope. Any change to the disk-set revision
requires new verification for acceptance. Discovery lists member operations.
Locators,
evidence and revisions are member-bound; shared views use their canonical
owner's journal. Other commands and sealed members refuse. Imported state and
original journal bytes remain preserved. See
[disk-set ownership and the next-title workflow](proposals/048-disk-set-targets.md)
and [the private F.O.F.T. migration acceptance](validation/foft-disk-set.md).

In the project catalogue, open the disk-set owner and select a member under
Restore. The panel shows the canonical analysis owner and asks for the local
paths of the original media. It uses member-relative offsets for inspection
and keeps shared-member edits and history in the canonical member's journal.
Verification also needs a fresh private output directory. Selecting a
different member clears the inspection, review action and verification
receipt in the panel.

### Heterogeneous primitive-backed record lists

`range.data_block.record_list.declare` takes `record_types` (flat `name`,
`size`, `fields` definitions) and ordered `runs` (`record_type`, `count`). It
requires the complete existing member-owned layout and one unbound packed
primitive ARRAY covering it. The schedule must consume every byte exactly;
all types must be used and every field must preserve one original primitive
leaf. Pointer interpretations, changed widths, gaps, explicit display
representations and conflicting prior typed contracts remain rejected.
Adjacent runs of the same type and equivalent type-definition ordering
normalize to one partition identity. This is explicit checked presentation,
not automatic variable-length parsing or inference from numeric values.

One `declare_manual_record_list` journal action owns the complete partition and
any newly introduced flat types. It projects ordinary bound record arrays into
the existing renderer. The original array remains verbatim in each run's
`provenance.record_list_source_array`, linked by `record_list_id` and run index. A complete uniform grid of unannotated
BYTE/WORD/LONG scalar cells is also accepted. The normalized primitive witness
retains every original scalar under
`source_array.provenance.record_list_scalar_elements`; replay replaces only the
fully validated owner's cells atomically, and undo restores their original
annotations. Named, interpreted, typed, represented or previously regrouped
scalars, mixed widths, gaps and partial owners are rejected. This does not
flatten a record's fields or infer a terminator/extent from its values.
Its name continues to anchor the list start; the full original extent and
annotations remain in the source snapshot and layout. Existing independent
labels and interior references retain their physical addresses. A shared view
uses the canonical owner offsets and the existing address-context checks.
Replay validates the actual prior grid and exact ordered partition; identical
re-declaration preserves provenance, and undo restores the original array and
removes only types introduced by that action. No independent member analysis,
code admission, source-byte modification or separate renderer is created.

List field presentation is an explicit checked binding fact
(`record_list_field_presentation: true`), emitted by new catalog declarations.
Historical list actions without that fact retain their original compact
projection so journal snapshot validation stays exact. Re-declaring the identical
proved list through the normal catalog records a field-presentation upgrade;
undo restores the historical source. The existing snapshot guard is neither
skipped nor weakened to accommodate a renderer change.

New list declarations also carry `record_list_preserve_source_owner: true`.
After revalidating the complete ordered partition and its original primitive
array witness, the first named projected leaf retains that array's full public
source extent. The leaf's emitted width, record/field types, independent interior
names and bytes stay unchanged. This allows ordinary mapped data pointers to
name interior list bytes through the original root, rather than falling back to
numbers after the list is split into record runs. It is a source-reference
extent, not an allocation, live receiver, pointee or code-target claim. The
existing unique mapping, encoded-value, ownership and emitted-label checks
still decide each pointer; null/unmapped/ambiguous values remain literal.
Historical list actions without this fact retain their prior projection and
snapshots. Re-declaring the same checked list records the upgrade through the
normal journal; undo restores the earlier extent and source. Mixed/false flags,
missing or inconsistent partition provenance and changed source-array or run
bounds are rejected before projecting a wider root.

New list declarations also carry `record_list_preserve_scalar_names: true`.
A unique, independent untyped scalar name at an exact interior field address,
width, unit and source section remains that field's source symbol; its new
record/field type is retained separately. Partial, stronger typed or different
section facts do not supply replacement names. Competing scalar identities fail
with an explicit ambiguity diagnosis. This is projection of existing identity,
not an authored rename. Historical actions without the flag retain their
snapshot exactly; re-declaring the identical partition performs a checked name
preservation upgrade, and undo restores the historical projection.

### Address-register cursor transfer

Native typed receiver propagation reads a LEA source before replacing its
address-register destination, including `LEA displacement(An),An`. The old
source's record cursor, memory base and application address facts go through
the same displacement, extent, conflict and one-past checks as a non-self LEA.
Backward record-stride expressions preserve their sign in the rendered operand.
This does not create a register seed, extend an owner or establish a counted-loop
bound: ambiguous/clobbered values and unsupported loop joins stay untyped.

### Structural record views and counted cursors

Native record receiver reasoning validates flat expanded leaves and compact
record owners. A retained untyped WORD/LONG span is compatible only where every
complete cell in its intersection has the same width and scalar field type.
Its out-of-owner bytes, annotations and provenance remain untouched. Gaps,
partial cells and conflicting typed/pointer interpretations reject the view.
Adjacent fully validated owners of the same record can supply one structural
address view; their source owners and lifetimes remain separate. Such a view
does not create a cross-owner pointer collection.

The existing DBF/affine induction can publish `record_cursor_loop` field facts
when a converged entry count, unchanged counter/stack and common cursor stride
prove all visits inside an admitted source array. Inspection and cloning retain
the body-only witness separately from WORD-index domains. It proves field
addresses, not loaded values, callback closure, constness or a post-loop type.
Unknown/unequal entries, clobbers, incomplete analysis and out-of-bounds visits
do not supply that witness; a one-past exit is not promoted into a record.

### Retained primitive storage over record leaves

An untyped storage WORD or LONG may coexist with a checked source-record array
when each complete cell partitions into complete, adjacent primitive scalar
fields in one declaration owner. Thus an imported raw LONG can retain its
original bytes and provenance while two authored WORD fields remain available
to record readers. This uses the same partition proof as indexed compound-copy
address anchors; it does not reinterpret the LONG as a pointer or scalar value.
Explicit value types, semantic roles, pointer fields, overlays, gaps, partial
fields, record-boundary crossings and mismatched cell alignment retain refusal.
Only the aligned intersection belongs to the declared array; storage beyond
that bounded range remains outside it. No source fact or journal is removed.

## Planning explicit imported local scopes

Disk-set `plan_local_scopes` is a read-only member operation. Supply the normal
input binding and `expected_revision`, a member-relative `source_offset` for
the existing global code owner, and optionally its new global `name`. The plan
matches the unique immutable imported namespace to that exact source owner;
it does not infer functions from nearest labels or admit instructions.

The result contains ordinary `label.rename` entries for `interpret_batch`,
plus retained and deferred identities. Apply those entries with the returned
revision through the normal checked batch operation. Each local carries the
explicit canonical owner source coordinate. A later owner rename follows that
binding through existing journal projection; old journals are not reinterpreted.
Missing, ambiguous, authored or out-of-member identities remain deferred or
refused, as do non-admitted instruction boundaries. Planning carries no build
receipt or disk verification claim. Mutation freshly checks input bytes,
revision, ownership, replay and candidate assembly as usual.

A displayed bare `.name` retains its exact declared canonical identity in the
scoped row context. Renaming it replaces that identity rather than adding a
second label. Matching requires section, address and spelling; ambiguous
canonical identities or source annotations refuse. Unique imported label
comments are retained by the new ordinary action. Displayed element IDs remain
stable.

Explicit record-field presentation also retains an imported scalar comment at
the exact beginning of a presented field, including its source provenance.
The original scalar fact and its extent remain intact. Interior, gap and outside
comments are not moved; normal imported-comment replacement, replay and undo
continue to select the immutable original identity.

## Stack position in counted record proofs

Native counter-relative record proofs reuse normal stack accounting. A single
ordinary pre-decrement or post-increment stack EA with a generated, exact
memory span now has a checked position delta even when it is an arithmetic
operand rather than a register save/restore. BYTE accesses advance A7 by two
bytes; WORD and LONG use two and four. This carries only position identity,
not the saved value, a receiver type, pointee stability or call preservation.

Repeated updating EAs using SP, an explicit scalar result assigned to SP,
unknown spans and unhandled implicit changes remain unsupported. In particular,
a scalar pop into SP is not the ordinary increment of its old value, and an
unhandled LINK/UNLK is not a zero delta. Counter, all-entry, branch-merge,
source-owner/extent and one-past checks remain unchanged. The resulting record
facts are body-only structural witnesses from the existing solver, not manual
receiver overrides or new code admission.

## Exact imported-fact correction

A scoped `correction.suppress_seeded_item.seeded_entity` can explicitly retire a
complete legacy opaque BYTE fact beneath a proved WORD/LONG array. The command
is offered only when the hashed frozen import contains one unnamed, untyped,
unowned opaque fact, and the current fact is exactly its merge with that whole
authored array. Independent names, comments, types, pointers, evidence, owners,
runtime views, partial overlaps and unrecognized metadata remain protected.

This case carries a checked `source_fingerprint` of the normalized original
fact. Replay removes that exact import before projecting authored facts, so a
same-span replacement survives. The fingerprint is recorded in the journal and
metadata; undo/redo retains the original import. Forged fingerprints are refused.
Historical coordinate-only corrections retain their previous behavior and wire
shape. This fact fingerprint authenticates neither member bytes nor media:
normal member-input hashes, revision, source-window, ownership, assembly and
media-proof requirements remain unchanged.

### Atomic named code points for scoped disk members

`label.declare_source_code_entry` composes the existing source-global declaration
and point code seed in one checked transaction. Supply only `name` at an inspected
zero-width native label. This is an explicit reviewed entry, not an inferred
callback closure. Native discovery chooses instructions and control-flow extents;
no range, register premise or force option is admitted.

The source-name collision checks and the existing code-point ownership,
alignment, member containment, imported-classification and already-decoded guards
are shared with the separate actions. The journal retains both operations with
the same parent evidence/revision; replay and undo/redo use their normal codecs.
Plain `label.declare_source_global` remains name-only and does not classify code.


## Shared annotation saves and authority choice (review branch)

Normal `comment.edit`, its rollback, raw/disk component adapters and semantic
mixed batches use the existing scoped atomic component publisher. Annotation
replacement owns its text/source cell; independent prepared writes compose and
actual overlaps refuse. Existing authored order and row provenance survive.
Membership changes still maintain the whole comment table's portable ordinals.
Native text validation and original/tool byte checks remain; a save is neither
render nor independent verification. Untouched object corruption is inherited,
not repaired: full source/snapshot verification still refuses it.

The separate exact-parent component/flat writers are removed; flat immutable
readers and explicit current-definition import remain migration compatibility.
The test-only legacy transform oracle is not a normal editing interface.

For pinned versus mutable behavior, restart, native upgrade and host transfer,
see the single [decision record](restore-current-definitions-review.md#user-authority-decision--current-verified-scope).
No authority is switched by this change. Existing opt-in disk media pinning is
distinct from media-plus-tool pinning; raw current projects remain mutable.


### Current owner metadata encoding (review branch)

Current component v2 roots bind groups and chunk descriptors through the existing
immutable compressed key index. Normal saves use the same atomic publisher;
lookup authenticates selected metadata paths, and full export/verification walks
the complete frozen snapshot. Current state never needs earlier revisions.
Inline component v1 is read-only: explicit `state` with
`migrate_current_definitions=true` and the exact expected revision converts
current values without analysis/replay. On a disk project omit `member_id` for
this whole-project transition; all canonical code/data roots stage before one
project HEAD moves. Wrong/stale or interrupted migration cannot expose partial
owners. The old reader remains until real saved-project migration qualifies;
there is no v1 writer. Input/tool authority and defaults are unchanged. See the
[existing qualification and limits](restore-current-definitions-review.md#indexed-publication-qualification-1ba6829d).
