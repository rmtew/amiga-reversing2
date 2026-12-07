# Current-definition Restore draft: review handoff

This is an opt-in review prototype, **not the production Restore default**. It is
useful now for browsing accepted source, annotations, and the qualified bounded
source interpretations below. It is not yet a general replacement for semantic
analysis or a release verifier. Keep original inputs, checkpoints and generated
packages private. Git owns durable edit history.

## What is authoritative

A component manifest enumerates the complete current definitions and references
immutable JSON objects by hash and size. Reopen needs that manifest, its
referenced objects, compatible tooling and freshly authenticated original bytes.
It does not need prior manifests, a journal, generated source, a resident native
arena or a hidden analysis cache. Parsed JSON and native query indexes are
reproducible, disposable reader state.

Input and native backend identity are enforced. An old engine identity must not
be made current by rewriting its digest. Admission/migration is a distinct,
explicit operation; the demonstrated Main sessions required **no new admission**.

## Qualified entry points

| Task | Current route | Evidence boundary |
| --- | --- | --- |
| Open and browse | `RevisionStore.open_current(..., revision=...)`, then `.view().query(...)` | Immutable revision; does not claim latest HEAD or runtime observation. Only selected source rows are rendered. |
| Add, replace, remove annotations | Existing `CurrentDefinitions` writers / JSON-lines client | Source-boundary and native comment-codec checks; exact-parent durable commit. |
| Routine input interpretation | `set_routine_source_inputs` / `reset_routine_source_inputs` | Subsets of admitted nominal roles in closed routines with exact scalar fields and qualified LONG pointer-producing loads; exact owned operands and source boundaries. |
| Constant-base record interpretation | `bind_record_view` / `remove_record_view` | Qualified fixed producer/count/stride, retained row views and local scalar consumers. |
| Compose source interpretations | Shared operand-expression ownership | Independent keyed cells compose/reset in either order; overlapping claims and changed dependencies refuse. Source-page sharing is allowed. |
| Export a saved revision | `source_definition_records export --component-state` | Existing analyser-free emitter; source and asset package, **not disk verification**. |
| Inspect a counterfactual projection | `project-record` | Read-only result, not permission to save. |
| Wider dependency query/edit | `record-scope`, `owner`, `start_owner` | Experimental. Can require broad preparation, and may refuse uncertain calls/storage/aliases. |

Routine interpretations change local source operand bindings. They do **not**
retract legacy global type policy, accepted analysis facts or call/alias effects.
The listing's `KNOWN` input comments still describe that retained policy. Do not
present a source-only interpretation as a proved global type/layout edit.

The local native preflight admits exact LONG field loads into A0–A6 through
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
nominal roles and explicit misses. This is read-only evidence, not an atomic
cross-owner writer or a self-authenticating accepted caller definition. Origin
descriptions alone cannot establish physical aliases or storage lifetimes.

On real Main, `$57BAA–$57BC0` yields four field bindings in seven instructions.
Both hold-count paths reach the direct period-update call at `$57BC0`. Their
joined result retains A3/Audio2 but leaves A2 unknown: `instrument_ptr` is an
accepted **scalar LONG**, not a pointee contract. A callee declaration and an
earlier initializer store do not prove that later load. Supplying only this A3
role to `$57CA4–$57CDE` yields nine bindings, exactly matching an independent
ordinary **regional** solve; the instrument read at `$57CCE` stays unresolved.

The full caller still refuses at the call/effect admission boundary without
solver visits. This does not qualify its writable callback, post-return memory,
or the whole Main diagnostics/export. No durable dependent Main edit is claimed.
The next cut must connect authenticated producer/field definitions and joined
inputs to dependent owner invalidation and the atomic writer; a proved pointee
or shared-slot lifetime is needed before carrying A2. Keep explicit fallback.
The older Main store still refuses the changed backend identity; it was not
resealed or silently readmitted. Wider preparation remains experimental in
[`RecordEditSession._prepare`](../amiga_reversing/tools/definition_edit_session.py),
not a normal-startup prerequisite.

Recommended review decision: retain the useful opt-in core, **keep the PR draft**
and keep production defaults untouched. The next semantic cut is the shared
pointer/call/storage boundary above, using the existing solver and conservative
unknowns. Do not add another target-specific shortcut. Export hydration/walk cost
and a reviewed version/migration policy remain separate work before a default
switch. The existing release verifier remains independent throughout.
