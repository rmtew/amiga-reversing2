---
name: target-reversing-workflow
description: Restore an Amiga reversing target through durable framework analysis facts and actions. Use when selecting and reversing the next target subsystem, classifying code or data, recovering tables or record layouts, improving the analysis command surface, regenerating target source, or verifying exact reassembly.
---

# Target reversing workflow

Own the server/facts/source loop here; use
[Copperline game reversing](../copperline-game-reversing/SKILL.md) for runtime
strategy and its required headless runner. Reconstruct human-maintainable,
original-layout source: proved names, routine boundaries, shared types and data
ownership, with comments explaining invariants rather than instructions.
Byte identity, structural understanding and runtime witnesses are separate results.

## Proven default: one resident owner, coherent checked batches

Choose a **subsystem publication checkpoint**, not a commit per discovered name
or completed transaction: include its producers, layouts, consumers and return
boundary. Keep private revision-bound evidence while resolving that chain.
Intermediate checked transactions are local dependency checkpoints; continue the
planned slice rather than publishing them separately. Freeze the final facts,
review their projection together, and run one independent final media gate for
the changed export. Unrelated optional naming does not enlarge that freeze.

Read `AGENTS.md`, [the reversing playbook](../../../docs/agents/reversing-loop.md)
and the relevant [loop proposal](../../../docs/proposals/010-agentic-reversing-loop.md).
Use the [shared Restore interface](../../../docs/restoration-interfaces.md) for
UI/CLI/MCP, not private journal edits or generated `.s` edits. Preserve legacy
analysis, journal prefixes and unrelated work. Keep one existing Restore server
running; restart only after a loaded implementation/backend change. Resident
preparation is not a verification receipt.

1. **Choose a dependency chain.** Start from the current coverage/gap report and
   native xrefs: one routine with its helpers/data, or a bounded record family
   with producers and consumers. State what becomes readable and the first
   uncertain edge. Name only proved roles; preserve ambiguous bytes and callbacks.
   Prefer shared record/list declarations over repeated element annotations.
   For an open-ended accepted-code question, the optional existing inventory
   [work-list view](../../../docs/analysis/source-worklist-trial.md) joins candidate
   blocks and CFG contracts. Check its snapshot receipt and confirm selected rows
   in the current catalog. It removes manual joins, not analysis cost; no-inbound
   is neither dead nor runtime-unseen. Skip it for an already-defined question.
2. **Inspect once per immutable revision.** Group compact member-scoped reads.
   Use `inspect` for native rows and catalog context; a convenient `query` route
   need not borrow the resident artifact. Pin target, analysis owner/member,
   revision, source window and authenticated input bytes. Wrong/stale inputs
   must refuse or rebuild. Use the original/full owner for an embedded view.
3. **Run cheap prechecks before submission.** Keep `inspection["context"]`
   unchanged, including exact locator kind/shape, source extent and ownership.
   Do not submit a preview's `target_context` or display-only `element_kind`.
   Require the command to be enabled in that pinned catalog; use the existing
   `listing_catalog_manual_payload` / `listing_range_catalog_manual_payload`
   parameter validators. Validate proposed comment text with
   `validate_entry_comments_with_c_backend` (currently at most 191 UTF-8 bytes).
   Review additive comment identity/text before submission: changing row kind
   at one offset can create another comment rather than replace the old one.
4. **Apply compatible facts together.** Submit `interpret_batch` at the inspected
   revision. Preflight all independent actions together; do not pay one candidate
   analysis per name. A command needing a newly created owner/type may require a
   second transaction and fresh inspection; never fabricate its catalog context.
   Keep semantic evidence and authorship with the durable actions.
   Group every currently compatible action before submission. If exploration
   expands the scope or genuinely needs a new owner/type, retain the local result
   and obtain fresh contexts at its returned revision; that is not a publication
   event. Do cheap prechecks between groups, not another full-media check.
5. **Freeze the subsystem result.** After the related local groups, record the final revision, journal actions,
   changed metadata/facts and package/source hashes. Review the rendered unit
   against those facts: names, fields, widths, shared/interior references,
   comments, unknown spans and unchanged assets. Do not rerender merely to see
   annotations already available in the catalog. Then run the independent final
   verification described below and publish only that verified checkpoint.
   Record why each expensive projection/check was triggered. A failed final gate
   stays attached to the frozen batch and prior verified baseline; it is not
   cleared by publishing a smaller unverified fragment.

Normal shell entry points accept private, pinned request JSON, for example:

```sh
python -m amiga_reversing.tools.restoration --target "$TARGET" state
python -m amiga_reversing.tools.restoration --target "$TARGET" inspect --request "$PRIVATE_INSPECT_REQUEST"
python -m amiga_reversing.tools.restoration --target "$TARGET" interpret_batch --request "$PRIVATE_BATCH_REQUEST"
python -m amiga_reversing.tools.restoration --target "$TARGET" verify --request "$PRIVATE_VERIFY_REQUEST"
```

Use the request contracts for that target kind; these commands do not manufacture
an admissible context or media receipt. The
[title-control batch and tally](../../../docs/analysis/foft-rendering-current-coverage.md)
is a real example: 23 owner/name/comment actions, then one dependent record action,
with one independent final gate. Its second transaction is a current dependency
limit, not a reason to split every independent annotation.

## Reuse, wider analysis and failure diagnosis

The [resident member owner](../../../docs/analysis/resident-disk-member-preflight.md)
reuses exact pre-edit preparation and may retain a checked candidate for its new
unchanged revision. Check `pre_edit_analysis[].reused` and `candidate_retention`;
do not request a skip or keep a stale owner. Input bytes, owner/member, revision,
package, metadata, backend, renderer and implementation identities still matter.
A restart discards preparation. The measured 528-second cold / 9-second warm
inspection is reuse, not faster analysis of changed facts.

One existing authored comment text overwrite can use the
[checked frozen-plan path](../../../docs/analysis/resident-comment-edit.md).
Check `workflow_profile.comment_projection.used`. Additions, imported replacements,
multiple comments, types, owners, labels/interpretations, seeds or changed bytes
still take the full path. Unchanged bytes alone do not preserve interpretation:
an interior required label can withdraw accepted code. Unknown dependency closure
requires wider analysis; do not force entries or infer callback closure.

If a command is slow, inspect the pending result/revision/history before retrying.
Separate input authentication, inspection/preflight, changed native projection,
assembly, final verification and actual failed retries. Nested native CPU counters
are not wall-time partitions. Use the retained
[native profile](../../../docs/analysis/native-analysis-stage-profile.md), not an
extra unchanged cold run for timing. When a prerequisite is absent, record its
first exact failure and cheap detection; fix a demonstrated general gap with a
focused regression, then resume the same source chain.

## Pair facts, rendered source and verification

A checkpoint must bind the exact owner/member and facts revision, actual source
bytes, metadata/backend/settings identities, package hash and rendered source
hash. A later edit makes an earlier success historical; it cannot certify the
new batch. Keep failures attached to their failed batch and last verified baseline.

- During iteration, use cheap catalog/schema checks and focused regressions.
  Current disk-member edits synchronously project and assemble their candidate
  before atomic facts/journal/package promotion. They are not unverified drafts.
  This forces a foreground projection per accepted `interpret_batch`, even for
  an intermediate local group. Resident reuse avoids duplicate pre-edit work,
  not analysis of changed facts. The [map subsystem pass](../../../docs/analysis/resident-disk-member-preflight.md#subsystem-cadence-and-the-next-draft-seam)
  records that seam; do not pretend rendering can already be skipped.
- For changed disk-set output, run one independent final full-media `verify` on
  the final candidate, with original media and isolated private output. Require
  deterministic regeneration, native/vasm identity, every required assembled
  placement and independent re-decode. Its same-revision member receipt need not
  be duplicated by another member-only gate unless a distinct decision needs it.
- Hash-authenticated member mode permits scoped source work and member proof;
  it does not authenticate physical placements or whole-disk equality. Missing
  original media remains an explicit disk-proof limit. For other target kinds,
  follow their existing exact round-trip verifier in the shared interface.
- Review/accept only with the matching receipt and evidence scope. Preserve
  source/rebuild proof separately from original-natural, staged and rebuilt
  runtime evidence. Publish analysis/framework facts and matching generated
  buildable output in their configured repositories; local/private journals,
  media, states and captures stay private. Never broaden an asset policy.

## Opt-in draft snapshots; promotion remains experimental

The [draft trial](../../../docs/analysis/resident-disk-member-preflight.md#opt-in-immutable-drafts)
adds `draft_create`, `draft_query`, `draft_project` and `draft_verify` to the existing
server/API/CLI. The proven synchronous transaction remains the publication default.
Drafts are immutable private journal/metadata snapshots, not another canonical
target or updated accepted C facts. `draft_promote` always refuses in this first
slice, including after a successful private candidate verification.

- Create one coherent batch from exact **parent** catalog contexts. Catalog
  preflight and ordinary journal replay run under the stock owner lock; creation
  does not project/assemble or change stock facts/package. Retain returned parent
  and draft revisions. Only canonical editable analysis owners in authenticated
  member mode are supported initially; embedded views cannot replace owners.
- Query the draft's authored metadata and actions before projection. `accepted`
  stays false. Page the selected metadata field; page zero need not contain edits.
  These queries do not generate new native catalog contexts for pending owners or
  admit code. Commands depending on new types/owners remain a separate boundary.
- Project the immutable snapshot with the existing renderer into private isolated
  output. The stock owner lock is held only for pin checks, not that render.
  `projected_unverified` means neither assembled nor disk-verified. Supply the exact
  returned candidate revision and package hash to a separate `draft_verify`, with
  original media. It uses the existing independent full-media gate, not the
  renderer's analysis conclusion. A private candidate receipt cannot certify stock.
- Check status/attempts before retrying. Immutable-file or parent/source/backend/
  implementation changes refuse work; failures keep their reason and worker PID.
  Do not reinterpret `working` as a completed result after a transport disconnect.
  Do not overwrite a failed projection directory or manufacture a newer receipt.

For long commands, set the CLI's positive finite `--timeout` HTTP wait explicitly;
its default is 180 seconds. This does not change verification or guest-run limits.
Exercise the real HTTP/CLI entry point for concurrency: a direct domain call can
miss an outer request lease. A process restart can invalidate a draft preparation
pin; inspect named component differences, never rebind it to avoid revalidation.
The next correctness boundary is receipt-bound **atomic promotion**, followed by
staged dependent catalogs. Neither a `skip_verify` flag nor copying the private
candidate over stock is supported. Do not add a second analysis server.
Use independent pinned-snapshot inspection while a qualified draft worker runs
when it answers another question. Normal same-owner edits/queries still serialize;
do not promise concurrency through that lock. Long native draft iteration is not
the current default: `draft_query` exposes authored metadata, not an inspectable
dependent native catalog, and `draft_promote` still refuses.

| Role | Supported scope | Boundary |
| --- | --- | --- |
| Analyst | Resident queries; checked normal batches; opt-in immutable drafts | Same-owner mutations serialize. Draft queries expose authored metadata, not newly admitted native facts. |
| Source reviewer / reporter | Pinned exports, retained native snapshots or draft metadata | Identify that revision and evidence class; mutable live files are not a snapshot. Existing progress tools need no assembly rerun. |
| Renderer / verifier | Private draft snapshot jobs can release the stock lock while working | Pin parent, draft, candidate/package and inputs. Normal current-owner `verify` still holds its lock; private success never promotes itself. |
| Runtime investigator | Qualified original/checkpoint suffixes in fresh processes; bounded session-group preparation reuse | Follow the runtime skill. Groups are sequential, not a qualified parallel scheduler or HTTP artifact facade. |

Queries alongside one draft worker are distinct from multiple native workers or
parallel emulator sessions. The latter remain experimental until resource and
isolation trials qualify them. Never share mutable guest state or transfer a
stock receipt to changed source. Keep original-media questions independent of
rebuilding; a changed source binding can still invalidate checkpoint admission.

## Report the checkpoint

State the source chain improved, durable facts, residual risks and exact published
IDs. Use existing `progress_scorecard` / `source_inventory` with pinned snapshots:
separate accepted code, unknown mixed ranges, typed data and intentional assets;
exclude ordinary local/private labels from outstanding naming work. Orphan means
unowned/no known reference, not dead. Show comparable counts and provenance limits,
not an invented completion percentage. Record the next executable action.
