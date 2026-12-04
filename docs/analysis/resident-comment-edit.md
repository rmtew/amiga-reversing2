# Resident Restore: existing authored comment overwrite

Ordinary scoped Restore can reuse the resident native plan for one existing
**authored** comment's text. This is the narrow transaction integration of the
[read-only projection](incremental-comment-projection.md), not incremental type
analysis or a new cache. No request flag selects a trusted or unverified path.

## Staged transition and ownership

Normal command discovery, inspected revision/context, source-window validation
and the target lock run first. The single prepared action must be an ordinary
`create_manual_comment` overwrite. Its canonical `comment_id`, source point,
citation and complete effective authorship fields must match exactly one current
entry. Imported replacements and additions are ineligible. Canonical replay uses
an insertion-ordered map keyed by `comment_id`, so an existing overwrite can
preserve position and provenance while appending a new immutable journal action.

Eligibility only extends the existing native borrow through staging. The normal
candidate copies declared state, verifies that replay reproduces its preimage
metadata, appends/replays the action and refuses blocked projections. The native
comment projector then receives that **actual staged effective metadata**, with
no normalization of authorship, suppression, order or provenance. It must still
prove that exactly one existing nonempty comment text differs, all other metadata
and compiled policy remain fixed, and the rendered boundary is unique. It uses
the member's persisted output policy, as the full projection does.

The owner remains under the same target lock. Both success and fallback release
the native preimage before any full candidate analysis or assembly. Exceptions
also release it. The temporary projection owns only its copied presentation rows;
no mutable semantic graph or foreign target/revision is borrowed into the new
owner. Atomic publication, journal history, revision checks and native/vasm
verification remain unchanged. The stored metadata contains the real authored
comment and its provenance; no synthetic comparison document is installed.

## Decisions and independent proof

| Case | Decision |
|---|---|
| One existing authored text overwrite, exact staged/native proof | Use the immutable view |
| Added, removed, moved, imported replacement or multiple actions | Full path |
| Ambiguous/deduplicated policy comments or unsupported row boundary | Release preimage, then full path |
| Type, owner, label/interpretation, seed, output policy or execution-view change | Full path |
| Wrong/missing bytes, stale revision/backend/implementation | Existing authentication/refusal rules; never bless a view |

The generic projection remains strict; journal authorship is not an exception to
its rules. A duplicate imported/authored text can compile into one policy comment
before editing and two afterward. The integration regression checks this actual
case falls back and preserves both observations.

`workflow_profile.comment_projection` records eligibility, actual use, fallback
reason, native CPU-clock projection time and wall time for admission/projection.
The existing action-preflight, candidate-projection, assembly and operation spans
remain separate (and nested, not additive). The legacy preimage-release flag
refers to release before full native candidate construction; an eligible comment
can retain its preimage during **metadata** staging and view creation.

A view is not a semantic-analysis or disk-verification receipt. Member mode still
assembles actual candidate source with native and vasm and reports media not
checked. The final full-media `verify` independently reconstructs all native
packages, compares them with the published candidate, assembles required members,
installs every placement and independently re-decodes it. It cannot consume the
candidate's view as its analysis conclusion. The real FoFT measurement and proof are recorded below and in the
[filtered receipt](../validation/foft-resident-comment-edit.json).

## Measured normal FoFT transaction

The ordinary HTTP Restore command overwrote the existing authored comment at
source `$18EBE` (runtime `$196BE`), clarifying the signed bounds in
`ClipLine_X26To295_Y16To127`. Only its text changes; the canonical citation,
source point, provenance, other facts and all 37 assets remain identical. The
new revision is `01fc3b92558af6c7d9c99cbf81d683db39d583374eb889c8e4908e78f6e64686`.

| Measured operation/component | Seconds and clock |
|---|---:|
| Initial owner construction, once | 474.939 server wall; 466.958 native source CPU |
| Normal warm edit, end to end | 41.943 wall |
| Cached action preflight | 4.970 wall |
| Candidate package projection | 12.998 wall |
| Admission and native view within projection | 12.811 wall; 8.540 native view CPU |
| Candidate native/vasm assembly | 1.814 wall |
| Independent clean final verification | 501.280 wall |
| Clean main source analysis within that verifier | 470.701 CPU |

These scopes differ and some are nested: this is not a 1.8-second edit or a
comparison of two whole identical commands. The full verifier rebuilt the actual
changed metadata independently and matched every candidate package, then checked
native/vasm bytes, all four direct plus one embedded placement, independent
re-decode of 287 sectors and the original-identical IPF. Matching semantic counters
are retained as diagnostics, not offered as a dependency fingerprint or substitute
for independent rebuilding. The one final gate was not followed by duplicate
member-only verification.

One read-only client was reconnected to correct supporting references before any
mutation; its native server preparation continued and was reused, not restarted.
The resumed read's 405-second wait is therefore not a second cold construction.
There were no target mutation retries. A generic policy-selection fix during the
run chooses the member's persisted asset threshold; both member/package values
are 256 in this FoFT case, so the recorded native call is identical. The final
generic selection is checked separately by a regression.

The focused suite passes 99 tests, including actual duplicate-origin fallback,
staging-failure release and refusal of an older receipt for the new revision.
The standard Restore UI/CLI/MCP route and verification contracts remain in use.
After an edit, the old owner is retired; no new semantic artifact is fabricated,
so a later native inspection can require preparation at its new revision.

## Next semantic boundary (not implemented)

Type edits still rebuild. The clean reference measured 73.630 CPU seconds in typed references (57.841
in the nested callback/solve region), versus 8.058 in typed graph preparation.
The broader platform pass is 89.016 seconds. These overlap, and the callback/control-proof convergence loop is not completely
timed. The first useful boundary to measure is an unchanged routine's CFG and
callee/typed-input dependencies within those passes, including reverse callers.
Accepted starts, required labels, typed roots, summaries and policy/settings must
be fingerprinted; unknown closure invalidates the product. The required-interior-
label control demonstrates why unchanged instruction bytes cannot pin accepted
code. No type shortcut, persistent cache, serialization or second daemon is part
of this change.
