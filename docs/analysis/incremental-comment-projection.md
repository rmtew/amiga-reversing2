# Bounded incremental presentation experiment

The subsequent [resident Restore integration](resident-comment-edit.md) now uses
this primitive for qualifying existing authored overwrites. The measurements and
unintegrated status below describe the original experiment.

This experiment reuses one immutable native source plan for one existing authored
comment's text. It is a low-level read-only projection, **not** an incremental
Restore transaction, new semantic artifact or acceptance receipt. Production
Restore continues to construct the changed candidate fully. Type analysis is
unchanged.

The [retained stage profile](native-analysis-stage-profile.md) exposes expensive
typed-reference solving and an unmeasured proof-discovery loop. The public
listing artifact retains the finished source analysis and render plan; it does
not retain the convergence loop's decode/fact/lookup/arena state. There is no
proved cross-edit dependency closure for those expensive type-dependent products.
Rather than reuse them by byte identity, this first experiment takes the narrower
complete frozen plan as its reusable product.

## Sound boundary

`CListingArtifact.comment_projection_payload(candidate_metadata)` admits only
one existing entry-comment text replacement. Other metadata, comment addresses,
order and provenance must remain identical. It retains the actual input document
and source hash at construction, checks for changes during construction, requires
the loaded backend identity and rechecks source bytes. It then independently
compiles baseline and candidate policies with the existing native metadata codec.
The compiled policies must differ only in the corresponding one comment text.
The exact original metadata encoding is retained; duplicate JSON keys cannot
serve as a projection baseline. Loaded Python code and the process environment
are also pinned conservatively; environment values are not serialized.
This catches loader deduplication across duplicate comment origins; a JSON text
diff alone is insufficient.

The native view requires exactly one matching policy comment and one matching
rendered row at the unchanged source boundary. Interior comments without that
row provenance require a rebuild. Only a copied row array and changed comment
line are owned; all other plan data borrow the live immutable artifact during
emission. Byte offsets are recomputed, line counts and source ranges remain
unchanged. The view emits source/package and disposes its temporary storage. It
does not modify the base plan, its semantic analysis or any target/journal.

| Change | Result |
|---|---|
| One existing comment text, same compiled location/order/provenance | Frozen presentation view, subject to row proof |
| Comment location, addition, deletion, provenance, duplicate-policy effect | Full analysis required |
| Type, range owner, register seed, interpretation, module or source/output settings | Full analysis required |
| Source bytes missing or changed, including same length | No projection; full authenticated preparation required |
| Engine/backend replaced under a loaded artifact | Stale-backend refusal; restart required |
| Different target/revision/context | Existing Restore identity/owner rules still apply; this view is not an owner receipt |

No artifact snapshot, serialization cache, second daemon, inference exception or
verification-policy change is introduced. A view cannot establish natural game
reachability, disk placements or source-rebuilt runtime parity.

## Parity experiment and adoption boundary

Synthetic cases compare complete canonical analysis, source and native package
against an independently constructed changed artifact, preserve the original
plan, and cover instruction/data boundaries, interior fallback, wrong/missing
bytes, engine freshness and metadata/policy changes. The private FoFT experiment
uses the current authenticated main member and a single source-backed line-clipper
comment clarification. It compares full semantic outcomes, canonical source and
native package before independently assembling the projected package and checking
all disk placements. Original media, member bytes and captures stay private.

The [filtered receipt](../validation/native-comment-projection-experiment.json)
records the successful FoFT comparison. All canonical analysis outcomes, inline
source and native package match an independently constructed changed artifact.
The projected source assembles exactly with both native and vasm; four direct
plus one embedded placement independently re-decode to an original-identical IPF.
All 37 assets are unchanged (32 projected main assets compared directly; the
other member packages retained). The candidate is an explicitly private metadata
experiment, **not** a new accepted annotation revision. No export is changed.

| Measured component | Wall seconds |
|---|---:|
| Cold baseline preparation | 453.458 |
| Warm view including then-current compiled-policy guard | 12.013 |
| Independent changed preparation | 454.970 |
| Baseline canonical-outcome export/hash | 64.304 |
| Assembly within the experimental media gate | 1.498 |
| Experimental whole-media gate, including assembly | 10.905 |
| Separate final compiled-policy admission control | 3.762 |

These are component measurements, not a production warm-edit benchmark. Native
projection's nested CPU-clock counter is 8.669 s. Later Python freshness/encoding
guards were verified separately; no extra full native run was performed for those
strictly constraining checks. No serialization/load path was used. Remaining
reference comparison work was not fully partitioned, so do not sum this table
into a complete turn duration or add the separate admission control to warm time.

The final focused Python suite passes 154 tests, and both native interior-label
controls pass. The first harness attempt incorrectly compared inline source to
the packaged INCBIN listing after 466.039 s preparation and 7.816 s projection.
It established no parity; that failed retry is retained separately. The corrected
attempt saved intermediate results and compared like-for-like. No target edit
was retried or accepted from the incomplete attempt.

Normal scoped editing currently releases the pre-edit native owner before
candidate journal replay and metadata projection. It also records authorship and
may reorder/supersede imported comments. This strict prototype deliberately does
not reinterpret those changes as a text-only diff. Adopting reuse in Restore
requires a checked transition from the pinned owner to the staged effective
policy, retaining the owner only until projection or fallback and preserving all
revision, journal and source/assembly gates. Unknown closure takes the full path.
That integration and reuse for **type** edits are not delivered by this experiment.
An independent final verifier must continue constructing its own analysis and
checking physical writes; candidate speed cannot replace that conclusion.

The required-interior-label negative control extends the existing native
`facts_v2_records_mid_instruction_required_label` fixture: the same section bytes
accept three instructions before adding an ABS32 relocation and only one after
its required interior label demotes the overlapping instruction. Its companion
`facts_v2_asm_source_allows_demoted_interior_label` checks raw preservation and
label emission. This is relocation/module evidence, not a claim that any
arbitrary named label is an admitted control target. The Python projection also
explicitly falls back for added label metadata on unchanged bytes.
