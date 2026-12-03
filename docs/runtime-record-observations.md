# Member-scoped runtime record projections

`runtime_record_observation.MemberRecordCatalog` interprets an existing bounded
capture using the selected member's canonical declared types. It is a read-only
projection, not a new analyser, receiver seed, pointer dereference, code admission
or disk verification route.

Construct it with a loaded disk-set owner, logical member ID, actual full
analysis-owner input file and expected revision. Normal `analysis_values` checks
the file's size and SHA-256, including embedded view identities. The canonical
analysis metadata supplies the type; schemas cannot be supplied by the capture.
The owner revision and real input bytes are checked before and after projection.
A standalone child cannot substitute for the full owner of an embedded member.

```python
catalog = MemberRecordCatalog(owner, 'music-5', owner_input, revision=revision)
voice = catalog.capture(phase, 'Bank5Voice', 'a3',
                        ('update_callback', 'instrument_pointer'))
placement = catalog.locate(voice['address'], 'Bank5Voice')
```

The phase must carry the matching loaded member, analysis owner, revision and
positive load epoch, plus its fresh owner-code match. Its register-relative reads
must cover the declared width exactly once with actual bytes. Missing bytes,
digest assertions, wrong member/owner, stale revision, ambiguous reads and
wrong widths fail. This does not independently authenticate the whole session;
consumers still check its original-media/load receipts and scenario provenance.

The projector handles flat BYTE/WORD/LONG fields. A larger record may compose
up to sixteen existing reads of 1..64 bytes, within the public API's unchanged
1,024-byte total ceiling. Fragments must have the same captured register root,
correct effective addresses and complete nonoverlapping coverage of the requested
record view. Read order does not affect byte order. Gaps, duplicates, partial
overlaps, overreads and another register's matching address cannot fill the
record. Unrelated nonintersecting reads may coexist. This adds postprocessing
coverage, not larger runtime reads or additional capture permissions.

It does not flatten inherited, nested,
array-valued, overlapping or contradictory fields. Values are unsigned big-endian
quantities; signed interpretation needs separate evidence. Pointer kinds and
address domains remain as declared and pointer values stay numeric. Unknown
in-record gaps are retained as explicit offset/length/hash spans, not strings or
guessed fields. Only selected named fields enter the projection; raw captures
remain private. Schema and whole-record digests retain provenance/comparability.

`locate` checks actual starts against declared custom-struct bindings and their
count, stride, extent and member source window. It uses arithmetic, not scanning
pointer-looking values or expanding every record into separate facts. An
embedded member keeps its owner bias and bounded logical view. Ambiguous or
incompatible bindings are refused. A matching declaration is not a proof of
allocation, continuous lifetime, alias exclusion or callee preservation; the
result explicitly retains those limits.

The FoFT bank-5 consumer joins the observed A3 receiver to its existing four-row,
40-byte voice binding and the A2 header to its existing seven-row, 28-byte
instrument binding. It then uses the existing base-relative interpretation and
assembly asset inventory to check the sample extent. This reuses source types
rather than copying offsets from the incompatible initial bank-9 player.

The FoFT original-media adapter also saves the actual returned partial scenario before
attempting terminal identity. A retired root mapping is still rejected; that
rejection no longer discards an earlier negative observer result. No unverified
fallback payload or replacement code admission is introduced.

The split-record regression reproduces the old 64-byte projection rejection
against pinned preimage `6db12301`. Positive coverage includes an independently
scoped 71-byte record with its tail field and unknown gaps, reversed fragment
order, nonzero view offsets and the existing 16×64-byte ceiling. Negative cases
reject missing bytes, digest substitution, holes, overlap, duplicates, wrong
addresses/register roots, overreads and excess budgets. Existing one-read FoFT
note evidence reproduces identically after the change. The affected suite passes
1,652 cases, with two optional skips and the separately recorded missing-plan
case excluded; this projection change claims no new runtime or disk coverage.
