# Static reconstruction publication maps

The F.O.F.T. source publication uses existing native facts and metrics. No new
analysis engine, service, dependency or CI job is involved. A private isolated
verifier calls the canonical `disk_set.execute_owner` full-media operation under
its normal target lock. An opt-in `observe_listing_artifacts` callback serializes
the same artifact already constructed by regeneration. The default projection
and prepared-artifact transfer behavior are unchanged. Serialization failure
aborts the operation; a partial capture cannot become an accepted report bundle.

```sh
python -m amiga_reversing.tools.reconstruction_snapshot \
  --target amiga_raw_foft --request "$PRIVATE_VERIFY_REQUEST" \
  --snapshots "$FRESH_PRIVATE_SNAPSHOT_DIR" --result "$PRIVATE_RESULT"
python -m amiga_reversing.tools.reconstruction_report \
  --bundle "$PRIVATE_SNAPSHOT_BUNDLE" --preimage "$PRIVATE_PREIMAGE_DIR" \
  --analysis-commit "$EXACT_ANALYSIS_COMMIT" --receipt-url "$PUBLIC_RECEIPT_URL" \
  --previous "$PRIOR_PUBLIC_SUMMARY" --publication-date "$RECORDED_ISO_DATE" \
  --output "$TARGET_EXPORT/foft-sps0613"
python "$TARGET_EXPORT/build.py" --target foft-main --vasm "$VASM"
```

The request must pin the current revision and use `input_mode: media`, original
media paths, canonical member and a fresh private output. This is independent
verification, not another accepted-facts owner. It runs the ordinary journal,
regeneration, native/vasm, placement and re-decode checks without a skip flag.
No emulator run is implied. The member-only receipt remains insufficient.

For a frozen **already accepted** source checkpoint, `--pinned-owner` is an
opt-in alternative. Also supply `expected_source_package_sha256` in the private
request. Under the live owner lock it checks the revision/package and referenced
facts, then uses the existing owner-copy routine. The normal full-media verifier
locks that private copy, allowing live read-only catalog requests. It checks the
same live subject, backend/settings, loaded implementation and framework commit
again before accepting the retained bundle. Changed inputs leave a diagnosable,
nonaccepted bundle; there is no draft restaging, projection or promotion.
The returned proof identifies the exact current subject but installs no receipt
in the stock owner store. It does not change the existing review/accept policy,
and a member receipt still cannot supply disk proof. The default stock verifier
continues to hold its normal live-owner lock. Keep analysis read-only during a
publication gate; concurrent accepted edits deliberately make the pinned result
stale. See `tests/test_pinned_owner_verification.py` for concurrency and refusal
controls. Measure useful work and query completion during the actual source
gate rather than repeating native analysis for a timing trial.

The report reads hash-bound snapshots without invoking an analyzer. Its four
byte categories use deterministic precedence: packaged assets, accepted authored
record layout, other accepted ownership, unclassified. Overlapping native data
and text remain in the summary as provenance rather than inflating totals.
Recognized code stays in the limited-semantics category regardless of its name;
record layout is not proof of complete behavior. Primitive-only versus fully
understood semantics remains unavailable where the native metrics lack it.

Tiles cover 1,024 source bytes, including exact short tails. Every nonzero
unclassified share has a corner marker and a Markdown address-detail link.
Embedded/shared member views do not add bytes to canonical-owner totals.
Native CFG no-inbound lists are separate and do not mean dead or unexecuted.
Every SVG contains its own labeled swatches and corner-marker key; the README
also links accessible exact ranges. The native `labels.generic` column is
"Generic labels": it includes ordinary generated branch/fallthrough labels and
must not be compared to the older filtered naming-candidate population.

History separates owner bytes minus native unknown, supported record-layout
bytes, intentional assets and native unknown bytes. These series overlap; they
are not additive evidence of complete understanding. Reviewed-source bytes stay
unavailable instead of being inferred from names. Each series scales its actual
values, can decrease, and leaves gaps for missing or incompatible evidence.
Recorded ISO dates space the x-axis when all dates are available and differ;
otherwise it explicitly uses revision order. Never invent an old publication date.
The exact preceding report may supply its missing record/asset summary; older
points without those retained facts stay unavailable. Release and runtime proof
remain separate from these static series.

The first qualified checkpoint has no exact immediately preceding full native
snapshot: its per-publication gap/block/label deltas are unavailable. The
retained pre-edit profile is only an instruction-count control. Subsequent
exports may supply `--previous` with the prior public summary only when it
matches the pinned pre-edit revision; payload, analyzer, metric and map-policy
identity changes make explicit history breaks. Keep native snapshots private for
that reuse, and never perform another render merely to fill a missing tally.

Focused controls cover partial tiles, overlap, aliases, history, relative links,
changed snapshot hashes, observer cleanup/transfer, wrong same-size input and
member-scope refusal. The existing no-build pinned F.O.F.T. fixture additionally
checks 523,050 unique owner bytes, 511 tiles, the 49-tile music-9 view, tiny gaps
and 75 bytes of text/data overlap. Actual revision-bound proof and counts belong
in the source publication's validation receipt and exported README, not this guide.

## Opt-in source index and static viewer

`reconstruction_source_index` reads the same hash-bound retained bundle. It does
not construct a native artifact, parse listing text for addresses or admit code.
It binds canonical source bytes to an immutable target-repository listing commit,
allowing only the established SDK include normalization. Curated entry blocks
come from accepted native CFG blocks; data bounds come from authored layouts.
These are partial relationships, not next-label routine extents or a new engine.
Shared entries may join multiple groups, but unioned owner ranges count once.
Unassigned is separate from unknown, and embedded music-9 stays a Main alias.

```sh
python -m amiga_reversing.tools.reconstruction_source_index \
  --bundle "$PRIVATE_SNAPSHOT_BUNDLE" --canonical-root targets/amiga_raw_foft \
  --listing-root "$TARGET_EXPORT" --listing-commit "$IMMUTABLE_LISTING_COMMIT" \
  --curation recipes/foft/reconstruction-groups.json \
  --output "$TARGET_EXPORT/foft-sps0613/reports/source-index.json"
```

The current bundle did not retain post-package line maps. Native row IDs and
per-row byte extents are not final file-line numbers after INCBIN packaging and
SDK normalization. Missing mappings remain explicit. The first exact anchor is
the independently checked `GalaxyMapBeginFrame` label at line 21508 of listing
commit `aab23f7b66781e4eb12661c87369e8c1839b001d`; export checks both its whole-file
hash and literal label line. This anchors the label only, not a whole routine.
A bounded 61-line context is derived from those exact public bytes, separately
hashed and numbered. No assembly is split into replacement listing files.
The browser checks the excerpt digest before rendering it as text and provides
the immutable Raw link/full-listing fingerprint. It never equates that excerpt
check with a fresh full-file browser hash or a runtime observation.

Source publication and index sealing are separate Git objects to avoid a
self-referential hash: commit the verified listing/maps first, then pin that
commit in the index-only follow-up. Both may be pushed together as one normal
fast-forward. Viewer-only updates retain the listing/facts pin and do not create
a native progress point or rerun the media gate. A new listing needs a newly
checked index; mixed report/index revisions refuse rather than display stale
proof. Exact automatic line maps need post-package emitted-line provenance,
including coalesced assets, multiple/empty mappings and include normalization;
that metadata must be retained during a future already-required render, not by
another analysis run solely for this viewer.

The plain HTML/CSS/vanilla-JS viewer uses these public reports. Pages must serve
only the explicit report/viewer whitelist on a dedicated branch, never the
whole target tree or private native snapshots. Its source windows are small
public assembly excerpts; ROM/media, raw states and traces remain private.
The existing static README remains the noninteractive entry.

A dependency-free smoke driver uses an already running headless Chromium CDP
endpoint (no game runner or browser daemon is added):

```sh
node tools/check_reconstruction_viewer.mjs "$VIEWER_URL" "$PRIVATE_UI_OUTPUT" \
  http://127.0.0.1:9339
```

It exercises desktop/phone layout, the real large Main anchor, keyboard/touch,
shared/unassigned cases and alias counting. The source-index tests separately
reject wrong same-size bytes, stale anchors, ambiguous/unaccepted ownership and
member receipts presented as disk proof. UI results are not source reassembly
or original-game reachability evidence.

The report entry point optionally accepts `--export-repository` pointing at the
public exports checkout. It joins prior committed `foft-sps0613/reports/summary.json`
objects by the exact Main identity and facts revision, then records the export
commit, UTC committer timestamp and source-package hash on each history point.
This reads retained Git metadata only; it does not analyze, render or rebuild.
The graph uses elapsed seconds within the UTC time range and keeps comparison
breaks. A new export's own commit is not yet known: its time remains pending and
that point stays in the table, unplaced on the time axis until the following
ordinary publication. No self-referential commit or invented time is recorded.
