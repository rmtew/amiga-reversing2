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
