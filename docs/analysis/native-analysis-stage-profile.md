# Native analysis: retained stages and the next reuse boundary

The Fusion edit retains existing numeric native counters without another native
run or another cache. Inspection and candidate profiles carry authenticated
source, metadata and loaded-backend hashes. A reused owner reports its original
construction profile, not work repeated by the new request. The independent
final regeneration constructs its own artifact and reports its own counters.
The counters are diagnostics and cannot satisfy verification policy.

## Measured real edit

| Operation | Wall time | Native preparation / source time |
|---|---:|---:|
| Initial inspection | 475.015 s | 467.713 s preparation |
| Same-revision edit preflight | 6.624 s | resident artifact reused |
| Changed candidate projection | — | 537.081 s projection; 1.944 s assembly |
| Independent final whole-media gate | 505.669 s | 476.383 CPU-clock s source; 0.003 s emission |

Fine counters were not retained for the already completed inspection/candidate;
those runs were not repeated to manufacture a breakdown. Source bytes are the
same across this edit, but metadata changes from `1bbe865ef98bac402aea8b7192049fecdc168d6d5be9e5d8ae1387731fe51857`
to `4014de5464904a556af33fe07d83f5db1e984298de85a0f7d662260886007880`.
The final receipt pins the loaded backend and all three input identities.

Final native counters use CPU `clock()`, are nested and do **not** completely
partition source time. Exposed platform analysis is 91.504 s, including typed
references 77.343 s and a callback/solve/proof region 56.658 s. Render IR takes
30.422 s; source-analysis construction/finalization take 13.376/19.659 s.
The fixed-point accumulator is 14.319 s and seed setup 0.019 s. Do not add these
nested values or assign the remaining source time to decoding.

`decode_seconds=0.000003` measures IR section setup, **not** all instruction
decoding. Actual decoding is lazy inside reachability. `source_render_seconds=0`
also does not mean rendering is free. See `m68k_facts_v2` construction in
`src/m68k_analysis_facts_v2.c`, section setup in `src/m68k_decode_ir.c`, and
`listing_artifact_build_analysis` in `src/platform_file_lib.c`.

## Concrete unmeasured work and incremental experiment

`collect_control_read_proofs` creates a render lookup, runs platform passes with
null profiling stats, collects proofs, then destroys the lookup. Callback
discovery invokes it inside a convergence loop. Later final rendering runs the
platform pass again with stats. The existing fixed-point accumulator omits that
untimed discovery work. At that checkpoint, its iteration count and aggregate cost had not been
measured, so the 91.504 s final pass was the largest **exposed** stage, not an
attribution of the entire 476 s.

A bounded next experiment should record aggregate time, iterations and dependency
fingerprints for that proof loop during a real changed edit. Reusing a stable
phase product requires identical accepted starts, facts, policies, labels,
backend/settings and relevant dependency closure, plus valid arena lifetimes.
Discovery and final label materialization can change those inputs; equal source
bytes alone cannot justify reuse. No exact redundant substage is established by
this measurement, and production still performs full changed-candidate analysis.

For incremental reuse, an annotation-only change may invalidate naming/rendering;
a range owner or register seed can invalidate reachability and downstream proofs;
input bytes, module/layout, engine/backend or analysis settings invalidate every
product that depends on them. Unknown dependency closure must choose the full
path. A representative changed revision must match a clean independent analysis,
generated source and both assembler outputs before any performance claim. The
whole-media verifier remains independent of candidate conclusions.

This pass adds diagnostic retention only. It claims no incremental speedup. The
[actual source batch and verification](foft-fusion-effect-data.md) records the
separate build, placement and provenance results.

The subsequent [bounded comment-view experiment](incremental-comment-projection.md)
proves reuse of the finished immutable plan for one presentation-only metadata
change. It does not yet reuse type-dependent convergence state or alter the
normal Restore transaction path.

The [resident comment transition](resident-comment-edit.md) subsequently integrates
that primitive for a strict existing-authored overwrite. Other edits and the final
independent verifier still construct full analysis; no type graph is cached.


## Measured control-read discovery in a real record edit

The [installed-system record slice](foft-installed-system-records.md) uses the
new additive [control-proof diagnostics](control-proof-discovery-profile.md).
No extra FoFT cold run was made merely for timing. In the independent final
run, native source construction takes 522.318 CPU seconds. Converged control
discovery takes 337.579 seconds, including 330.668 in three proof-collection
passes: about 63% of source CPU time in that nested collector. The six pointer
and 180 selector proofs are summed work counts, not unique facts or code edges.
The later final platform pass is separately timed. Counters still do not form a
complete partition and must not be added indiscriminately.

The [receipt](../validation/foft-installed-system-records.json) retains initial
inspection, owner candidate, later inspection, record candidate, name-upgrade
inspection/candidate and independent-final profiles. Source bytes remain pinned;
metadata differs where the record interpretation changes. Candidate and final
record source/metadata/backend hashes match, and the final packages and both
assemblers independently reproduce the original bytes. Timing variation between
these runs is not attributed to an optimization.

The next inspection of the published owner repeats native preparation despite
matching the prior candidate's **recorded** source, metadata and backend hashes:
533 seconds wall, after the candidate's 443-second projection. Both subsequent
mutations reuse their own inspected preimage normally. This identifies concrete
work to remove, but those three hashes alone are not a complete artifact key.
A safe candidate-to-resident promotion would need committed owner/revision,
package, source context, source/metadata paths and bytes, implementation/backend,
renderer/settings checks under the existing owner lock. In particular, the
candidate artifact's staged metadata path and lifetime must be rebound safely
after atomic publication; keeping a pointer to a deleted staging tree is not
reuse. No promotion, second server or persistent cache was added here.

For semantic type incrementality, `collect_control_read_proofs` still consumes a
whole temporary lookup, accepted starts/facts, labels, typed roots and callee
summaries. The loop changes reachable inputs before later label materialization.
There is no checked per-routine input/callee dependency product or proof that a
changed type's effects cannot escape its roots. That is the first missing
semantic invalidation boundary. Required interior labels can withdraw accepted
instructions even with unchanged bytes (`demote_required_label_conflicts` and
its existing synthetic regression). Until dependency closure and clean parity
are established, changed types continue through full analysis. The strict
existing-comment path remains the only integrated shortcut for changed metadata.

## Unchanged post-edit preparation is now retained

The next real colored-point edit demonstrated a narrower solution than semantic
incremental analysis. Its changed candidate used 460.975 s for full projection
and 1.882 s for assembly; ordinary action preflight reused the preimage in
11.995 s. After atomic acceptance, inspection of that exact candidate's new
revision took 9.277 s with no native reconstruction. Its source, metadata and
backend hashes match the candidate profile exactly. The cold initial inspection
was 528.221 s. These are different operations, not a claimed change to analysis
of typed metadata or a repeated cold benchmark on the changed revision.

The [existing resident-owner contract](resident-disk-member-preflight.md) now
covers that final-input lifetime. Changed candidates and independent final
verification still do their own work. The native discovery/dependency boundary
for semantic type reuse remains open; no frozen interpretation is carried across
a type change. See the [receipt](../validation/foft-colored-point-renderer.json)
for command-level timings, scope and final independent proof.
