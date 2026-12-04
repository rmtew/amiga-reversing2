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
untimed discovery work. Its iteration count and aggregate cost have not been
measured, so the 91.504 s final pass is the largest **exposed** stage, not an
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
