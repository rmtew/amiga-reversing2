# Current Restore latency checkpoint

Historical measurement at `4e9032a0`. Follow-up: [owned publication outcome and matched timings](restore-publication-outcome-v1.md); the 250 ms gate remains red.

Production remains at `860fe9b3`; only the harness changed. Native `76e49a95…`, Python 3.14.10, 5 CPUs. This is a fresh public opt-in **nominal field+note** workflow, not full replacement qualification. No production timing patch, native rebuild, full correctness rerun or default change.

Each table cell is **median / maximum ms**, n=5. Every primary response had the saved revision in both the rendered source row and actual outgoing references. The clock includes submit, observed completion and both real views.

| Cohort | Mutable idle | Mutable peer load | Pinned idle | Pinned peer load | Useful peer overlap mut / pin |
|---|---:|---:|---:|---:|---:|
| Raw0 | 146.7 / 200.9 | 168.5 / 196.9 | 64.9 / 72.5 | 85.0 / 92.1 | 5/5 / 5/5 |
| Raw64 | 139.0 / 154.3 | 171.9 / 178.6 | 68.0 / 79.5 | 94.5 / 112.9 | 4/5 / 5/5 |
| Disk0 | 170.1 / 174.0 | 194.9 / 220.1 | 88.7 / 114.2 | 105.5 / 107.2 | 4/5 / 5/5 |
| Disk64 | 157.9 / 159.8 | 172.4 / 228.2 | 90.9 / 95.5 | 106.2 / 108.2 | 0/5 / 5/5 |
| Disk owner64 | 157.3 / 299.1 | 212.3 / 215.1 | 84.0 / 88.7 | 105.3 / 114.5 | 3/5 / 5/5 |

**The 250 ms gate is red: 100/100 readbacks were correct, but one mutable disk-owner64 idle sample took 299.1 ms.** It was an ordinary measured sample after the authority transition and warm-up, not reclassified setup. The first four final cohorts had maximum 228.2 ms; the initial 80 had maximum 230.0 ms and remain diagnostics because the old check could find the new name only in references. Final 100 require actual rendered source row text/comment separately from reference items. No samples were removed or retried to improve latency. Pinned raw means sealed tool with mutable original; pinned disk explicitly uses the existing media+tool lease.

**Concurrency is not uniformly qualified.** 41/50 useful peer reads finished before a subsequent normal job status reported running. Nine peer reads refused stale current; none were retried or converted to frozen/current success. Mutable disk64 had 0/5 useful overlaps in the final cohort. These offered-load primary timings are not successful concurrent-view qualification. There were no gate waits. Correctness baseline 47/52 and the two broader identity reds are unchanged.

Cold costs are separate: fresh server startup 205–322 ms, normal stdio startup 717–917 ms, first exact access 136–253 ms, then first selected source+references 18–105 ms in the final observations. These are single observations per mode/cohort and warm OS cache, not a cold-save distribution. Pinned owner64 first exact access is 252.8 ms, also not rounded into a 250 ms pass; startup through first views exceeds 250 ms throughout. The warm-server one-shot source-only metric is not credited as both views. Reference-read microseconds in the composite mode are dictionary selection; real reference work is inside the shared inspect request.

The separate CPU/wall traces show native calls around 3–7 ms and three durable barriers around 1.4–4.3 ms. They preserve DATA sync→pending HEAD sync→fresh check→replace→directory sync. Fifty-three reservations are not fifty-three fsyncs. Mutable loaded-tool checks account for substantial CPU across independent request/worker/view lifetimes; do not sum overlapping threads or treat required late checks as duplicates. Setup decoder-pin checks are kept and identified separately.

The clearest ownership issue is after publication. The same disk worker frame is published at generation 340/342 and exits at 351/354. Its file/extent counts remain stable, but reopening the committed owner advances consumption, so the exit guard correctly runs again. The high-level post-save checks took roughly 13–20 ms mutable and 1.7–3.2 ms pinned. That is a bounded opportunity, not a proposed 250 ms rescue.

**Next architecture candidate:** return one complete operation-owned published outcome from the existing atomic publisher, rather than resolving/reopening Current solely to build completion metadata. Own the exact owner/project pins, effective parent, action/authority and complete result fields before sealing; keep the reply explicitly non-current. Retire the post-commit Current reconstruction only when normal save/inverse, rebase/conflict, mutation, cold pins and independent bytes prove parity. The deciding test forbids new same-frame reads after durable publication and requires generation to remain published without resetting it. A missing field is a producer gap, never an empty/default value. All actual final checks remain.

No implementation is justified as a fix for the tail without causal evidence. Current reads crossing HEAD must still refuse; explicit held views or counted refresh need their own normal-client qualification. The proposed outcome boundary cannot by itself qualify mutable-disk concurrency, rich shared edits, cold startup or full replacement. The 299.1 ms sample returned pending at 56.9 ms, observed completion at 252.1 ms and both views at 299.1 ms. Its 195.2 ms post-submit wait is not partitioned into producer/authentication/publication for that exact sample; parent aggregate CPU is not solver CPU. A separate idle owner64 trace took 172.1 ms and did not reproduce it. Its 13.7 ms post-save check is insufficient to explain the 49.1 ms budget excess. No blame is assigned to host variance or owner scanning. If late-mutation observers require post-commit consumption, the candidate must retain that guard or be rejected.

Complete sample tails, captured source/reference rows, cold costs, event order, exact frame identities, work counters and provenance are in [the JSON receipt](restore-current-latency-v1.json). No global 250 ms, cache-locality or memory-copy claim is made.


Reproduction uses the repository Python and fixed source/native pin; these are measurements, so a fresh run is new evidence, not a replacement for a recorded tail:

```sh
PYTHONPATH=. python -m pytest -q tests/test_restore_current_latency.py::test_current_normal_latency_baseline --junitxml=warm.xml
PYTHONPATH=. python -m pytest -q tests/test_restore_current_latency.py::test_current_append_causal_trace --junitxml=trace.xml
RESTORE_CURRENT_TRACE_WORK=1 PYTHONPATH=. python -m pytest -q 'tests/test_restore_current_latency.py::test_current_append_causal_trace[disk64-mutable]' --junitxml=work.xml
```

The final source-validation run is at 6583e0ac; the added existing owner64 cohort is at 2d79f296; the owner64 causal discriminator is at a5444d31. Only test harness code differs; production remains 860fe9b3 and the native engine is unchanged. Initial observation overhead, frame-ID diagnostics and work-counting runs are separated from the unprofiled warm samples. The native build retains its existing TRACK_ALLOCATIONS counters.
