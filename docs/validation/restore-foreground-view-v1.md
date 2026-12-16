# Exact-current and held foreground views

Production **ebf180d5**, parent **4e9d18f8**, unchanged native **76e49a95…** and vasm **413e2840…**. Fresh disposable public/synthetic append fixtures only. Retained as an **explicit non-current held-view capability**, not a fix for exact-current refusals or a uniform latency/overlap improvement. Defaults, writer, storage and integrity policy are unchanged.

## What the refusals mean

All nine prior refusals were `HEAD moved during current inspect`. The existing inspector already constructs actual source and outgoing references from **one selected Current and one operation frame**, then checks logical HEAD, exact physical generation and actual consumed inputs. There is no selection/read split to remove. A concurrent publication makes that exact-current request genuinely stale.

The new contract stays in the existing normal CLI/MCP/server inspector:

- Default current requests retain their old reply shape and final current check.
- Explicit `read_scope=current` also returns the exact committed `definition_root_pin`, with `current_evidence=true` as of the final check.
- Explicit `read_scope=held_revision` requires that pin plus its matching `expected_revision`. The existing committed-root reader selects precisely that generation. Source and the existing first25 outgoing-reference page both return `current_evidence=false`, `evidence_scope=held_revision`, and the same exact pin. It cannot substitute latest, accept a detached root, or change admission/authority.

One shared final guard retains original/tool/project-input and consumed-extent authentication. Held views omit only the HEAD-currency assertion they do not claim. The final shared read lock remains, so this is **not lock-free foreground access**. Pins are passive request data; no Current, lease or read set is retained across requests. There is no cache, second reader authority, automatic refresh or retry. A held view grants no stale write authority; existing writer guards remain.

## Executable evidence

The corrected parent discriminator has four correct current refusals and four required-held failures. The candidate's **45 focused controls pass**: deterministic publication crossing, current refusal/held progress, raw/disk0/64 cold exact views and inverse, wrong/missing/uncommitted pins, stale writes, actual same-size original/consumed-extent mutation, unchanged v27 cap/locality and deliberate negatives, independent current-reader/tool guards, and all **19 publication-outcome controls**.

Deterministic ordering is `save staged → useful prepublication current read → both views selected → durable root → held view returned → job still running → notification released`. Gates are correctness-only: the decisive crossing pauses notification **after the real commit releases its writer lock**. This does not prove simultaneous native CPU work. Current requests refuse at the same boundary. No postpublication Current reopen or generation reset was reintroduced.

Early harness failures are preserved separately: export did not expose the assumed top-level pin; another attempt held the writer lock while waiting for a reader. Neither is a product red. The corrected test obtains a real pin from the existing normal publication receipt and places its notification gate outside that lock. An intermediate reply-shape regression was removed from default reads; original outcome assertions were retained unchanged.

Measured held reads obey the unchanged cap and read only the selected accepted source sites. Raw0→code64:179→183 index visits,37,214→43,610 index hash bytes,18,123→21,321 parsed bytes. Disk0→code64:303→307 visits,43,816→50,002 hashed,21,485→24,578 parsed; no writes or unrelated source payloads. These are bounded ancestry costs, not exact-flat equality. Original current cap controls also retain owner/history growth coverage; held-specific measured work coverage here is code growth.

Fresh mutable custody remains expensive: the disk64 held read records29,658,288 native-tool authentication bytes,1,802,516 image-read bytes and276 selected extracted bytes, plus its metadata. A successful held result still pays the final integrity check; a stale current request may refuse before that final check. Fewer refusals therefore do not imply less work. No heap-peak, copy-traffic or CPU-cache improvement is claimed. Eight separate native resource controls pass unchanged: field102 requests/472,534 requested bytes; call268/1,610,814; entry46/350,035 below350 and49 limits. No native rebuild.

## Ungated normal sessions

Same engine and matching public source/policy/media pins; isolated parent/candidate processes, three arms, paced0.1s, n=5 per authority/schedule/cohort. The normal writer still waits for its exact job and **fresh current source AND references** at the saved revision; only the independent peer may explicitly choose held. Exactly one inspect and one status request per peer; no hidden retries. No profiler, scope observer or deterministic gate in timings; existing compiled allocation counters are unchanged.

Useful views / offered peers, followed by stale refusals in parentheses:

| Cohort / mode | Parent current | Candidate current | Candidate held |
|---|---:|---:|---:|
| Raw64 mutable | 4/5 (1) | 4/5 (1) | 5/5 (0) |
| Raw64 pinned | 5/5 (0) | 5/5 (0) | 5/5 (0) |
| Disk64 mutable | 1/5 (4) | 0/5 (5) | 2/5 (0) |
| Disk64 pinned | 5/5 (0) | 5/5 (0) | 4/5 (0) |
| Disk owner64 mutable | 5/5 (0) | 1/5 (4) | 0/5 (0) |
| Disk owner64 pinned | 5/5 (0) | 5/5 (0) | 5/5 (0) |
| **Total** | **25/30 (5)** | **20/30 (10)** | **21/30 (0)** |

All30 held views are correct and explicitly non-current.21 returned before a subsequent job query still reported running; eight returned after a completed-job acknowledgement was already observed; one completion ordering is ambiguous. Keep all nine unqualified for during-job overlap. **Mutable owner64 has0/5 demonstrated held overlaps.** The lower current overlap count versus parent remains visible; job duration and status-observation order prevent attributing that count to reader speed alone. This is no broad concurrency improvement claim.

Primary save→fresh source+references under offered peer load, **median/max ms**:

| Cohort / mode | Parent current peer | Candidate current peer | Candidate held peer |
|---|---:|---:|---:|
| Raw64 mutable | 154.4/218.6 | 150.9/209.0 | 149.7/151.7 |
| Raw64 pinned | 82.9/83.8 | 85.0/87.3 | 78.9/84.0 |
| Disk64 mutable | 170.2/199.9 | 160.3/172.0 | 178.0/186.4 |
| Disk64 pinned | 102.5/112.8 | 103.5/105.6 | 98.4/103.4 |
| Disk owner64 mutable | 175.1/227.0 | 152.9/193.5 | 162.4/169.0 |
| Disk owner64 pinned | 100.3/101.8 | 104.5/109.5 | 98.4/110.2 |

All180 primary readbacks in the controlled comparison are correct and within250ms for these samples; idle distributions and every tail remain in the receipt. Prior255.786ms and299.112ms failures remain recorded, unexplained and **not erased by this run**. Held mutable disk peer responses cost more than fail-fast refusals; the table is not a solver/storage speed claim. Foreground return, completed-job observation and usable view are separate clocks. Cold startup/first selection are separately recorded with warm filesystem; cold saves, GUI paint and broader active/physical latency remain unqualified.

Checkout preparation overlapped the initial disk64 block. All three original arms are retained as diagnostic; the **entire three-arm block** was repeated after preparation, with reversed order. No samples were selected by outcome. All240 performed primary observations remain available, including the60 diagnostic observations.

## One refreshed integrated checkpoint

Frozen clean source **ebf180d5**, matching engine and public SDK/vasm; inputs/native identity stable. **47/52, compatibility159/159**. Every case disposition matches the prior0790ca2d result: no lost or added greens. Concurrent unrelated/conflicting/independent semantic workflows, frozen-verification overlap and retained frozen build pass, including independent native+vasm byte consumption.

Remaining five required reds:

1. Live session: the four original raw/disk exact aggregate hash/parse growth assertions remain red, distinct from hard caps.
2. Native evidence: actual predicate evaluation passes but reviewed semantic authority is missing; evaluation does not grant it.
3. Legacy publication consumers: append history is unsupported; no fallback or migration.
4. Raw machine execution: reviewed ROM/executable unavailable.
5. Disk machine execution: same missing reviewed inputs. Both are unexecuted required-input blockers, never AROS/private-media substitutes.

The two additional native type-identity selectors were rerun and still refuse **“source output lacks complete native binding contribution: []”** before the desired handoff assertion. They remain red, outside the52 count. No readiness, migration/history-policy, default, authority, existing-store, private/F.O.F.T. or merge change.

[Structured comparison, checklist and compressed full receipts](restore-foreground-view-v1.json). Reproduction:

```sh
PYTHONPATH=. python -m pytest -q tests/test_restore_foreground_view.py tests/test_restore_publication_outcome.py
RESTORE_FOREGROUND_CYCLES=5 PYTHONPATH=. python -m pytest -q tests/test_restore_foreground_latency.py --junitxml=views.xml
PYTHONPATH=. python -m tests.restore_workflow.run --implementation append --compatibility --receipt=integrated.json
```

Fresh timing runs are new evidence; they do not replace retained tails. The receipt includes exact alternating order, test-only parent helper overlay, I/O-overlap interval, all cold/idle/peer clocks, original refusals, source/input/tool pins and all52 case comparisons.
