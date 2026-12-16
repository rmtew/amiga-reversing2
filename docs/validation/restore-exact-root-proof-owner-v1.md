# Exact-root proof ownership checkpoint

Runtime `1d9fc62e`, parent `5ddeb095`, native `6408b3091c44b0ad0e4fb53a25dbd255d198a283f62a0ebf89466605667d7b9e` (unchanged; no rebuild). **86 focused tests pass, four prior external-effect scale cases deliberately deselected.** No new integrated or compatibility tally. The last full baseline remains47/52 and159/159 at its documented pin. [Full samples, scope counters and compressed receipts](restore-exact-root-proof-owner-v1.json).

## The retained change

Normal canonical readers already used `RootReads`, but bare `AppendStore.get/metadata` independently resolved points, and copied owner facades created separate read-set owners for the same DATA/tree. The red normal disk case performed47 bare point walks for34 distinct exact-frame/root/key claims;12 keys were repeated. Raw had17/17. A separate real-store test failed because copied handles did not share their claim owner.

There is now one existing `RootReads` owner per **operation frame, literal DATA path and exact physical tree**. Normal point/header reads consume it directly. Equivalent shallow owner handles may borrow that exact capability; a different file, physical root or operation cannot. Writer `StagedUpdate.require` still requires its original writer identity. Draft ownership and explicit selected-key/range bounds remain checked. Public reads no longer call back through themselves to consume an already selected value. Stored JSON null remains distinct from missing/default; primary complete-empty/unknown semantics are unchanged.

The operation retains references to immutable decoded values already owned by its frame, not a second source catalogue or copied whole document. The read set expires and clears at frame exit. Nothing persists across requests. Independent current source+reference requests still open and authenticate their own exact current frame and perform their final HEAD/integrity checks. A publication outcome is not relabelled current. Acquisition/final tool checks, original/media custody, actual consumed/new extent checks, commit barriers and root replacement are unchanged.

This retires the **bare logical point/header read route and split copied-handle proof owner**, not structural traversal, cold enumeration or fresh integrity verification. No format, input authority, backend selection or eligibility changed.

## Matched work, not a timing claim

The test-only corpus captures each freshly admitted public synthetic project before its first edit. Each comparison restores that same path, owner, bytes, root and sealed/mutable authority; it refuses overwrites and forbids native re-admission. Normal commands perform fresh solves and real views/inverses. An initial replay attempt incorrectly requested admission again and was refused; the helper was corrected to use ordinary state/open, not to alter admission behavior. Those setup failures have no product-pass credit.

Actual node calls on identical mutable code64 snapshots:

|Scope|Raw before→after|Disk before→after|
|---|---:|---:|
|First semantic save job|1,635→1,610|1,805→1,715|
|Evidence/current inspect requests over four cycles|1,658→1,631|2,774→2,567|
|Four interpret requests|532→520|1,005→913|
|Four exact inverses|1,849→1,412|2,638→2,001|

Index hash and parse bytes are **exactly unchanged** in these matched scopes. First-job locked index hash remains146,429 raw/139,680 disk; total index hash292,858/279,360. Serialization, emitted content and54 reservation locks plus one publication lock are unchanged. Existing route counters also fall, but include calls through the removed nested logical interfaces; they are not independently measured physical walks. The node counts above demonstrate the actual eliminated traversal. Counter definitions were not modified.

First job native allocation remains135 requests/711,843 bytes. The paired native bundle still records400,224 owned-state copy bytes and149,556 bytes graph peak capacity; those are native sub-scopes, not Python/process peak. No new DTO/deep copy or native ownership change was introduced. Python allocator totals/live peak and hardware-cache behavior were not measured; no locality or CPU-speed gain is claimed.

The current matched trace still charges14,839,040 tool bytes under each publication lock. Source/tool/original/new/consumed verification belongs to separate safety lifetimes. Sharing routing facts cannot remove those checks or the distinct unique extent set. The historical active-type failure **262,761>262,144 locked hash bytes remains red**, not fixed by this cut, waived as variance or rerun until favorable. Its unmatched historical owner draw does not prove causation.

## Baseline usable-view clocks

Clean parent5ddeb095, one warmup plus three paced samples, normal persistent stdio CLI. Stopwatch starts at edit submit after evidence acquisition; stops only after actual source AND outgoing references authenticate at the saved revision. Foreground, durable observation and usable view are separate. No deterministic waits or work hooks occur in these samples.

|Cohort|Foreground median ms|Durable observation median ms|Usable samples ms|
|---|---:|---:|---|
|mutable raw0|56.7|166.1|243.9,207.5,206.4|
|mutable disk0|94.1|215.1|276.6,261.6,287.6|
|mutable raw64|55.8|164.1|227.3,198.6,214.6|
|mutable disk64|75.8|199.0|257.9,273.9,260.1|
|pinned raw0|17.9|112.0|126.5,123.7,130.5|
|pinned disk0|33.0|119.6|136.4,143.4,138.5|
|pinned raw64|26.3|115.4|130.5,170.1,123.9|
|pinned disk64|35.4|140.0|160.1,163.7,159.9|

Original assertions:6 pass/2 fail, both mutable disk. A separate corpus-creation baseline has a mutable raw tail329.8ms; all its samples remain in the receipt. Different fixture draws are not a causal parent/candidate comparison. Startup, first selection and cold interpreter reopen are separate fields in the receipt; filesystem-cache coldness is uncontrolled. Reported process CPU includes the threaded test server/native plus driver, excludes stdio child, and is not solver-only CPU. Concurrent timing remains unqualified.

**No candidate uninstrumented retiming was started**, because the retained hash gate is still red and work shows no authentication/serialization reduction. Hooked comparison timings are not usable-loop qualification. This checkpoint makes no250ms claim and does not explain or erase any earlier tail.

## Correctness and remaining boundaries

The86 passes include actual normal raw/disk save and combined current source/references, independent full-native source parity, exact inverse; shared caller join/retract/rejoin; disjoint note composition and real shared conflict; newly admitted reader invalidation; unknown/alias/escape wider behavior; late reserve/abort and consumed-byte refusal; mutable original mutation; exact physical pin/history/absence, cold reopen, non-LIFO inverse, corruption and all publication crash cuts. A new direct control mutates a value consumed through a copied handle and proves the final real-byte check still refuses; expired proof owners cannot cross operations. Independent native+vasm frozen media byte checks are retained at the prior pin, not rerun here (their four cases are deselected). Same-size tool-replacement controls were not rerun; acquisition/final tool checks remain charged and untouched. No new full integrated qualification or blanket byte/machine qualification is inferred.

The two already-started machine selectors used exactly verified Linux Copperline1.3.0 (99,123,512 bytes, SHA5020fe4c…) and Kickstart1.3 (524,288 bytes, SHA1d68ba18…). Preflight passed. **0/2 reached emulator execution:** raw probe fails on retired `source_selections`; disk setup refuses without exact canonical `member_id`. The other50 cases were not run; the harness's52-red focused summary is not a new integrated result. ROM bytes and Library access information are not in this repository.

Stopping at Richard's requested checkpoint. Next, only if resumed: use the exact retained active-type failing fixture to distinguish required unique authenticated extents from repeat discovery before choosing further ownership work. Do not shave617 bytes, remove fresh checks, retime until favorable or start another layout experiment. Broad external writes/escape closure, exact-work/label-order/consumed-record diagnostics, mutable/concurrent250ms, machine route/setup gaps, reviewed-authority/history policy remain explicit. Fresh disposable public opt-in fixtures only; no existing-store access, migration, defaults, authority/cutover, private game media/FOFT, new PR, readiness or merge.
