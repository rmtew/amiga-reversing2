# Reuse the existing analysis owner across fresh runtime sessions

`python -m amiga_reversing.tools.copperline_session --session-group "$PRIVATE_GROUP_RECIPE"`
accepts a local schema-1 object containing `sessions`: two to four objects with
one `argv` array each. Each array is a complete ordinary `copperline_session`
argument list. Use the same FoFT target, ROM, IPF, runtime and clean checkpoint,
`--run`, and distinct fresh private state directories. Select an ordinary resume
scenario or the separately explicit reviewed balance experiment. No checkpoint
save, nested group, different owner or mixed media/runtime/root is admitted.
Paths in JSON are literal; environment variables are not expanded by the runner.

For the representative comparison, use these existing source-only recipes:

1. `runtime/scenarios/foft-docked-checkpoint-resume-edi.json`
2. `runtime/scenarios/foft-edited-balance-drone-purchase.json`, with the additional
   `--checkpoint-experiment foft-credit-3000` selector.

Each still supplies `--original-media-prefix foft`, `--checkpoint-load`, its own
`--scenario` and `--state-directory`. Put group definitions and all results in
private ignored storage. The group stops after a failed scenario; it does not
continue a contaminated guest. Existing per-session receipts remain separate.

## Owner and proof boundaries

The resident server already owns target-locked listing projections for ordinary
Restore targets (`server._route_request`, `ListingProjectionService`). Disk-set
Restore dispatch instead enters `execute_owner`; its member query currently
builds/closes a member artifact in `DiskSet.query`. There is no existing original-
media runtime member-artifact borrowing endpoint. Adding an HTTP artifact facade
and adapting its full native query interface would be a larger change.

This implementation therefore uses the existing **in-process** `runtime_analysis`
owner. One `analysis_scope` encloses the ordinary CLI executions. Each session
re-enters checked member preparation, authenticates actual source/media bytes and
runs the same canonical compiler and scenario engine. Borrowed artifacts remain
read-only and close once when the invocation ends; there is no persistent cache,
second daemon, serialized native pointer or new emulator command surface.

The cache key includes owner path, target/member/revision and metadata hash.
Source bytes, effective metadata bytes and current disk-set revision are checked
before borrowing and after building. Identical bytes in another member remain a
different owner. Group boundaries additionally pin actual ROM/IPF/runtime/root
receipt/snapshot bytes, critical runner implementations and the loaded native
backend. A changed revision or input fails closed; it cannot silently become the
same baseline. Each run launches its own `CopperlineProcess`, loads the immutable
checkpoint, checks exact CPU registers and canonical PC, then schedules input.
No emulator state carries from one run to the next.

A group shares analysis, not gameplay evidence. Resume inherits the original
cold root; the balance fork stays edited-state evidence. It cannot certify fresh
cold boot, new game bytes, source-built media or disk placement. A changed payload
needs its own qualified root and cannot reuse this group's checkpoint.

## Measurement and regression contract

Each run reports `scenario_compile_wall_seconds`, `emulator_session_wall_seconds`,
whole-run wall seconds and `native_artifacts_owned`. Compilation includes normal
canonical resolution; emulator time includes its independent input checks,
process, restore, observations and cleanup. The first and subsequent unchanged
compilations must be measured, not inferred from the number of Python calls.
The filtered real qualification is linked after completion.

`tests/test_copperline_session_group.py` covers one artifact lifetime, independent
executions/directories, identity invalidation and cross-owner/root rejection.
The member-analysis suite also tests same-size source and metadata changes,
revision changes, wrong bytes, alias/owner boundaries and exception cleanup.
This narrow group currently supports only checked FoFT main-member resumes.

## Qualified 1.3.0 result

The [filtered real qualification](../validation/copperline-session-group.json)
passed the two cases above, with one native artifact owned after each run.
The first compilation took **415.69 seconds**; the second took **1.00 second**.
Independent emulator sessions took **5.66** and **11.95 seconds** respectively.
About **414.70 seconds** of repeated preparation was avoided in this pair.
These are measured wall times, not a promise for every target or machine.

The clean case reached all four stops; the one-edit shop case reached all 46,
observed debit 2,020 / balance 980 / tertiary type 6 / stock 2, then reloaded the
unchanged clean snapshot and re-read 150 credits. The source/asset revision is
unchanged. The standalone fork had previously needed 422.72 seconds of compilation
and 12.24 seconds of runtime; that pending attempt was allowed to finish, not
repeated unchanged for exploration. This grouped replay specifically qualified
the new ownership/reuse path.

No warm artifact survives this command. For several hypotheses on unchanged
facts, plan the bounded clean/case/control suffixes in one group. Do not describe
this as resident reuse across separate CLI invocations or an implemented HTTP
runtime endpoint. Source edits during a group invalidate it; prepare a new root
where required instead of bypassing that boundary.
