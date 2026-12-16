---
name: headless-amiga-runtime
description: Operate and diagnose the strictly headless Copperline runtime through canonical target-aware observations and bounded scenarios.
---

# Headless Amiga Runtime

Use runtime evidence to resolve a concrete reversing ambiguity. Static analysis
and the normal reversing loop remain the source of reconstructed source facts.
Read `docs/agents/reversing-loop.md` before target interpretation work.

## Constraints

- Use `amiga_reversing.tools.copperline_session`; never launch a visible emulator
  or expose arbitrary control commands to an agent.
- Supply a legal Kickstart ROM by explicit path; never add ROMs to the repository.
- Keep A500OCS, PAL, 68000, 512 KiB chip + 512 KiB slow RAM explicit.
- Require payload-byte identity and canonical source-offset agreement before
  treating a runtime PC as target evidence. A configured address alone is not proof.
- Runtime mappings remain observations, not proof of a loader or static edge.
- Record useful discoveries through normal manual actions, then render and
  exact-round-trip verify. Never directly edit exported `.s` files.

## Implementation

Use the [reviewed provisioning pin](../../../docs/copperline-provisioning.md)
(current default 1.3.0; historical 1.0.0 retained). Exact authenticated hello
and release fingerprints remain mandatory. Do not reuse cross-version receipts.

- `amiga_reversing/tools/copperline_control.py`: hash-selected reviewed Copperline native
  JSON-RPC, authenticated ephemeral loopback endpoint, owned process lifecycle.
- `amiga_reversing/tools/copperline_runtime.py`: bounded observations, marker
  verification, scenario execution, capture and joystick state cleanup.
- `amiga_reversing/tools/copperline_session.py`: restricted target-aware CLI,
  canonical stable keys and declarative scenario validation.
- `amiga_reversing/tools/runtime_symbols.py`: disposable JSON metadata from
  canonical accepted contiguous named function facts, without target bytes.
- `docs/copperline-runtime.md`: installation provenance, reproduction and limits.

The old patched WinUAE, PowerShell and GDB transport is retired. Proposal 036
records historical evidence only; do not revive it as a second runtime backend.

## Bounded workflow

1. Inspect static labels, xrefs and candidate source offsets first.
2. Invoke the public CLI with a target, ROM, explicit Copperline executable and
   original media or a validated direct-payload contract.
3. Use canonical stable keys for breakpoints. Confirm payload identity and
   mapping; reject unexpected stops, stale views and ambiguous byte samples.
4. Consume status, PC, SP and stack return address. Negative results apply only
   to the observed time window. Input holds are bounded by named phases and
   released on completion or failure.
5. For `enter_function`, require an accepted exact function entry, unique name
   and contiguous owned range. Do not approximate disjoint or ambiguous facts.

Direct contracts in `runtime/direct_payload_contracts/` declare target identity,
SHA256, load address, entrypoint/registers and a four-byte handoff marker. The
shared builder creates an isolated boot ADF; the runtime verifies loaded bytes
before releasing the marker. The debugger memory write is followed by a new
reverse-history anchor; replay across that injected write is not evidence.

For the reviewed SGII disk, `--original-media-prefix starglider2` instead reuses
the normal intro/title/protection-answer keyboard workflow and verifies both
loaded payloads before canonical phases. It performs no guest memory/register
writes and refuses injected function entry, checkpoints and mixed launch modes.
See `docs/copperline-runtime.md` for the Painting entry scenario and its limits.

For pinned FoFT SPS 0613, `--original-media-prefix foft` cold-boots the original
read-only IPF and compares complete boot/main bytes before member-scoped
canonical scenarios. Declare `analysis_member_id: main` and use accepted source
instruction keys. Use a fresh private state directory; mixed launch modes remain rejected.
FoFT main-member unedited checkpoints use the separately labelled
[original-media checkpoint workflow](../../../docs/runtime/foft-checkpoints.md);
a resumed process inherits its saved cold root and cannot qualify as a fresh boot. See the documented title scenario and its narrower
observation scope. A title invocation does not prove ordinary scenery ordering.

```sh
python -m amiga_reversing.tools.copperline_session \
  --target <target-id> --rom <legal-rom> --copperline <binary> \
  --direct-payload-contract <contract> --state-directory <isolated-run-dir> \
  --scenario <scenario.json> --continue-seconds 60 --run
```

## Verification

Run focused control/session/runtime/symbol tests, real strictly headless target
scenarios for changed behaviors, and exact target round trip when source output
is affected. Keep logs bounded and record unavailable inputs precisely. Transport
synthetic tests alone do not establish original-loader or gameplay parity.

## Normal Restore probe ownership

A current-definition Restore `probe` owns only its fresh invocation child:
compiled scenario, generated boot ADF and transient state are removed before
receipt publication on normal/handled exits. Keep the content-addressed receipt
for captured observations; the normal route has no raw-artifact export option.
Explicit CLI `--state-directory` and checkpoint destinations remain caller-owned.
Never sweep legacy buckets or external states to imitate invocation cleanup.
See the [tested ownership boundary](../../../docs/restore-current-definitions-review.md#invocation-and-native-teardown-ownership--red-controls).

## Verified local checkpoints

Use public `--checkpoint-save <fresh.json>` / `--checkpoint-load <receipt.json>`
for reuse after a completed canonical scenario. A resume scenario starts with
`verified_checkpoint` and a single-visit canonical anchor at the saved PC. The
runner binds snapshot and media/context hashes, verifies exact registers and
payload identity after load, and records inherited root handoff/copy evidence.
Keep snapshots in ignored local runtime storage; do not commit or publish guest
state files. Original and derived layouts need separate root executions. Read
`docs/copperline-runtime.md` for reproduction and limits. A raw transport snapshot
without the runner receipt is not an admitted checkpoint.
