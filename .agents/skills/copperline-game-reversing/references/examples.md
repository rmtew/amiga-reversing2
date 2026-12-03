# Short investigation examples

## Pandora: a qualified checkpoint and a short suffix

The [proven rifle chain](../../../../docs/copperline-runtime.md#verified-checkpoints-and-normal-rifle-pickup)
records corridor → west staging → crossing → approach → pickup → fresh-process
idle audit. It used normal controls after the admitted direct-payload adapter;
it was **not an original-disk boot**. Keep that root launch kind in every suffix.

Use the documented root/route files where they are actually materialized. They
are historical dependencies, not guaranteed files in this checkout. The bundled
[pandora-idle-suffix.json](pandora-idle-suffix.json) is a deliberately shortened
schema example for an already qualified rifle-bearing `$5CA` checkpoint. It is
not the full original route and was not live-run here. No checkpoint bytes ship
with the skill. From the repository root, after checking the target/contract,
legal ROM, matching historical binary and saved receipt are present:

```sh
python -m amiga_reversing.tools.copperline_session \
  --target amiga_disk_pandora-1988-firebird__amiga_raw_pandora_3e1ee0f1_bk_00_000000e8 \
  --rom "$COPPERLINE_ROM" --copperline "$COPPERLINE_BINARY" \
  --direct-payload-contract pandora \
  --checkpoint-load "$PANDORA_RIFLE_RECEIPT" \
  --state-directory "$FRESH_PRIVATE_RUN" \
  --scenario .agents/skills/copperline-game-reversing/references/pandora-idle-suffix.json --run
```

The first canonical anchor must equal the saved anchor; do not substitute a
nearby PC. For an input experiment, author a reproducible normal-input suffix
with named press/release boundaries **after** restore, and load the same clean
root for each suffix. State load discards queued input. Do not advertise a
raw `state.load` result as a qualified receipt.

## FoFT: clean docked checkpoint, then a separate counterfactual

One cold original-disk attempt stayed at the initial dock after English/Space.
At frame 2221 / CCK 157868838 it captured mode `$30`, credits 150, secondary 0,
tertiary -1, stock 0 and inactive deployment state. Docking and slot guards
passed; funds failed the 2,020 minimum, before any Tab, GalNet or shop input.
The initial 10,000-credit payload data is overwritten by the recognized startup
reset call at `$8F2`; its 4,178-byte template copy includes the 150-credit LONG.
This observation narrows the blocker to funding, not docking. It is not a failed
purchase or proof that normal play cannot earn funds. The bounded trial stopped;
no extra funding search or deployment attempt followed.

The [clean docked checkpoint and EDI suffix](../../../../docs/runtime/foft-checkpoints.md)
reuse that unedited docked state without funding or a purchase. Its inherited-root
receipt is distinct from a fresh cold boot. A natural funded baseline still needs legitimately acquired funds or an authenticated
player save, ordinary store entry and observed installed slot/stock. Use the
[acquisition contract](../../../../docs/analysis/foft-drone-acquisition.md), not
an injected balance, to qualify a later natural deployment.

The [qualified alternate-balance experiment](foft-balance-plan.json) uses the
separate `--checkpoint-experiment foft-credit-3000` selector and
[reviewed source-only scenario](../../../../runtime/scenarios/foft-edited-balance-drone-purchase.json).
It verifies the existing source LONG, actual150→3,000, normal shop inputs, then
reloads the untouched base. The observed2,020 debit,980 balance,tertiary type6
and stock2 agree with this reconstructed path. It proves no natural funding or
deployment. Read the [contract and limits](../../../../docs/runtime/foft-checkpoints.md#separate-one-balance-experiment).

## Reproduce the representative synthetic audit

This is the existing owned test launcher, not a new game runner. Supply the
already verified legal ROM and reviewed binary; no game payload is used:

```sh
COPPERLINE_BINARY="$COPPERLINE_BINARY" COPPERLINE_ROM="$COPPERLINE_ROM" \
  python -m pytest -q tests/test_copperline_game_reversing_skill.py
```

The synthetic test assembles a small slow-RAM program with the existing native
assembler. Setup injects that fixture and its PC, so it establishes no natural
game control flow. A CPU access watch observes both stores of WORD 42;
`last_writer` finds only the first change from zero. The test then reloads one
baseline for three identical suffixes: clean D0 42→43, one experimental D0
42→99 followed by 100, and clean reload again yielding 43. It tests a memory
condition and checks the version-specific native `"d0"` condition readback (the immediate-parse trap in
1.0.0, corrected register behavior in 1.3.0).

Run the existing `test_copperline_control`, `test_copperline_runtime`,
`test_copperline_session`, and `test_copperline_checkpoint` suites for the shared
contracts. Opt-in live cases require `COPPERLINE_BINARY`; report skips honestly.
Do not infer game parity from these tests or publish their state files.
