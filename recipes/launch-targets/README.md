# Launch-target recipes and authored analysis

This directory contains the reviewed labels, types, ordered decisions and source-only recovery recipes for FOFT SPS 0613, retail Conqueror SPS 1275, and SGII retail Amiga/ST. Rendered source, original media and binary assets are produced locally and are not framework inputs.

From a fresh framework checkout, supply the exact originals and separately supplied SDK/assembler tools:

```
python tools/replay_launch_targets.py --media-dir /private/originals \
  --output /private/new-output --vasm /private/tools/vasmm68k_mot.exe \
  --sdk-root /private/sdk-root
```

The SDK root contains `amiga_includes/` and `atarist_includes/`. The command builds native tools, restores reviewed annotation templates and derives checkpoints from ordered journals, regenerates packages, and builds them in separate reader directories. It checks original and rebuilt hashes. A source-file manifest pins the runtime code/knowledge/recipes independently of commit-message-only rewrites; actual checkout identity is logged with the private output. The original input hashes are constants in the command, and fact-template identity is pinned in recipe-contract.json.

The framework owns analysis and recipes. The separate outputs repository is reserved for reviewed fresh renders; this command does not publish or upload them. SDK redistribution, full-disk and emulator qualification are separate from exact program/member assembly.

## Refreshing reviewed facts after member analysis

Local `targets/` directories are private materializations and are ignored. Use
normal revision-scoped Restore operations there; never copy their raw journals
or generated metadata into this directory. To update an existing reviewed owner:

```
python tools/refresh_launch_fact_bundle.py \
  --bundle recipes/launch-targets/facts --target targets/amiga_raw_foft \
  --project-root . --members /private/member-paths.json \
  --expected-manifest <current-fact-manifest-sha256> \
  --receipt /private/fact-refresh.json
```

The member-paths JSON maps every member required by the existing bundle to a
byte-bearing local file. Each file must match its pinned size and SHA-256; a hash
assertion is insufficient. This is member analysis, not original-media proof.
The refresh preserves earlier journal bytes and media-integer redactions,
permits only authored suffixes and mutable checkpoint references, verifies
unchanged media/member/address identities and assets, and derives fresh effective
metadata from the complete ordered journals before changing any template.
New byte captures or value arrays require separate reviewed templating.

Publish freshly generated buildable listings only in the outputs repository.
Keep its existing target layout, minimal interface includes and asset policy;
update file identities and record the specific framework commit for the changed
export. Member-native/vasm identity does not qualify physical placements, rebuilt
disks or emulator behavior.
