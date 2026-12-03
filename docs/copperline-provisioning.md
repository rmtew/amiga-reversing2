# Reviewed Copperline provisioning and upgrades

The current project provisioning pin is official [**1.3.0**](https://github.com/CopperlineHQ/Copperline/releases/tag/v1.3.0), Linux x86_64. Keep 1.0.0
available for its historical observations and checkpoints. The single
[release manifest](../runtime/copperline/releases.json) records reviewed asset,
upstream SHA256SUMS and extracted-executable identities, protocol and reverse
arming policy. No ROM, media, executable or guest state is tracked.

## Reproduce the setup

From the checkout with its existing Python environment:

```sh
python -m amiga_reversing.tools.copperline_install --configure
# Retain/reproduce the older engine alongside it without switching the registry:
python -m amiga_reversing.tools.copperline_install --release 1.0.0
```

The installer downloads only the selected official GitHub release, authenticates
both artifact and checksum file against the reviewed manifest, cross-checks the
artifact's entry in SHA256SUMS **before executing its extractor**, and checks the
extracted executable. It stages atomically under ignored
`.runtime-state/toolchains/copperline/<version>`. Cache reuse rechecks archive,
checksum file, executable and stable installation metadata; it refuses changed
inputs rather than overwriting them. Host OS/shared-library identity is not a
whole-environment reproducibility claim. This installer supports Linux x86_64.

`--configure` explicitly uses the existing local tool registry, preserving its
other entries. Without it, the installer only prints the verified path. Explicit
`--copperline`, `COPPERLINE_BINARY` and configured paths keep their existing
precedence; an installed default is a fallback. The normal runtime interface
can therefore select the provisioned pin without per-worker scratch paths.
`--archive` and `--sums` can reuse locally downloaded **verified** release files;
they cannot replace the pinned hashes. No network fetch occurs during launch.

On the inspected cloud machine, the old engine was only at a worker-local
scratch path, with no environment override and no registered runtime path.
The existing saved environment already runs the extracted 1.3.0 executable and
needs no OS-package, network-policy or security change. No saved-environment
configuration was changed. Its setup-script definition is not exposed in the
mounted checkout/status, so no claim is made that it was edited. To prewarm new
instances, call the first command above after checkout/dependency setup; the
version and paths then come from the repository. Private legal ROM/media
provisioning remains separate. The laptop installation is untouched.

## Version-specific negotiation and evidence

A real byte-bearing manifest-known executable (or its pinned AppImage) selects
its exact expected hello string and protocol. Unknown builds keep the previous
strict 1.0.0 gate; this is not an arbitrary-version accept list. FoFT host input
authentication explicitly includes the reviewed 1.3.0 fingerprints. SGII's
original-media input identities remain unchanged; its old explicit engine path
continues to select 1.0.0. Other titles were not newly qualified.

1.3.0 initially has reverse history unarmed. After authenticated hello the owned
transport explicitly sends `reverse_anchor` and requires `tt_armed: true` before
returning control. The fixture verifies false → anchor → true in a fresh process.
1.0.0 retains its existing startup behavior. State loads get their own boundary
and suffix input is scheduled afterward. Checkpoint bindings already include
the actual emulator SHA-256; cross-version reuse is rejected before loading.
Do not migrate old receipts merely because an engine can parse an old state.

## Qualification performed

See the [filtered comparison](validation/copperline-1.3.0-qualification.json).
Both versions cold-booted the same authenticated SPS 0613 IPF and legal ROM,
verified the complete boot/main handoffs and canonical source mappings, and
received the same English/Space press/release sequence. Both reached docked
MainFlightFrameLoop with identical selected state: mode `$30`, credits 150,
slots 0/-1, stock zero and inactive deployment state.

This is an **expected-negative funding scenario**, not a completed purchase:
both runner receipts remain `incomplete` because the 2,020-credit guard fails.
No later shop/deployment input ran and no failed record was promoted through a
positive verifier. Semantic input events and their canonical stop positions
agree; trace equality explicitly excludes the differing retired-instruction
metadata. Sampled frame/CCK positions agree, but 1.3.0 reports 79 fewer retired
instructions. No general timing, screenshot or rendering parity follows.
The captured 1.3.0 host report still had the old informational `required_runtime`
label; actual hash-bound handshake/file identity was 1.3.0. That label is now
computed from the selected fingerprint; a new registered-path host preflight
reports 1.3.0. Historical captures were not rewritten.

The representative synthetic audit passes on both releases: CPU writer/range
filter readback and writer bytes, same-value store contrast, state-moving
last-writer, clean/one-D0-edit/clean reload, native memory conditions and cleanup.
1.0.0 treats `"d0"` in a native condition as hex `$D0`; 1.3.0 reads it as register
D0 and the native register-condition positive control passes. These are injected
fixture mechanics, not original-game reachability. The current canonical runner
still exposes no general game state-edit, native expression or last-writer API.

The final focused suite passes **331 tests on 1.3.0 and 331 on retained 1.0.0**,
including three opt-in real-emulator cases per run. Installer rejection cases
cover same-size wrong inputs, changed cache, unknown release/build, unsupported
host, exact hello/auth/protocol mismatch and cross-version checkpoint binding.
New source/helper files pass Ruff; publication/fact checks are run separately.
The normal export `build.py` entry still reproduces main, boot and Bank 5 exactly.

No source annotations, generated game listing, INCBINs or target exports changed.
Existing source-byte proof at the unchanged member revision is separate from
this original-media runtime comparison. No full disk rebuild or source-built
media boot is claimed for this upgrade.

## Stage the next release

1. Read the official stable release notes and immutable source for used APIs.
   Add a candidate manifest entry with independently checked release/API and
   SHA256SUMS hashes, extracted identity, protocol and arming behavior. Leave the
   default unchanged.
2. Provision it alongside existing versions with explicit `--release`. Test exact
   hello rejection, fresh reverse behavior, one writer positive control and
   clean/edited/clean fixture isolation. Keep old checkpoints/private inputs intact.
3. Use a fresh private run of a small known canonical scenario. Authenticate ROM,
   media, full payloads and source mapping; compare normal input and selected
   state. Report timing changes and expected-negative results honestly. Do not
   patch game state/protection or widen unrelated target contracts to pass.
4. Only after the bounded gates pass, change `default_release`, document qualified
   scope and update source pins. Run regressions with both new and retained old
   binaries, configure through the normal registry, and commit separately from
   gameplay reconstruction. If a gate fails, retain the old default and report it.
