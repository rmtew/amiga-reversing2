# FoFT original boot and initial title draw qualification

The standalone authorized SPS 0613 IPF is now available in this executor through
the supported Library transfer. Its 995,846 bytes match SHA-256
`da33fc1e068d73078094fc4cb6f72ab69a9c2f30f4094b8321033aedb6237b93`.
The old documented scratch executable and attachment mount were genuinely
absent. The exact supplied ROM was recovered through Library, and the official
Copperline 1.0.0 AppImage was retrieved and checked against both published
SHA256SUMS and the repository pin. No replacement ROM, alternate emulator,
network configuration change, protection patch or flat-ADF conversion was used.

The ROM is 524,288 bytes, version 34.5, with identical 256 KiB halves, SHA-256
`1d68ba18412501d2a4b307a0a632b94a50b839c2c7c5ff2df6de2c38b99a921f`.
The official AppImage matches `9ab3e2ecc89beb25344bd1b0d8aa3dcf9370ade8f3b08fdec2fb37e59461f55d`;
its extracted executable matches `e92e5d527369ae7565e8d8b16f978da7c6868f41aa4b0d8e01a9e7f4956eea3c`.
The existing strict authenticated protocol-1/1.0.0 handshake and A500OCS PAL
68000, 512K chip + 512K slow profile were retained.

## Observed linked path

The fixed recipes run only through `amiga_reversing.tools.copperline_session`;
see [the CLI reproduction](../copperline-runtime.md#fixed-foft-original-boot-qualification).
The [filtered receipt](foft-original-boot-qualification.json) pins the exact recipe
hash, canonical revision, source offsets, input identities and private receipt
hashes. Original media, ROM, bounded memory captures and rebuilt outputs remain
private. The actual mounted path and read-protected input role are recorded
independently of the hash; no source-built-media execution is inferred.

Cold original boot reached `$78000` at frame 278 and `$800` at frame 2095.
The complete 4,000-byte boot member and 489,472-byte main member matched their
independently recovered bytes before execution at those entries. Normal raw
key 1 selected English between the original wait and selected-language branch;
the key was released. There were no guest register or memory writes.

The linked title run then observed six invocations returning normally without
reaching the near callback. Their caller-return breakpoints and stack deltas
prevented treating a later invocation as the first one. One bounded search
deadline covers these natural attempts; no count, branch, target or state is
forced. The successful invocation came from `$2C046`, returning to `$2C04C`:

- The depth-order entry received N=4. Its four packed rows retain 12-byte stride;
  the snapshot algorithm separately copies four LONGs per count, totaling 64
  bytes. That copy extent is not a declaration of four 16-byte object records.
- At `$E80E`, row+6 and A1 selected `$23788` (`fShipProtector`). Its source bytes,
  actual entry PC and subsequent `$E810` return were observed. This is one live
  target, not closure of all writable callback cells or a new static code edge.
- The count remained 4 across this callback. The stack pointer and original
  saved 64-byte frame matched. The broad 3,200-byte samples changed outside
  the exact snapshot prefix; those samples include other writable storage and
  are not treated as one allocation or an invariant backup extent.
- After the remaining draw attempts, the helper reloaded M=4 at `$E778` and
  initialized DBF to 3. The exact 64 backup bytes still matched the successful
  invocation's input snapshot. Completion at `$E78C` and the normal caller
  return were observed; the restored 64 view bytes matched that backup.

This establishes the stated title invocation. It does not establish all title
counts, ordinary scenery ordering, uninterrupted execution, IRQ/DMA timing or
the 12-byte producer/10-byte scanner handoff.

## Independent source and media verification

At unchanged canonical revision
`20621bfa1a7e5b83a8a09975d30a88171e0496ba43d87edccc533267fa478a35`,
the normal Restore `build` operation independently reassembled boot, main and
music-5 with native and vasm assemblers. The shared music-9 owner slice remained
identical. Actual assembled writes covered all four direct placements and the
embedded fifth placement; independent re-decode passed and the resulting IPF
was byte-identical to the original. All 37 INCBINs remained unchanged. The
public outputs' `build.py` identity checks and three vasm builds also passed.
This separate full-media build receipt does not retroactively promote earlier
member-only receipts, and it does not claim that the rebuilt image ran.

Focused runtime, prefix, preflight, runtime-analysis-cache and launch-pin tests:
369 passed, two opt-in synthetic real-transport tests skipped. The real original
boot and linked title run above are independent of those synthetic tests.
No static source facts or generated listings changed in this framework pass.

## Remaining scope

The fixed boot qualification remains distinct from the subsequently implemented
member-scoped canonical FoFT prefix. Its
[filtered title observation](foft-canonical-title-observation.json) verifies the
same linked draw/restore chain through accepted native instruction keys. The
Protector prefix is shared for 36 bytes; a unique 64-byte accepted-code sample
resolves it without borrowing following data or changing the identity threshold.
The final PC maps only with the exact loaded-member handoff and canonical source
offset. The existing SGII guards remain unchanged. The ordinary scenery multi-row scanner witness,
other writable callbacks, enabled music-bank/pattern state, active Copper and
IRQ/DMA order, visible/audio output and paired source-built-media execution
remain open. The old input-availability blocker is resolved; these are distinct
remaining implementation and observation tasks.
