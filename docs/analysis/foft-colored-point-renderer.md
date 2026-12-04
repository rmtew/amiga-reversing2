# Colored-point producer and framebuffer contract

This pass follows the already recognized galaxy-map, projected-burst and contact
instrument point paths into their shared four-plane stores. It changes names,
bounded storage declarations and source contracts, not original instructions or
packing. No new runtime experiment accompanies this source reconstruction.

## Producers, transfer and consumers

Addresses in the following table are main-member source offsets; the verified
static runtime mapping adds `$800`.

| Source | Role and evidence | Limit |
| --- | --- | --- |
| `$18FF8` | `DrawClippedColoredPointFourPlanes`: signed WORD tests accept X=27..294 and Y=16..127; only then copy the first BYTE at `$19022` to `$CAC8` and tail-call `$C9D0`. | A rejected point does not copy the pending color. This is not the separate white-point helper's clipping rectangle. |
| `$19022..$19024` | Pending point color carrier. Galaxy-map and burst producers write a BYTE at its start; the wrapper reads that BYTE. | Retain the imported WORD. Its low BYTE is outside the demonstrated color contract; a BYTE use does not authorize splitting a stronger named WORD fact. |
| `$C9D0` | `DrawColoredPointFourPlanes`: compute draw-bank + Y*40 + arithmetic X/8, with bit `(~X)&7`; clear then optionally set one bit in each plane at offsets 0, `$2000`, `$4000`, `$6000`. | Unchecked coordinates at this entry. The low four color bits choose the resulting pixel, rather than selecting planes protected from writes. |
| `$CAC8..$CAC9` | Active point-color BYTE, directly used by the four bit tests. | The following seventeen bytes remain separate. No exclusive ownership or asynchronous preservation is established. |
| `$CA3C` | Existing vertical-stem helper orders the endpoint WORDs, then clears/sets all four planes using its own color BYTE and advances one screen row per iteration. | Its body-first loop and separate endpoint call remain original. No generic clipping is inferred for this helper. |
| `$CAC0..$CAC1` | Stem-color BYTE. Ordinary contact-instrument branches choose it; the stem helper tests bits 0..3. | The following BYTE is untouched by this declaration. The endpoint uses the separate active point color. |
| `$CAE0` | Retained flash-color WORD. Existing BYTE consumers use the first/high BYTE in the stem-color path. | A WORD storage name is preserved; it is not a proof of an atomic frame or palette lifetime. |

The galaxy-map path masks a random value with 15 and substitutes 15 for zero,
then supplies the pending color and projected coordinates. The burst path writes
its outer-particle colors and inner color 14 before the clipped calls. Other
contact/display branches supply active point colors directly. These are distinct
producer paths sharing an implementation; the source does not establish a
universal frame ordering or currently visible palette.

The prior `bitsPlanePixelMask*` and stem/flash `*Mask*` names were misleading:
all four destinations are cleared before the relevant color test. Both zero and
one color bits therefore cause writes. Normal scoped renames update the existing
references and retain the imported annotations and local-label identities. Five
legacy qualified local spellings still carry the old owner text; automatic
rebinding is not asserted by a global rename. They remain distinct valid labels,
not callback or scope evidence. Three bounded
storage owners cover only the two one-byte cells and the two-byte carrier.

## Fusion/type-4 frontier

The requested first check was the raw receiver entries at source `$2953C` and
`$295F8` (runtime `$29D3C` and `$29DF8`). Their six-byte orientation prefixes and
projectile tracker records are already restored; the launchers and packed-view
consumer are recognized. However, the producer's count-derived signed WORD
address calculation and record/copy/reload provenance still do not establish a
checked native entry at either raw destination. The normal catalog exposes no
code-entry action there. This pass neither invents an entry label nor treats a
byte-pattern match as admission. The first useful next proof is the particular
bounded producer row and its callback value through the packed record to the
indirect call, rather than another general writer inventory.

## Verification and preparation lifetime

See the [machine-readable receipt](../validation/foft-colored-point-renderer.json)
for final revision, preserved journal/asset checks, command timings and independent
native/vasm plus full-media verification. Candidate member-mode assembly does not
certify disk placements. The final full-media gate performs that separate check.

The shared framework now retains a fully built, checked candidate in the existing
resident Restore owner after atomic publication, for subsequent requests at that
unchanged revision. It never projects changed types from an old interpretation.
Fresh source/metadata hashes, member/owner/revision/package/context, implementation,
backend, renderer and environment identities must all match. Final verification
still constructs an independent artifact. No persistent native cache or new server
is introduced; runtime session preparation remains a separate lifetime.
