# Repair field pixels and drive-derived flight/display state

This offline pass connects 186 accepted instructions in the repair clear/span
helpers and drive update to their existing callers and consumers. It also
checks the earlier damage-free drive initialization path and the purchase/repair
source crosswalk. Main's runtime base is `$800`. Original bytes and behavior are
preserved.

## Repair pixels and border consumers

`ClearRepairPanelFieldPixels` (`$1D5B8..$1D6A0`) starts at the selected bank
+$3FA and visits 96 rows across four planes. It zeroes byte 1, LONG 2..5,
WORD 8..9, bytes 11/12, WORD 14..15 and byte 16. Byte 0 retains its high nibble;
byte 6 retains its low nibble. Bytes 7, 10, 13 and 17 are untouched. This is a
field mask, not a solid rectangle clear. It advances A0 and does not restore it.
Its ordinary caller at `$1C99E` proceeds into the existing repair-panel rows.

`SetHorizontalFourPlaneSpan` (`$1D8CC`) and `SetVerticalFourPlaneSpan` (`$1D918`)
order signed endpoints and set bits in all four planes. Normal nonzero spans
are end exclusive. The repair-row caller draws the two horizontal and two
vertical sides at `$1CC72/$1CC9A` and `$1CC86/$1CCAC`. Both helpers save and
restore A0; they modify argument registers. Their body-first WORD counters do
not implement an empty zero-length span. The shown border setup uses X endpoints 148/195 and Y endpoints differing by
seven modulo a WORD; with the matching stack/return preservation, that setup
does not request a zero-length span. No such input is constructed or run, and
no global coordinate, clipping, stack or visible-output claim is made.

## Six physical drive records, separate shield state

`driveInstallationSlots` covers exactly `$4E2FC..$4E314`: six four-byte
`InstalledDriveRecord` views, each `gradeWord` at +0 and `damageWord` at +2.
The purchase selector advances its state cursor by four and title/price cursor
by eight. Its seventh entry is the distinct shield slot at `$4E314`, outside
this owner. Damage selection and repair callers use the adjacent WORD; the
source record names do not impose global grade/damage bounds or prove save
lifetime.

The original repair labels differ from the purchase title mapping for slots
3/4/5. The exact source crosswalk is preserved rather than choosing misleading
per-slot names:

| Slot | State address | Purchase title | Repair glyph label |
| --- | --- | --- | --- |
| 0 | `$4E2FC` | Ion Drives | ION DRIVE |
| 1 | `$4E300` | Plasma Drives | PLASMA DRIVE |
| 2 | `$4E304` | Fusion Plants | FUSION DRIVE |
| 3 | `$4E308` | Photon Drives | ANTIMAT DRIVE |
| 4 | `$4E30C` | Matter/Antimatter Drives | STAR DRIVE |
| 5 | `$4E310` | Star Drives | PHOTON DRIVE |

Repair caller order is 0,1,2,5,3,4. The pinned original font mapping decodes its
counted WORD glyph labels; this proves the selected source labels and state
addresses, not observed menu visibility or an intended correction.

## Derived terms and their consumers

`RefreshDriveStateAndOptionalFlightView` (`$6E98`) chooses the first nonzero
grade among the first five slots, otherwise the sixth even if its grade is
zero. For one-based slot S and grade G, finite WORD arithmetic gives
`limit = low16(8*low16(S*G)+128)`, `turn = low16(G+S)`, and
`range = (limit >> 2)+40`. It does not use the damage WORD. The existing retained
flag selects early return versus the established flight/encounter rebuild.

`UpdateDrivePerformanceAndServiceState` (`$2EF72`) selects the same grade and
reads its adjacent damage separately. It applies the original unsigned
`limit*(100-damage)/100` reduction before deriving range. The simple host model
uses an explicit damage 0..100 premise; the declaration is not a global bound.
`gDriveTranslationLimit` at `$4E704` caps the already restored flight translation,
`gDriveTurnStep` at `$4E332` supplies turn increments, and `gDriveCourseRange` at
`$4E69A` is used by the established course-lock range test and drive warning.

The leaf first increments `$2F092`, masks it to 31, and clears positive values.
An uninterrupted stable-memory prefix therefore leaves zero. The following
fuel/cargo branches compare nonzero shifted rates to that retained WORD. This
is a source-local observation, not measured gameplay or a behavior change.

The audit accounts for all eight explicit leaf stores. Its service counter
writes are two bytes at `$2F092..$2F094`, not the neighboring frozen producer
count at `$2F094..$2F096`. The bounded cargo loop can probe 25 WORDs and conditionally
decrement one; that is not a declaration of 25 commodities or ownership of the
WORD beyond the existing 24-commodity span. Under intact register/main-mapping
premises, the explicit leaf write domains exclude the known frozen/live counts,
saved offset and view/backup source prefixes. Wider memory, intervening IRQ,
current callback and runtime preservation remain unproved. No native effect
or receiver facts are promoted from this conditional envelope.
