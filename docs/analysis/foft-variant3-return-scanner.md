# Variant3 return into the scenery scanner

The [filtered receipt](foft-variant3-return-scanner.json) joins the actual
Variant3 call/entry/return to its small restore, enclosing return, first natural
miss and second scanner group. The cold original-media replay completes all
228 canonical phases with current source-byte identity. No PC, callback, count
or game memory was assigned. This extends the existing levelled route without
adding input events.

## Record identity and the natural miss

At frame 10472, the call at `$E80E` uses A1=`$28080` (Variant3), enters that
callee, and returns to `$E810`. The later small restore independently reloads
M=2 and advances both cursors 32 bytes. The restored twelve-byte rows are:

| Restored offset | XYZ WORDs | Callback LONG | Tail WORD |
| --- | --- | --- | --- |
| 0 | -273, -2897, 5304 | `$29318` (Variant6) | 0 |
| 12 | 926, -2806, 5304 | `$28080` (Variant3) | 0 |

The actual Variant3 call's selected twelve-byte record matches restored row 1,
not row 0. Equal depths and the source ordering loop's equal-depth swap explain
why sorted call order must not be identified with restored address order. A
stored Variant6 pointer is not an observation of a second actual call/entry.

The scanner then reaches `$4AECE`, with A0=`$E816`, D7.W=1 and low XYZ WORDs
`-273,-2897,5304`. Cache X/Y is `76,85`. The source projection produces X=147,
Y=203. The captured X difference at `$4AF5A` is 71: the original `CMP #8/BGT`
rejects X before the Y test. This is a genuine normal miss, not a forced cache
or coordinate. `$4AF5E` has A0=`$E820`, still D7.W=1; after DBF the next
`$4AECE` has D7.W=0 and low WORDs `0,926,-2806`.

Those three WORDs are row 0's tail followed by row 1's X/Y. They are not the
XYZ of a twelve-byte row. The capture reads a twelve-byte observation window;
the original scanner performs three WORD loads at +0/+2/+4. Source offsets,
register values and the snapshots agree. No bus-width trace was taken here.
The optional +10 tag position for the second group would address row 1's
callback low WORD, not its tail; this run does not claim that conditional load
executed. A fourth group or zero divisor was not manufactured or observed.

## Outer copy boundary

After the scanner's ordinary exit and the 60-byte register pop, `$4AF74` has
A0=`$4AF80`, A1=`$15BD0`, D0.W=399, SP=`$B3C2`. At `$4AF7C`, A0=`$4BC00`,
A1=`$16850`, D0.W=`$FFFF`, with the same SP. Both cursors advance 3,200 bytes,
matching the two-LONG, 400-iteration source loop. D7.W=`$12C5` here is restored
outer state; it is not the inner scanner's row count.

The first 512 destination bytes after the copy equal the captured backup
prefix before it, SHA-256
`817da42ca4a3e360432f5be766b0fff8fa02fcffe2d85448e6205584ff822150`.
The existing read-count and 64-byte limits are unchanged: eight reads cover
that prefix. This does not compare the remaining 2,688 bytes, establish
uninterrupted backup preservation, or authenticate the original pre-save
contents. The [source address correction](foft-scenery-count-ownership.md#corrected-outer-window-source-address)
keeps this work window distinct from instruction PC `$15084`.

## Reproduction and qualification

Generate a fresh private recipe:

```sh
python -m amiga_reversing.tools.foft_count_ownership_scenario \
  --stage return-scanner --output <fresh-private-scenario.json>
```

Its SHA-256 is
`cbe2a89d638ff03135bb51cf62946a37909d79fa3408e7929ad51e07120634df`.
Run the normal `copperline_session --original-media-prefix foft` with the
pinned inputs, existing Copperline 1.0.0 and a fresh private state directory.
The first four added anchors guard the normal scanner exit; absence of the
natural miss fails the bounded attempt. The outer copy anchors allow that exit
and retain the mode/abort guards.

The first run hit all 228 phases but its separate final identity sample crossed
from `$4AF7C` into writable data at `$4AF80`, leaving the receipt incomplete.
The generic terminal-code-window fix reran the exact recipe from cold boot:
all captures match and final qualification now rereads `$4AF70..$4AF80`.
The earlier incomplete receipt is not relabelled as successful.

This closes the requested sampled Variant3-to-scanner connection and a bounded
outer-copy result. Initial N for this invocation, complete callback provenance,
continuous alias/IRQ/DMA preservation, other modes and source-built-media live
equivalence remain separate. The [verification receipt](foft-return-scanner-verification.json)
records 627 passing focused tests and two optional skips. The valid-code/data-
boundary regression fails on the pinned preimage while changed code remains
rejected. Native/vasm and independent five-placement IPF reconstruction still
match the existing exact build receipt; all 37 INCBINs and the target export
are unchanged.
