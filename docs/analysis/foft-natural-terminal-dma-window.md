# Terminal tail, IRQ traffic and the following note

The [filtered bus receipt](foft-natural-terminal-dma-window.json) records a
second, fresh original-media replay. Its hold-two qualification takes the same
125 visits as the [source-qualified IRQ witness](foft-natural-completion-irq.md).
The complete captured registers, requested memory/custom registers and stop
event at that boundary are identical between the two runs. That is sampled
repeatability, not a claim that every hidden device state has been compared.
All 253 canonical phases pass; there are no assigned guest values or changed
normal inputs.

## Ordered memory and interrupt boundary

The existing decoder re-reads all four full bus sidecars and exactly reproduces
the runner's selected-window report, with no drops or omitted matches. It sees
**81 contiguous channel-three WORD reads** at source offsets **18,838 through
18,998**. The final address is `$5E3B8`, the sample's last WORD before exclusive
end `$5E3BA`. All values match the existing instrument-1 asset. No write to
the retained head or tail windows is recorded.

The ordered boundary is:

| Event | Native file | Row / hpos | Derived CCK |
| --- | ---: | --- | ---: |
| Last asset WORD fetched | 10669 | 202 / `$13` | 758017941 |
| Level-4 vector WORD reads at `$70/$72` | 10669 | 208 / 76, 78 | 758019360, 758019362 |
| CPU custom event at DMACON, value 8 | 10669 | 208 / 140 | 758019424 |
| First sample-head WORD fetched | 10669 | 209 / `$13` | 758019530 |
| Following note stores hold 192 | 10670 | 14 / 132 | 758046429 |
| Later CPU DMACON event, value `$8008` | 10671 | 4 / 180 | 758115258 |
| Next head offsets 2, 0, 2 | 10671 | 5, 6, 7 / `$13` | retained in JSON |

The native container label is kept distinct from the CPU stop's frame number.
CCK positions are derived from the captured start event, its row/hpos, the
recorded 313×227 geometry and ordered file indices. The separate writer watch
reports its mask-8 access **two CCK later** than this bus custom event. The
receipt preserves that difference; it does not equate event models or claim
a per-slot PC from the bus format.

## Vector and frame evidence

The full sidecars also permit a read-only projection onto the four-byte
level-4 vector, the bounded original IRQ code, and the previously observed
stack addresses. No additional live-memory operation or wider runtime command
is needed. The vector reads at IPL 4 assemble `$584DE`; the stack traffic
forms the same 68000 SR/PC frame as the independent IRQ witness, followed by
matching handler-code reads, D0 save/restore and frame reads for return.
Every recorded IRQ-code WORD matches the pinned owner, and there are no
recorded writes to that code window.

Reads of code bytes alone do not prove retirement: the same profile includes
other reads at the handler's address outside this exception. The vector/frame
traffic and the separately source-qualified entry, mask and writer are
therefore retained as distinct evidence. CPU custom-register events retain
**unknown direction** under the pinned emitter. The actual mask-8 **write**
and its PC are established by the first run's backend-confirmed writer watch,
not invented for the second run's slot record.

## Distinguishing the later startup

The final tail read, vector dispatch and first head read all precede the
following note's instrument/hold/phase publications. This is not merely a
tracker programmer clearing DMA before replacing the note. The following
note then goes through phase 2 to 1, a later `$8008` custom event, and the
head sequence **2 → 0 → 2**. That is distinct from the preceding terminal-tail
sequence. Source semantics permit the startup stale-pointer fetch to be
discarded; observing it does not prove that old data was audible.

The report establishes this bounded **terminal-buffer/IRQ/next-note order**.
It supports the stock rollover interpretation, but does not certify a full
9,500-WORD iteration: the original note's actual enable edge and earlier
reads are absent, and the internal working pointer/length and current ADKCON
attachment state were not read out. Neither a last-address fetch, an IRQ nor
a cleared DMA bit establishes final audible drain. No complete mutable-bank
hash, all-writer invariant or real-hardware timing parity is claimed.

## Reproduction and checks

```sh
python -m amiga_reversing.tools.foft_count_ownership_scenario \
  --stage music-completion-bus --output <fresh-private-scenario.json>
```

Recipe SHA-256:
`6d09c3115cffcee9864082ae01a6cee70fb52d70c3817b552b4abbe3f99da189`.
Use the same pinned original-media CLI and fresh private state as the IRQ
witness. The author reproduces both actually executed recipes exactly.
The tail capture is four native files; the qualification remains bounded at
256 visits/512 frames. Keep source-qualified stops and bus positions separate.

An earlier draft requested native retired coverage over custom-register space.
Source inspection showed that this violates the canonical Chip RAM identity
window contract, so it was stopped during source qualification, before an
emulator or game run. The executed recipe uses the supported bus-only capture;
no validator, admission check or runtime guard was changed. No observation is
claimed for that draft.

Fresh native and vasm builds match all three independently assembled members
and the shared music-9 owner slice. Four direct plus one embedded placement
independently re-decode; 287 regenerated sectors produce the original-identical
IPF. All 37 INCBINs and target exports are unchanged. The focused aggregate
suite passes **717 tests, with 2 optional skips**; Ruff and diff checks pass.
Recorded unrelated scalar-footprint `[partial]`, alias/ORG and missing inert-plan
baselines were not rerun. No rebuilt-media execution is inferred from byte
identity. Raw sidecars, ROM, disk and PCM values remain private.

## Follow-up plan at this checkpoint

To turn the conditional whole-iteration interpretation into a recorded chain,
start from the earlier natural channel-three note rather than repeat this
last-tail profile alone. The existing prefix observes voice three at hold 4
in frame 10473, before its next ordinary note. Qualify the track-three selector
`$58CE6` at its naturally due row, verify the actual `AudioStartVoice` receiver
and sample programming, then use the unique voice-three selector `$583A6`
to reach and watch the stock DMA-set at `$58488`. On the next tick record the
request clear at `$58496` and enable at `$5849E`, including whether startup
INTREQ was already set. Carry the same voice/header and natural timing to the
known terminal window; capture current ADKCON state as well. No phase, note,
request, counter or input state should be forced to obtain this chain.

That is the next useful evidence domain. Audible drain requires a separate
output observation and a defined output criterion; another IRQ-only or
first-fetch replay would not settle it.

The [subsequent same-run startup/terminal proof](foft-audio-startup-terminal-synthesis.md)
now observes the earlier control sequence and measures a length-consistent
DMA-fetch span, with 180 retained timestamps checked. The pre-enable request
was already set, so its origin and fresh startup edge remain unisolated;
audible output was not measured. That report supersedes repeating the
enable-edge proposal as the next standalone task.
