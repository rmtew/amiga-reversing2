# Next project-level boundary: object record to actual draw invocation

The representative audio work has established original-bank timing, replacement
bank identity, a [map/track/note and repeat-preparation chain](foft-bank5-loop-repeat.md),
and separately qualified register/DMA
observations. Those sampled cases do not discharge the rendering map's four
model-derived callback/count/record-transport obligations. The next substantial
unit should return to that producer-to-consumer boundary, rather than gather
more equivalent audio samples or unrelated parser/shop labels.

## Existing source facts to reuse

These coordinates are rechecked against the current accepted generated main
listing and the existing source audits; they are not newly admitted entrypoints.

| Role | Source anchor/storage | Existing contract and limit |
| --- | --- | --- |
| Object-view builder | `BuildPackedObjectViewRecords` `$2A662` | Saves 36 register bytes, then a separate accepted-count WORD |
| Live state count | `$4F218` | Loaded at pass start; not a global capacity invariant |
| Frozen action-pass count | `$2F094` | Distinct snapshot, not the later global render count |
| Source scan | `ObjectViewScanState` `$2A6A2` | A0 state, A2 orientation, A4 action; normal marker zero is distinct from `$F0F0` |
| State storage | `$4E818`, 20-byte records | Local/origin WORDs, marker +12, category +14, model/callback LONG +16 |
| Orientation storage | `$2B994`, 10-byte views | Its first three WORDs are copied to the selected model's six-byte prefix |
| Action storage | `$4ED18`, 20-byte records | Independent ownership and indexed-write/count premises remain conditional |
| Packed view storage | `viewObjectRecords` `$E816`, twelve-byte source rows | XYZ +0/+2/+4, callback LONG +6, normal state-byte key +10; not a sixteen-byte packed type |
| Callback reload/call/return | `$E7B2` / `$E80E` / `$E810` | Reload is into A1 from selected view +6; actual call is JSR (A1) |
| Render count / small backup | `$4E726` / `$EB16` | Separate from state/action counts and the outer 3,200-byte scenery snapshot |

The builder copies state LONG +16 into view +6, then reads state +16 again into
A3. It writes the three orientation WORDs to model-minus-six through model-minus-
two. These are shared per-model words, not private fields retained in each packed
row. Equal callback pointers do not establish equal or fresh orientation; another
row for that model can write the same prefix. IRQ/device interference is a
separate lifetime question. Keep the actual copied and reloaded values distinct.

The static tools `foft_object_motion_count_audit`, `foft_action_ownership_audit`
and `foft_render_contract_audit` already encode the relevant source premises.
Do not repeat a broad writer inventory or turn their conditional source-slot
range into an invariant merely because one runtime count falls inside it.

## Next executable observation

1. Reuse the existing original cold-boot/normal flight prefix through
   `after_panel_frame`; no music reload is required for this first object case.
2. Bound a normal builder/scan visit at `$2A662/$2A6A2`. Record live count,
   frozen count, scan/output cursors, D4 source-byte key and actual state,
   orientation and action views. Select an ordinary marker-zero row naturally;
   never manufacture a count, model or deployment.
3. Follow that row's callback copy and separate model reload, and retain the
   six-byte orientation prefix before/after its real writes. Reuse canonical
   record declarations and accepted instruction keys.
4. Relate the produced row through actual permutation/selection to `$E7B2` and
   `$E80E`, using its normal state-byte key and captured lineage. A matching
   callback address alone is insufficient when multiple rows share a model.
   Check the actual return at `$E810` within that invocation.
5. Separate a sampled value/return from an all-writer or all-target proof. If
   continuous preservation is required, use a supported bounded write observer
   with explicit CPU/IRQ/device domains and loss accounting. Endpoint equality
   or a different invocation after a frame-wide bus interval cannot substitute.

A bounded run may encounter a different accepted model or miss a pending target.
Record that result rather than forcing it or promoting raw callbacks to code.
Only add native transport facts when the evidence meets their normal checked
admission and ownership requirements.

## Priority after this audio checkpoint

| Candidate | Assessment |
| --- | --- |
| Object/model header and packed callback transport | Highest value: a specific remaining game-loop rendering chain with existing source contracts and normal-flight entry |
| Other-mode/COP2 presentation and wider IRQ/DMA aliases | Still open; requires mode-specific provenance and observed ordering, not a universal order borrowed from Hartley |
| More replacement banks, exhaustive patterns or audible drain | Independent obligations; current audio samples do not justify sweeping closure, but similar samples are lower priority than the object chain |

The subsequent [ordinary-object observation](foft-object-header-draw.md) now
closes one sampled state-slot/copy/reload/header/packed-selection/call/return
chain using normal pitch controls. It preserves the negative launch and
planet-alignment controls, and does not close the four general native callback
obligations or continuous header lifetime. Its next boundary is the still-raw
receiver body and its matrix/projection/raster consumers, not another audio
sample or a guessed entrypoint.
