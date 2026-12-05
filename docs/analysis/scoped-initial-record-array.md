# Initial records in an inspected data owner

A bounded record declaration previously needed an accepted data owner, even when
both the owner extent and record contract were already proved. Creating that
owner solely to obtain the next native context forced an intermediate projection.
Range creation now accepts an optional `record` object, with the existing record
array shape/field parameters:

```json
{
  "name": "samples",
  "default_unit": "word",
  "record": {
    "record_type": "HeightStyleSample",
    "record_size": 4,
    "record_count": 16,
    "record_stride": 4,
    "field_presentation": true,
    "fields": [
      {"name": "height", "type": "WORD", "offset": 0, "size": 2},
      {"name": "style", "type": "WORD", "offset": 2, "size": 2}
    ]
  }
}
```

Submit this through `range.data_block.layout.create` with its exact inspected
range context and ordinary evidence. The selection must be entirely data in one
contiguous unowned source span. The new owner is derived from that span; the
request cannot supply a layout identity or move its coordinates. Existing owners
still use `range.data_block.records.declare`. This is not a dependent draft
catalog or a way to replace an existing scalar/record contract.

The authoring command composes the existing `create_manual_data_block_layout`
and `declare_manual_record_array` journal actions. Both are validated before the
normal candidate projection/assembly and atomic publication. Record validation
retains exact widths, count/stride/full extent, flat field semantics, alignment,
existing type conflicts and source/member containment. Scoped validation also
requires the initial binding to name precisely this newly derived owner.
No renderer, analysis engine, code-admission or media-verification rule changed.

The two existing action identities remain visible in history. Undo the binding
before its owner; redo the owner before its binding. A failed shape or candidate
publishes neither action. Source bytes, labels, imported facts and unrelated
members retain the ordinary preservation and verification rules.

The synthetic tests in
[`test_scoped_initial_record_array.py`](../../tests/test_scoped_initial_record_array.py)
cover exact replay, field rendering and interior labels, two-action undo/redo,
wrong shapes/extents, partial overlap, stale/moved contexts, forged owner binding
and candidate failure. Existing record, field-presentation, extension, list and
refinement suites exercise compatibility. This feature removes one owner-only
projection when both contracts are already supported; it does not make a draft
supply future native contexts or certify a game/runtime result.
