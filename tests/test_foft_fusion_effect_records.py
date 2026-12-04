"""Existing primitive refinement retains adjacent face-header contracts."""

from tests.test_disk_set_state import data_request, editable
from tests.test_scoped_record_arrays import create, metadata

VERTICES = [
    {"name": f"vertex{i}ByteOffset", "type": "UWORD", "offset": 2 * i, "size": 2}
    for i in range(3)
]


def test_triangle_offset_record_refines_only_existing_vertex_array(
    tmp_path, monkeypatch
):
    _, target, _, call = editable(tmp_path, monkeypatch, record_data=bytes(10))
    create(call, 14)
    entries = []
    for start, end, params in [
        (4, 6, {"kind": "scalar", "width": 2, "name": "effectStyleWord"}),
        (6, 8, {"kind": "scalar", "width": 2, "name": "effectVertexCountWord"}),
        (8, 14, {"kind": "array", "width": 6, "array_stride": 2, "array_count": 3}),
    ]:
        ins = call("inspect", source_offset=start, end_offset=end, row_kind="data")
        req = data_request(ins, "range.data_block.element.set", params)
        entries.append(
            {
                k: req[k]
                for k in ["command_id", "context", "parameters", "evidence"]
                if k in req
            }
        )
    call(
        "interpret_batch",
        expected_revision=req["expected_revision"],
        member_id="main",
        entries=entries,
    )
    before = metadata(target)["data_block_layouts"][-1]["elements"]
    sibling = (target / "overlay.s").read_bytes()
    ins = call("inspect", source_offset=8, end_offset=14, row_kind="data")
    result = call(
        "interpret",
        **data_request(
            ins,
            "range.data_block.records.declare",
            {
                "record_type": "TriangleVertexByteOffsets",
                "record_size": 6,
                "record_count": 1,
                "record_stride": 6,
                "fields": VERTICES,
                "field_presentation": True,
            },
        ),
    )
    after = metadata(target)["data_block_layouts"][-1]["elements"]
    assert after[:2] == before[:2]
    assert len(after) == 3
    assert after[2]["provenance"]["primitive_array_refinement"] == before[2]
    assert (after[2]["offset"], after[2]["width"]) == (4, 6)
    assert result["verification"]["media_exact"]
    assert (target / "overlay.s").read_bytes() == sibling
    text = (target / "main.s").read_bytes()
    assert all(f"vertex{i}ByteOffset".encode() in text for i in range(3))
    action = result["actions"][0]["action_id"]
    undone = call("rollback", expected_revision=result["revision"], action_id=action)
    assert metadata(target)["data_block_layouts"][-1]["elements"] == before
    call("rollback", expected_revision=undone["revision"], action_id=action, redo=True)
    assert (target / "main.s").read_bytes() == text
