"""Mixed face runs use ordinary scoped records without a throwaway array edit."""

import pytest

from tests.test_disk_set_state import data_request, editable
from tests.test_scoped_record_arrays import create, metadata
from tests.test_scoped_scalar_arrays import snapshot


def params(vertices, count):
    fields = [
        {"name": "styleIndex", "type": "UWORD", "offset": 0, "size": 2},
        {"name": "vertexCount", "type": "UWORD", "offset": 2, "size": 2},
    ] + [
        {
            "name": f"vertex{i}ByteOffset",
            "type": "UWORD",
            "offset": 4 + 2 * i,
            "size": 2,
        }
        for i in range(vertices)
    ]
    return {
        "record_type": {
            3: "TriangleFaceRecord",
            4: "QuadFaceRecord",
            6: "HexagonFaceRecord",
        }[vertices],
        "record_size": 4 + 2 * vertices,
        "record_count": count,
        "record_stride": 4 + 2 * vertices,
        "field_presentation": True,
        "fields": fields,
    }


def run_request(call, overlap=False):
    entries = []
    for start, end, v, n in [
        (4, 40, 4, 3),
        (40, 60, 3, 2),
        (60, 84, 4, 2),
        (84, 100, 6, 1),
    ]:
        if overlap and start == 60:
            start, end = 56, 80
        i = call("inspect", source_offset=start, end_offset=end, row_kind="data")
        b = data_request(i, "range.data_block.records.declare", params(v, n))
        revision = b["expected_revision"]
        entries.append(
            {
                k: b[k]
                for k in ["context", "command_id", "parameters", "evidence"]
                if k in b
            }
        )
    return {"expected_revision": revision, "member_id": "main", "entries": entries}


def test_four_mixed_runs_preserve_aliases_and_exact_output(tmp_path, monkeypatch):
    _, target, _, call = editable(
        tmp_path, monkeypatch, record_data=bytes(96), record_label=(8, "insideQuad")
    )
    create(call, 100)
    sib = (target / "overlay.s").read_bytes()
    r = call("interpret_batch", **run_request(call))
    assert len(r["actions"]) == 4
    es = metadata(target)["data_block_layouts"][-1]["elements"]
    assert [
        (e["offset"], e["width"], e["array_count"], e["array_stride"]) for e in es
    ] == [(0, 36, 3, 12), (36, 20, 2, 10), (56, 24, 2, 12), (80, 16, 1, 16)]
    assert b"insideQuad:" in (target / "main.s").read_bytes()
    assert (target / "overlay.s").read_bytes() == sib
    assert (
        r["verification"]["media_exact"] and r["verification"]["all_placement_coverage"]
    )
    after = (target / "main.s").read_bytes()
    replay = call("regenerate", expected_revision=r["revision"])
    assert (target / "main.s").read_bytes() == after
    action = r["actions"][1]["action_id"]
    undone = call("rollback", expected_revision=replay["revision"], action_id=action)
    assert (target / "main.s").read_bytes() != after
    call("rollback", expected_revision=undone["revision"], action_id=action, redo=True)
    assert (target / "main.s").read_bytes() == after
    assert (target / "overlay.s").read_bytes() == sib


def test_overlapping_run_batch_is_rejected_atomically(tmp_path, monkeypatch):
    _, target, _, call = editable(tmp_path, monkeypatch, record_data=bytes(96))
    create(call, 100)
    before = snapshot(target)
    with pytest.raises((ValueError, RuntimeError)):
        call("interpret_batch", **run_request(call, True))
    assert snapshot(target) == before
