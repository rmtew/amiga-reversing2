"""Create an inspected data owner and its initial record without a draft context."""

import copy

import pytest

from tests.test_disk_set_state import data_request, editable
from tests.test_scoped_record_arrays import FIELDS, metadata
from tests.test_scoped_scalar_arrays import snapshot


def initial(call, **updates):
    selected = call("inspect", source_offset=4, end_offset=32, row_kind="data")
    record = dict(record_type="Pair", record_size=4, record_count=7,
                  record_stride=4, fields=copy.deepcopy(FIELDS), field_presentation=True)
    record.update(updates)
    return data_request(selected, "range.data_block.layout.create",
                        dict(name="pairs", default_unit="word", record=record))


def test_initial_records_one_checked_transaction_replay_and_two_action_undo(tmp_path, monkeypatch):
    _, target, _, call = editable(tmp_path, monkeypatch, scalar_array=True)
    source = (target / "main.s").read_bytes()
    sibling = (target / "overlay.s").read_bytes()
    before = metadata(target)
    saved = call("interpret", **initial(call))
    assert [a["kind"] for a in saved["actions"]] == [
        "create_manual_data_block_layout", "declare_manual_record_array"]
    assert saved["verification"]["media_exact"]
    after = metadata(target)
    owner = after["data_block_layouts"][-1]
    assert (owner["source_start"], owner["source_end"]) == (4, 32)
    element = owner["elements"][0]
    assert element["offset"] == 0 and element["width"] == 28
    assert element["array_count"] == 7 and element["array_stride"] == 4
    assert element["type_binding"]["owner_action_id"] == saved["actions"][1]["action_id"]
    output = (target / "main.s").read_bytes()
    assert b"Pair_category" in output and b"existingArrayWord:" in output
    assert (target / "overlay.s").read_bytes() == sibling
    revision = saved["revision"]
    for action in reversed(saved["actions"]):
        revision = call("rollback", expected_revision=revision,
                        action_id=action["action_id"])["revision"]
    assert metadata(target) == before
    assert (target / "main.s").read_bytes() == source
    for action in saved["actions"]:
        revision = call("rollback", expected_revision=revision,
                        action_id=action["action_id"], redo=True)["revision"]
    assert metadata(target) == after
    assert (target / "main.s").read_bytes() == output
    assert call("regenerate", expected_revision=revision)["verification"]["media_exact"]


@pytest.mark.parametrize("updates", [
    {"record_count": 8}, {"record_count": True}, {"record_count": 2**32},
    {"record_stride": 2}, {"record_stride": 0}, {"record_size": 0},
    {"extend_fields": True}, {"field_presentation": False},
    {"layout_id": "foreign"}, {"offset": 4}, {"width": 28},
    {"fields": [FIELDS[0], {**FIELDS[1], "offset": 0}]},
    {"fields": [{**FIELDS[0], "size": 4}]},
    {"fields": [{**FIELDS[0], "source_window": 7}]},
])
def test_initial_record_invalid_shape_leaves_no_owner_or_history(tmp_path, monkeypatch, updates):
    _, target, _, call = editable(tmp_path, monkeypatch, scalar_array=True)
    request = initial(call, **updates)
    before = snapshot(target)
    with pytest.raises((ValueError, RuntimeError)):
        call("interpret", **request)
    assert snapshot(target) == before


def test_initial_record_refuses_existing_partial_owner(tmp_path, monkeypatch):
    _, target, _, call = editable(tmp_path, monkeypatch, scalar_array=True)
    request = initial(call)
    selected = call("inspect", source_offset=8, end_offset=16, row_kind="data")
    call("interpret", **data_request(selected, "range.data_block.layout.create", {"name": "other"}))
    request = initial(call)
    before = snapshot(target)
    with pytest.raises((ValueError, RuntimeError)):
        call("interpret", **request)
    assert snapshot(target) == before


def test_initial_record_stale_or_changed_source_window_is_atomic(tmp_path, monkeypatch):
    _, target, _, call = editable(tmp_path, monkeypatch, scalar_array=True)
    request = initial(call)
    for altered in [
        {**request, "expected_revision": "0" * 64},
        {**request, "context": {**request["context"], "source_span": {
            **request["context"]["source_span"], "end_offset": 36}}},
    ]:
        before = snapshot(target)
        with pytest.raises((ValueError, RuntimeError)):
            call("interpret", **altered)
        assert snapshot(target) == before


def test_initial_record_refuses_a_forged_binding_owner(tmp_path, monkeypatch):
    from amiga_reversing.disasm import manual_action_catalog
    _, target, _, call = editable(tmp_path, monkeypatch, scalar_array=True)
    request = initial(call)
    original = manual_action_catalog.listing_range_catalog_manual_payload
    def forge(*args, **kwargs):
        actions = original(*args, **kwargs)
        actions[1][1]["data_block_element"]["layout_id"] = "foreign"
        return actions
    monkeypatch.setattr(manual_action_catalog, "listing_range_catalog_manual_payload", forge)
    before = snapshot(target)
    with pytest.raises(ValueError, match="exact inspected member owner"):
        call("interpret", **request)
    assert snapshot(target) == before


def test_initial_record_candidate_failure_publishes_neither_action(tmp_path, monkeypatch):
    from amiga_reversing.disasm import disk_set_state
    _, target, _, call = editable(tmp_path, monkeypatch, scalar_array=True)
    request = initial(call)
    def fail(*args, **kwargs):
        raise ValueError("synthetic candidate failure")
    monkeypatch.setattr(disk_set_state, "_member_packages", fail)
    before = snapshot(target)
    with pytest.raises(ValueError, match="synthetic candidate failure"):
        call("interpret", **request)
    assert snapshot(target) == before
