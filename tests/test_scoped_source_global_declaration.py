"""Explicit source identities do not promote aliases or classify executable bytes."""

import json

import pytest

from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.disasm.disk_set_state import (
    _member_source_global_declaration_available,
)
from tests.test_disk_set_state import editable, request
from tests.test_scoped_code_entry import snapshot


def setup(tmp_path, monkeypatch, *, imports=()):
    alias = {
        "addr": 0x100A,
        "name": "runtimeCandidate",
        "seed_origin": "manual_analysis",
        "review_status": "seeded",
        "citation": "Independent runtime alias, not source ownership",
    }
    root = {
        "hunk": 0,
        "addr": 0,
        "name": "existingRoot",
        "seed_origin": "manual_analysis",
        "review_status": "seeded",
        "citation": "Independent source-global point",
    }
    return editable(
        tmp_path,
        monkeypatch,
        reference_entry=True,
        record_imports=imports,
        runtime_labels=[alias],
        source_labels=[root],
    )


def declaration(inspected, name="restoredEntry"):
    r = request(inspected)
    r.update(command_id="label.declare_source_global", parameters={"name": name})
    r["evidence"]["reason"] = (
        "Synthetic explicit source identity; classification remains separate."
    )
    return r


def test_declaration_preserves_runtime_alias_and_needs_separate_checked_code_action(
    tmp_path, monkeypatch
):
    _, target, _, call = setup(tmp_path, monkeypatch)
    before = call("inspect", source_offset=10, row_kind="label")
    commands = [c["command_id"] for c in before["commands"]]
    assert "label.declare_source_global" in commands and "row.seed.code" not in commands
    original = snapshot(target)
    result = call("interpret", **declaration(before))
    assert result["verification"]["media_exact"]
    text = (target / "main.s").read_text()
    assert "restoredEntry:" in text and "#9" not in text
    owner = DiskSet.load(target, project_root=target.parent.parent)
    meta = json.loads(
        (target / owner.members["main"]["analysis"]["metadata"]["path"]).read_text()
    )
    assert meta["absolute_code_labels"][0]["name"] == "runtimeCandidate"
    assert meta["seeded_code_entrypoints"] == []
    after = call("inspect", source_offset=10, row_kind="label")
    assert after["row"]["canonical_label_address_domain"] == "source"
    assert after["row"]["canonical_label_address"] == 10
    assert "label.declare_source_global" not in [
        c["command_id"] for c in after["commands"]
    ]
    assert "row.seed.code" in [c["command_id"] for c in after["commands"]]
    undo = call(
        "rollback",
        action_id=result["actions"][0]["action_id"],
        expected_revision=result["revision"],
    )
    assert (target / "main.s").read_bytes() == original[
        next(p for p in original if str(p) == "main.s")
    ]
    call(
        "rollback",
        action_id=result["actions"][0]["action_id"],
        redo=True,
        expected_revision=undo["revision"],
    )
    ready = call("inspect", source_offset=10, row_kind="label")
    r = declaration(ready)
    r.update(command_id="row.seed.code", parameters={})
    call("interpret", **r)
    assert "#9" in (target / "main.s").read_text()


def test_source_name_does_not_displace_an_unnamed_scalar_contract(
    tmp_path, monkeypatch
):
    scalar = {
        "hunk": 0,
        "addr": 10,
        "end": 14,
        "type": "data",
        "unit": "word",
        "seed_origin": "manual_analysis",
        "review_status": "seeded",
        "citation": "Protected scalar",
    }
    _, target, _, call = setup(tmp_path, monkeypatch, imports=(scalar,))
    selected = call("inspect", source_offset=10, row_kind="label")
    call("interpret", **declaration(selected))
    selected = call("inspect", source_offset=10, row_kind="label")
    assert "row.seed.code" not in [c["command_id"] for c in selected["commands"]]
    before = snapshot(target)
    r = declaration(selected)
    r.update(command_id="row.seed.code", parameters={})
    with pytest.raises(ValueError, match="not available"):
        call("interpret", **r)
    assert snapshot(target) == before


@pytest.mark.parametrize(
    "change", ["override", "local", "collision", "other_member", "stale"]
)
def test_declaration_rejects_address_overrides_collisions_and_wrong_scope(
    tmp_path, monkeypatch, change
):
    _, target, _, call = setup(tmp_path, monkeypatch)
    selected = call("inspect", source_offset=10, row_kind="label")
    r = declaration(selected)
    if change == "override":
        r["parameters"]["addr"] = 0
    elif change == "local":
        r["parameters"]["name"] = ".inner"
    elif change == "collision":
        r["parameters"]["name"] = "existingRoot"
    elif change == "stale":
        call("interpret", **declaration(selected))
    before = snapshot(target)
    with pytest.raises(
        (ValueError, RuntimeError),
        match="name|source|label|scope|member|revision|blocked|global",
    ):
        call("interpret", member="overlay" if change == "other_member" else "main", **r)
    assert snapshot(target) == before


@pytest.mark.parametrize(
    "change",
    ["range", "hunk", "outside", "local", "ambiguous", "already_source", "linked"],
)
def test_declaration_requires_one_independent_inspected_global_source_point(
    tmp_path, monkeypatch, change
):
    project, target, _, call = setup(tmp_path, monkeypatch)
    row = dict(call("inspect", source_offset=10, row_kind="label")["row"])
    owner = DiskSet.load(target, project_root=project)
    member = "main"
    if change == "range":
        row["end_offset"] += 2
    elif change == "hunk":
        row["section_index"] = 1
    elif change == "outside":
        row["start_offset"] = row["end_offset"] = 10000
    elif change == "local":
        row["label"] = ".inner"
    elif change == "ambiguous":
        row["canonical_label_ambiguous"] = True
    elif change == "already_source":
        row["canonical_label_address_domain"] = "source"
    else:
        member = "return_view"
    assert not _member_source_global_declaration_available(owner, member, row)


def test_member_declaration_rehashes_actual_bytes_and_keeps_member_receipt_scope(
    tmp_path, monkeypatch
):
    project, target, media, _ = setup(tmp_path, monkeypatch)
    from amiga_reversing.disasm import restoration

    owner = DiskSet.load(target, project_root=project)
    raw = owner.recover(media)[0]["main"]
    path = tmp_path / "main.bin"
    path.write_bytes(raw)

    def call(operation, **body):
        return restoration.execute(
            target.name,
            {
                "operation": operation,
                "member_id": "main",
                "input_mode": "member",
                "member_paths": {"main": str(path)},
                **body,
            },
        )

    selected = call("inspect", source_offset=10, row_kind="label")
    path.write_bytes(bytes(len(raw)))
    before = snapshot(target)
    with pytest.raises(ValueError, match="SHA-256"):
        call("interpret", **declaration(selected))
    assert snapshot(target) == before
    path.write_bytes(raw)
    result = call("interpret", **declaration(selected))
    assert result["verification"]["verification_scope"] == "member"
    assert result["verification"]["media_exact"] is None
    assert result["verification"]["all_placement_coverage"] is None
    assert "#9" not in (target / "main.s").read_text()


@pytest.mark.parametrize("kind", ["source", "entity", "runtime", "equate"])
def test_declaration_checks_the_complete_existing_member_name_namespace(tmp_path, kind):
    from types import SimpleNamespace

    from amiga_reversing.disasm.disk_set_state import (
        _validate_member_source_global_declaration,
    )

    entries = {
        "source": ("seeded_code_labels", {"name": "taken", "hunk": 0, "addr": 0}),
        "entity": ("seeded_entities", {"name": "taken", "hunk": 0, "addr": 2}),
        "runtime": ("absolute_code_labels", {"name": "taken", "addr": 0x1002}),
        "equate": ("target_equates", {"name": "taken", "value": 1}),
    }
    key, item = entries[kind]
    (tmp_path / "metadata.json").write_text(json.dumps({key: [item]}))
    owner = SimpleNamespace(
        root=tmp_path,
        owner=lambda member: ("main", 0),
        members={
            "main": {
                "analysis": {"metadata": {"path": "metadata.json"}},
                "context": {"load_address": 0x1000},
            }
        },
    )
    with pytest.raises(ValueError, match="collides"):
        _validate_member_source_global_declaration(
            owner, "main", {"hunk": 0, "addr": 10, "name": "taken"}
        )


def test_a_point_declaration_does_not_rebind_an_existing_runtime_alias_spelling(
    tmp_path, monkeypatch
):
    _, target, _, call = setup(tmp_path, monkeypatch)
    selected = call("inspect", source_offset=10, row_kind="label")
    before = snapshot(target)
    with pytest.raises(ValueError, match="runtime alias"):
        call("interpret", **declaration(selected, "runtimeCandidate"))
    assert snapshot(target) == before


def test_a_declaration_cannot_add_a_competing_source_owner_at_the_same_point(tmp_path):
    from types import SimpleNamespace

    from amiga_reversing.disasm.disk_set_state import (
        _validate_member_source_global_declaration,
    )

    (tmp_path / "metadata.json").write_text(
        json.dumps(
            {"seeded_code_labels": [{"name": "priorOwner", "hunk": 0, "addr": 10}]}
        )
    )
    owner = SimpleNamespace(
        root=tmp_path,
        owner=lambda member: ("main", 0),
        members={
            "main": {
                "analysis": {"metadata": {"path": "metadata.json"}},
                "context": {"load_address": 0x1000},
            }
        },
    )
    with pytest.raises(ValueError, match="existing source identity"):
        _validate_member_source_global_declaration(
            owner, "main", {"hunk": 0, "addr": 10, "name": "anotherOwner"}
        )
