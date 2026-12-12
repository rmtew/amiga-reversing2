"""Point-scoped memory imports use ordinary load/alias transfer and writer."""

import copy

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_entry_cells as ec
from amiga_reversing.tools import definition_routine_inputs as ri
from amiga_reversing.tools.definition_revisions import RevisionStore, _pin_decoder


@pytest.fixture
def observed(tmp_path):
    raw = bytes.fromhex("206b0000610000044e75302800044e75") + bytes(48)
    original = tmp_path / "original.bin"
    original.write_bytes(raw)
    types = [
        {
            "name": "Container",
            "size": 8,
            "fields": [
                {"name": "child", "offset": 0, "size": 4, "type": "long"},
                {"name": "other", "offset": 4, "size": 4, "type": "long"},
            ],
        },
        {
            "name": "Cell",
            "size": 6,
            "fields": [
                {"name": "header", "offset": 0, "size": 4, "type": "long"},
                {"name": "value", "offset": 4, "size": 2, "type": "word"},
            ],
        },
    ]
    policy = {
        "entry_comments": [],
        "custom_structs": types,
        "entry_register_seeds": [
            {
                "register": "A0",
                "kind": "struct_ptr",
                "struct_name": "Cell",
                "entry_offset": 10,
                "note": "accepted callee precondition",
            }
        ],
        "seeded_entities": [
            {
                "addr": start + f["offset"],
                "end": start + f["offset"] + f["size"],
                "name": f"{t['name']}_{f['name']}",
                "hunk": 0,
                "type": "data",
                "unit": f["type"],
                "c_type": f["type"],
                "struct_name": t["name"],
                "field_name": f["name"],
                "field_type": f["type"],
            }
            for t, start in zip(types, (32, 40), strict=True)
            for f in t["fields"]
        ],
    }
    doc, artifact, _ = dc.migrate(
        original,
        policy,
        member="cell",
        source_revision="fixture",
        load_address=2048,
        entry_address=2048,
        capture_source_definitions=True,
    )
    artifact.close()
    return RevisionStore(tmp_path / "store").import_current(
        doc, original, expected_parent=None
    )


def definition(current, enabled=True):
    return ec.define(
        current,
        entry=0,
        roots=[
            {
                "register": "A3",
                "struct_name": "Container",
                "source_section": 0,
                "source_offset": 32,
            }
        ],
        cells=[
            {
                "source_section": 0,
                "source_offset": 32,
                "target_section": 0,
                "target_offset": 40,
                "struct_name": "Cell",
            }
        ],
        evidence={
            "context": "synthetic authored point; not natural runtime evidence",
            "receipt_sha256": "a" * 64,
            "acceptance_sha256": "b" * 64,
        },
        enabled=enabled,
    )


def save(current, context):
    return current.set_routine_source_inputs(
        start=10,
        end=16,
        from_call={"start": 0, "site": 4},
        entry_context=context,
        expected_revision=current.revision,
    )


def source(current):
    return current.view().query(10, expected_revision=current.revision, rendered=True)[
        "rendered_instruction"
    ]


def test_cell_save_reopen_withdraw_unrelated_annotation_and_exact_reset(
    observed, monkeypatch, tmp_path
):
    context = definition(observed)
    monkeypatch.setattr(
        dc, "open_artifact", lambda *a, **kw: pytest.fail("whole-member analysis")
    )
    changed = save(observed, context)
    assert "Cell_value" in source(changed)
    assert changed.value(ri.GROUP)[0]["call_context"]["inputs"] == [
        {"register": "A0", "struct_name": "Cell"}
    ]
    assert changed.commit_profile["whole_member_analysis_runs"] == 0
    annotated = changed.add_comment(
        offset=10, text="unrelated context note", expected_revision=changed.revision
    )
    fresh = changed.store.open_current(changed.original, revision=annotated.revision)
    assert "Cell_value" in source(fresh) and "unrelated context note" in source(fresh)
    portable = RevisionStore(tmp_path / "portable").import_current(
        fresh.document(), observed.original, expected_parent=None
    )
    disabled = definition(portable, enabled=False)
    withdrawn = save(portable, disabled)
    assert "Cell_value" not in source(withdrawn) and "unrelated context note" in source(
        withdrawn
    )
    assert withdrawn.value("policy/custom_structs") == observed.value(
        "policy/custom_structs"
    )
    reset = withdrawn.reset_routine_source_inputs(
        start=10, expected_revision=withdrawn.revision
    )
    reset = reset.remove_comment(offset=10, expected_revision=reset.revision)
    assert reset.revision == observed.revision


def test_context_dependencies_and_seal_refuse(observed):
    context = definition(observed)
    bad = copy.deepcopy(context)
    bad["observed_cells"][0]["target_offset"] += 1
    with pytest.raises(ValueError, match="stale or incompatible"):
        save(observed, bad)
    document = observed.document()
    document["policy"]["custom_structs"][0]["fields"][0]["name"] = "changed"
    with pytest.raises(ValueError, match="not uniquely source-owned"):
        ec.validate(document, context, 0)
    with pytest.raises(ValueError, match="stale or incompatible"):
        ec.validate(observed.document(), context, 2)
    overlap = observed.document()
    overlap["policy"]["seeded_entities"].append(
        {"addr": 30, "end": 34, "type": "data", "name": "competing"}
    )
    with pytest.raises(ValueError, match="stale or incompatible"):
        ec.validate(overlap, context, 0)


def test_context_not_global_seed_and_no_cell_control(observed):
    changed = save(observed, definition(observed, enabled=False))
    assert "Cell_value" not in source(changed)
    assert changed.value("policy/entry_register_seeds") == observed.value(
        "policy/entry_register_seeds"
    )
    assert (
        changed.value("policy/custom_structs")[0]["fields"][0].get("pointer_struct")
        is None
    )


@pytest.mark.parametrize(
    ("prefix", "load", "expected"),
    [
        ("", "206b0000", True),
        ("422b0000", "206b0000", False),  # BYTE overlap kills the LONG cell
        ("422b0004", "206b0000", True),  # disjoint field write preserves it
        ("", "306b0000", False),  # WORD is not a LONG pointer import
    ],
)
def test_ordinary_load_and_partial_write_transfer(observed, prefix, load, expected):
    raw = bytes.fromhex(prefix + load + "610000044e75302800044e75") + bytes(48)
    # Reuse native admission/decoder for the tiny changed-instruction control.
    original = observed.original.parent / "control.bin"
    original.write_bytes(raw)
    site = len(bytes.fromhex(prefix + load))
    document, artifact, _ = dc.migrate(
        original,
        {"custom_structs": observed.value("policy/custom_structs")},
        member="control",
        source_revision="fixture",
        load_address=2048,
        entry_address=2048,
        capture_source_definitions=True,
    )
    artifact.close()
    dll, _ = _pin_decoder(observed.manifest["header"]["backend_sha256"])
    units = [u for u in document["source_selections"] if u["source_offset"] <= site]
    context = definition(observed)
    result = ri._native_call(
        raw,
        units,
        observed.value("policy/custom_structs"),
        context["roots"],
        dll,
        {"identity": context["identity"], "cells": context["observed_cells"]},
        2048,
    )
    assert (
        any(
            r["register"] == "A0" and r["struct_name"] == "Cell"
            for r in result["inputs"]
        )
        == expected
    )


def test_stale_semantic_save_preserves_concurrent_comment(observed):
    context = definition(observed)
    saved = []

    def concurrent(stage):
        if stage == "prepared":
            saved.append(
                observed.add_comment(
                    offset=10, text="concurrent", expected_revision=observed.revision
                )
            )

    with pytest.raises(ValueError, match="stale routine"):
        observed.set_routine_source_inputs(
            start=10,
            end=16,
            from_call={"start": 0, "site": 4},
            entry_context=context,
            expected_revision=observed.revision,
            fault=concurrent,
        )
    changed = save(saved[0], context)
    assert "concurrent" in source(changed)
    assert "Cell_value" in source(changed)


@pytest.mark.parametrize("prefix", ["47eb0000", "6100000c", "48e70001"])
def test_root_rewrite_unknown_call_and_stack_effect_refuse(observed, prefix):
    raw = bytes.fromhex(prefix + "206b0000610000044e75302800044e75") + bytes(48)
    original = observed.original.parent / "refusal.bin"
    original.write_bytes(raw)
    document, artifact, _ = dc.migrate(
        original,
        {"custom_structs": observed.value("policy/custom_structs")},
        member="control",
        source_revision="fixture",
        load_address=2048,
        entry_address=2048,
        capture_source_definitions=True,
    )
    artifact.close()
    units = [u for u in document["source_selections"] if u["source_offset"] <= 8]
    dll, _ = _pin_decoder(observed.manifest["header"]["backend_sha256"])
    context = definition(observed)
    with pytest.raises(
        ValueError, match="call.*(producer|admission|projection)|invalid accepted"
    ):
        ri._native_call(
            raw,
            units,
            observed.value("policy/custom_structs"),
            context["roots"],
            dll,
            {"identity": context["identity"], "cells": context["observed_cells"]},
            2048,
        )


def test_duplicate_cell_and_non_field_refuse(observed):
    context = definition(observed)
    for cells in (
        [*context["observed_cells"], *context["observed_cells"]],
        [{**context["observed_cells"][0], "source_offset": 33}],
    ):
        with pytest.raises(ValueError, match="duplicate entry cells|exact scalar LONG"):
            ec.define(
                observed,
                entry=0,
                roots=context["roots"],
                cells=cells,
                evidence=context["evidence"],
            )


def test_typed_ambiguity_incomplete_header_and_malformed_coordinates_refuse(observed):
    context = definition(observed)
    document = observed.document()
    document["policy"]["seeded_entities"].append(
        {"addr": 40, "end": 46, "type": "data", "struct_name": "Competing"}
    )
    with pytest.raises(ValueError, match="competing typed ownership"):
        ec.validate(document, context, 0)
    document = observed.document()
    document["source_selections"] = [
        r for r in document["source_selections"] if r["source_offset"] != 44
    ]
    with pytest.raises(ValueError, match="not uniquely source-owned"):
        ec.validate(document, context, 0)
    root = {**context["roots"][0], "source_offset": True}
    with pytest.raises(ValueError, match="unique exact source roots"):
        ec.define(
            observed,
            entry=0,
            roots=[root],
            cells=context["observed_cells"],
            evidence=context["evidence"],
        )


def test_context_wrong_original_refuses_without_head_movement(observed):
    context = definition(observed)
    raw = bytearray(observed.raw)
    raw[-1] ^= 1
    observed.original.write_bytes(raw)
    with pytest.raises(ValueError, match="input bytes"):
        save(observed, context)
    assert observed.store.resolve_head() == observed.revision


def test_request_local_preparation_reuses_source_but_recomputes_changed_cells(
    observed, monkeypatch
):
    fingerprint = ri._current_call_subject
    native = ri._native_call
    reads, imported_cells, authentications = [], [], []
    authenticate = type(observed).authenticate_objects

    def count_authentication(current):
        authentications.append(current.revision)
        return authenticate(current)

    monkeypatch.setattr(type(observed), "authenticate_objects", count_authentication)

    def count_subject(*args, **kwargs):
        reads.append(args[0].revision)
        return fingerprint(*args, **kwargs)

    def count_native(raw, units, types, roots, dll, entry_context=None, load_address=0, **kwargs):
        imported_cells.append(len(entry_context["cells"]))
        return native(raw, units, types, roots, dll, entry_context, load_address, **kwargs)

    monkeypatch.setattr(ri, "_current_call_subject", count_subject)
    monkeypatch.setattr(ri, "_native_call", count_native)
    current = observed
    for index, enabled in enumerate((False, True, False)):
        current = save(current, definition(current, enabled=enabled))
        assert ("Cell_value" in source(current)) == enabled
        assert current.commit_profile["call_preparation_count"] == 1
        assert current.commit_profile["call_preparation_reuses"] == int(index > 0)
    assert len(reads) == 3
    assert len(authentications) == 6  # prepare and locked commit, on every request
    assert imported_cells == [0, 1, 0]
    assert (
        current.reset_routine_source_inputs(
            start=10, expected_revision=current.revision
        ).revision
        == observed.revision
    )


def test_preparation_reuse_cannot_admit_bool_call_coordinates(observed):
    active = save(observed, definition(observed))
    with pytest.raises(ValueError, match="invalid bounded call producer"):
        active.set_routine_source_inputs(
            start=10,
            end=16,
            from_call={"start": False, "site": 4},
            entry_context=definition(active, enabled=False),
            expected_revision=active.revision,
        )
    assert active.store.resolve_head() == active.revision


def test_prepared_call_still_checks_unused_component_before_commit(observed):
    descriptor = observed.manifest["groups"]["source_presentation"]["object"]
    path = observed.store.root / "objects" / (descriptor["sha256"] + ".json")
    original = path.read_bytes()

    def tamper(stage):
        if stage == "prepared":
            path.chmod(0o600)
            path.write_bytes(b"x" * len(original))

    try:
        with pytest.raises(ValueError, match="component bytes do not match identity"):
            observed.set_routine_source_inputs(
                start=10,
                end=16,
                from_call={"start": 0, "site": 4},
                entry_context=definition(observed),
                expected_revision=observed.revision,
                fault=tamper,
            )
        assert observed.store.resolve_head() == observed.revision
    finally:
        path.write_bytes(original)
        path.chmod(0o400)
    retry = save(observed, definition(observed))
    assert "Cell_value" in source(retry)
    assert retry.commit_profile["call_preparation_count"] == 1


def test_successor_reopen_is_not_counted_as_lock_hold(observed, monkeypatch):
    clock = ri.time.perf_counter
    offset = [0.0]
    reopen = type(observed)._successor

    def later_successor(current, manifest):
        offset[0] += 100.0  # deterministic time outside the commit lock
        return reopen(current, manifest)

    monkeypatch.setattr(ri.time, "perf_counter", lambda: clock() + offset[0])
    monkeypatch.setattr(type(observed), "_successor", later_successor)
    saved = save(observed, definition(observed))
    assert saved.commit_profile["successor_reopen_seconds"] >= 100.0
    assert saved.commit_profile["lock_hold_seconds"] < 100.0
    assert saved.commit_profile["request_to_save_seconds"] >= 100.0


def test_legacy_observed_context_transitions_without_reinterpreting_evidence(
    observed, tmp_path
):
    active = save(observed, definition(observed))
    document = active.document()
    context = document[ri.GROUP][0]["call_context"]
    context["schema"] = "nominal-direct-call-source-context-v3"
    context["subject_sha256"] = ri._call_subject(
        document,
        document["policy"],
        document["definitions"],
        document["source_globals"],
        ri._call_units(active, context["request"]),
        consumer=(10, 16),
        version=2,
    )
    legacy = RevisionStore(tmp_path / "legacy-observed").import_current(
        dc.seal(document), active.original, expected_parent=None
    )
    updated = save(legacy, definition(legacy))
    assert (
        updated.value(ri.GROUP)[0]["call_context"]["schema"]
        == "nominal-direct-call-source-context-v4"
    )
    assert updated.commit_profile["call_preparation_count"] == 2
    assert (
        updated.value(ri.GROUP)[0]["call_context"]["entry_cells"]
        == context["entry_cells"]
    )
    assert source(updated) == source(legacy)
