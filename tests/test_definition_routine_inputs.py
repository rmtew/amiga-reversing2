import copy

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_routine_inputs as ri
from amiga_reversing.tools.definition_revisions import RevisionStore


@pytest.fixture
def routine(tmp_path):
    original = tmp_path / "input.bin"
    original.write_bytes(bytes.fromhex("302b00026708d16b0004446b00064e75"))
    policy = {
        "entry_comments": [],
        "entry_register_seeds": [
            {
                "register": "A3",
                "kind": "struct_ptr",
                "struct_name": "Cell",
                "entry_offset": 0,
                "note": "accepted declared input",
            }
        ],
        "custom_structs": [
            {
                "name": "Cell",
                "size": 8,
                "fields": [
                    {"name": name, "offset": offset, "size": 2, "type": "word"}
                    for name, offset in (("phase", 2), ("amount", 4), ("step", 6))
                ],
            }
        ],
    }
    doc, artifact, _ = dc.migrate(
        original,
        policy,
        member="routine",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    return RevisionStore(tmp_path / "state").import_current(
        doc, original, expected_parent=None
    )


def disable(current, **kwargs):
    return current.set_routine_source_inputs(
        start=0,
        end=16,
        enabled_registers=[],
        expected_revision=current.revision,
        **kwargs,
    )


def test_durable_routine_source_input_and_exact_inverse(routine, monkeypatch):
    monkeypatch.setattr(
        type(routine), "document", lambda *a: pytest.fail("whole snapshot")
    )
    monkeypatch.setattr(
        dc, "open_artifact", lambda *a, **kw: pytest.fail("whole analysis")
    )
    before = routine.view().query(0, expected_revision=routine.revision, rendered=True)[
        "rendered_instruction"
    ]
    assert "Cell_phase" in before
    changed = disable(routine)
    assert changed.revision != routine.revision
    reopened = changed.store.open_current(changed.original, revision=changed.revision)
    assert ri.GROUP in reopened.manifest["groups"]
    source = reopened.view().query(
        0, expected_revision=reopened.revision, rendered=True
    )["rendered_instruction"]
    assert "Cell_phase" not in source and "$0002(a3)" in source
    restored = reopened.reset_routine_source_inputs(
        start=0, expected_revision=reopened.revision
    )
    assert restored.revision == routine.revision
    assert restored.value("source_globals/expressions") == routine.value(
        "source_globals/expressions"
    )


def test_concurrent_annotation_refuses_then_refresh_preserves(routine):
    written = []

    def concurrent(stage):
        if stage == "prepared":
            written.append(
                routine.add_comment(
                    offset=0, text="Concurrent note", expected_revision=routine.revision
                )
            )

    with pytest.raises(ValueError, match="stale routine"):
        disable(routine, fault=concurrent)
    fresh = written[0]
    changed = disable(fresh)
    assert (
        "Concurrent note"
        in changed.view().query(0, expected_revision=changed.revision, rendered=True)[
            "rendered_instruction"
        ]
    )
    restored = changed.reset_routine_source_inputs(
        start=0, expected_revision=changed.revision
    )
    assert restored.revision == fresh.revision


def test_wrong_bytes_and_non_role_inputs_refuse(routine):
    with pytest.raises(ValueError, match="accepted routine roles"):
        routine.set_routine_source_inputs(
            start=0,
            end=16,
            enabled_registers=["A2"],
            expected_revision=routine.revision,
        )
    routine.original.write_bytes(b"x" * len(routine.raw))
    with pytest.raises(ValueError, match="input bytes"):
        disable(routine)


def test_portable_view_annotation_after_save_and_crash(routine, tmp_path):
    changed = disable(routine)
    annotated = changed.add_comment(
        offset=6, text="After save", expected_revision=changed.revision
    )
    annotated = annotated.replace_comment(
        offset=6, text="Revised note", expected_revision=annotated.revision
    )
    other = RevisionStore(tmp_path / "portable")
    fresh = other.import_current(
        annotated.document(), routine.original, expected_parent=None
    )
    restored = fresh.reset_routine_source_inputs(
        start=0, expected_revision=fresh.revision
    )
    assert (
        "Revised note"
        in restored.view().query(6, expected_revision=restored.revision, rendered=True)[
            "rendered_instruction"
        ]
    )
    assert (
        restored.remove_comment(offset=6, expected_revision=restored.revision).revision
        == routine.revision
    )

    def crash(stage):
        if stage == "manifest_durable":
            raise RuntimeError("crash control")

    with pytest.raises(RuntimeError, match="crash control"):
        annotated.reset_routine_source_inputs(
            start=0, expected_revision=annotated.revision, fault=crash
        )
    assert routine.store.resolve_head() == annotated.revision


def test_changed_dependency_and_interior_label_refuse(routine, monkeypatch):
    changed = disable(routine)
    dependencies = ri._dependencies
    monkeypatch.setattr(
        ri, "_dependencies", lambda c, *bounds: {**dependencies(c, *bounds), "changed": True}
    )
    with pytest.raises(ValueError, match="changed routine dependencies"):
        changed.reset_routine_source_inputs(start=0, expected_revision=changed.revision)
    monkeypatch.setattr(ri, "_dependencies", dependencies)
    rows = ri._list
    monkeypatch.setattr(
        ri,
        "_list",
        lambda c, k: (
            [{"source_offset": 1}] if k == "source_globals/labels" else rows(c, k)
        ),
    )
    with pytest.raises(ValueError, match="interior label"):
        changed.reset_routine_source_inputs(start=0, expected_revision=changed.revision)
    assert changed.store.resolve_head() == changed.revision


def test_native_field_ownership_and_control_refuse(routine, tmp_path):
    from amiga_reversing.tools.definition_revisions import _pin_decoder

    dll, _ = _pin_decoder(routine.manifest["header"]["backend_sha256"])
    units = ri._units(routine, 0, 16)
    types = copy.deepcopy(routine.value("policy/custom_structs"))
    types[0]["fields"][0]["size"] = 1
    types[0]["fields"][0]["type"] = "byte"
    with pytest.raises(ValueError, match="routine source inputs refused"):
        ri._native(routine.raw, units, types, ri._baseline_inputs(routine, 0), [], dll)
    original = tmp_path / "call.bin"
    original.write_bytes(bytes.fromhex("302b00024eb90000000c4e754e75"))
    doc, artifact, _ = dc.migrate(
        original,
        routine.document()["policy"],
        member="call",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    call = RevisionStore(tmp_path / "call").import_current(
        doc, original, expected_parent=None
    )
    with pytest.raises(ValueError, match="source preflight"):
        call.set_routine_source_inputs(
            start=0, end=12, enabled_registers=[], expected_revision=call.revision
        )


def test_scoped_source_agrees_with_clean_ordinary_seed_removal(routine):
    changed = disable(routine)
    policy = routine.document()["policy"]
    policy["entry_register_seeds"] = []
    doc, artifact, _ = dc.migrate(
        routine.original,
        policy,
        member="routine",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    actual = ri._units(changed, 0, 16)
    assert [u["instruction_definition"] for u in actual] == [
        u["instruction_definition"] for u in doc["source_selections"]
    ]


def test_inverse_keeps_unrelated_groups_and_rejects_stale_portable_binding(
    routine, tmp_path
):
    changed = disable(routine)
    for key, group in routine.manifest["groups"].items():
        if key not in ("source_selections", "source_globals/expressions"):
            assert changed.manifest["groups"][key] == group
    doc = changed.document()
    doc[ri.GROUP][0]["dependencies"]["backend_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="incompatible routine source-input binding"):
        RevisionStore(tmp_path / "wrong").import_current(
            dc.seal(doc), routine.original, expected_parent=None
        )


def test_field_and_raw_source_both_assemble_to_original(routine):
    changed = disable(routine)
    for current in (routine, changed):
        source = " SECTION text,CODE\n ORG 0\nCell_phase EQU 2\nCell_amount EQU 4\nCell_step EQU 6\n"
        labels = current.value("source_globals/labels")
        for unit in ri._units(current, 0, 16):
            offset = unit["source_offset"]
            source += "".join(
                row["name"] + ":\n"
                for row in labels
                if row.get("source_offset", 0) == offset
            )
            source += current.view().query(
                offset, expected_revision=current.revision, rendered=True
            )["rendered_instruction"]
        rebuilt, _ = dc.cb.assemble_platform_source_text_with_c_backend(
            "amiga-raw", source, project_root=dc.ROOT
        )
        assert rebuilt == routine.raw


def test_existing_session_route_save_view_annotation_and_exact_undo(routine):
    import json
    import subprocess
    import sys

    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.definition_edit_session",
            "--store",
            str(routine.store.root),
            "--original",
            str(routine.original),
            "--revision",
            routine.revision,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        state = json.loads(process.stdout.readline())
        assert state["semantic_prepared"] is False

        def request(operation, **fields):
            process.stdin.write(
                json.dumps(
                    {
                        "operation": operation,
                        "expected_revision": state["revision"],
                        **fields,
                    }
                )
                + "\n"
            )
            process.stdin.flush()
            state.update(json.loads(process.stdout.readline()))
            assert "error" not in state, state
            return state

        request("set_routine_source_inputs", start=0, end=16, enabled_registers=[])
        assert state["timings"]["whole_member_analysis_runs"] == 0
        assert (
            "Cell_phase"
            not in request("view", offset=0)["view"]["rendered_instruction"]
        )
        request("add_comment", offset=0, text="Session annotation")
        request("reset_routine_source_inputs", start=0)
        source = request("view", offset=0)["view"]["rendered_instruction"]
        assert "Session annotation" in source and "Cell_phase" in source
        assert request("remove_comment", offset=0)["revision"] == routine.revision
    finally:
        process.stdin.close()
        assert process.wait(timeout=10) == 0, process.stderr.read()


def test_interior_register_input_refuses_before_native(routine, tmp_path, monkeypatch):
    # An interior declaration happens to give the same fields as the root.
    # Baseline operand equality therefore cannot prove this input may be dropped.
    policy = routine.document()["policy"]
    policy["entry_register_seeds"].append(
        {**policy["entry_register_seeds"][0], "entry_offset": 6}
    )
    doc, artifact, _ = dc.migrate(
        routine.original,
        policy,
        member="interior-input",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    current = RevisionStore(tmp_path / "interior").import_current(
        doc, routine.original, expected_parent=None
    )
    monkeypatch.setattr(
        ri, "_native", lambda *a: pytest.fail("interior input reached native mutation")
    )
    with pytest.raises(ValueError, match="interior register input"):
        disable(current)
    assert current.store.resolve_head() == current.revision


def test_disjoint_routine_views_compose_and_reset_in_either_order(routine, tmp_path):
    original = tmp_path / "pair.bin"
    original.write_bytes(routine.raw * 2)
    policy = routine.document()["policy"]
    policy["entry_register_seeds"].append(
        {**policy["entry_register_seeds"][0], "entry_offset": 16}
    )
    policy["seeded_code_entrypoints"] = [{"addr": 16, "hunk": 0}]
    doc, artifact, _ = dc.migrate(
        original,
        policy,
        member="pair",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    baseline = RevisionStore(tmp_path / "pair").import_current(
        doc, original, expected_parent=None
    )
    combined = []
    for apply_order in ((0, 16), (16, 0)):
        for reset_order in ((0, 16), (16, 0)):
            working = RevisionStore(
                tmp_path / ("working-" + str(apply_order) + str(reset_order))
            )
            current = working.import_current(doc, original, expected_parent=None)
            for start in apply_order:
                current = current.set_routine_source_inputs(
                    start=start,
                    end=start + 16,
                    enabled_registers=[],
                    expected_revision=current.revision,
                )
            combined.append(current.revision)
            document = current.document()
            portable = RevisionStore(
                tmp_path / ("portable-" + str(apply_order) + str(reset_order))
            )
            current = portable.import_current(document, original, expected_parent=None)
            current = current.add_comment(
                offset=4,
                text="Independent annotation",
                expected_revision=current.revision,
            )
            for start in reset_order:
                current = current.reset_routine_source_inputs(
                    start=start, expected_revision=current.revision
                )
                text = current.view().query(
                    start, expected_revision=current.revision, rendered=True
                )["rendered_instruction"]
                assert "Cell_phase" in text
                current = portable.open_current(original, revision=current.revision)
            assert (
                "Independent annotation"
                in current.view().query(
                    4, expected_revision=current.revision, rendered=True
                )["rendered_instruction"]
            )
            current = current.remove_comment(
                offset=4, expected_revision=current.revision
            )
            assert current.revision == baseline.revision
    assert len(set(combined)) == 1


def test_successor_reuses_only_exact_components_and_old_reader_is_unchanged(routine):
    original_facts = routine.value("definitions/facts")
    original_labels = routine.value("source_globals/labels")
    old_view = routine.view()
    before = old_view.query(0, expected_revision=routine.revision, rendered=True)[
        "rendered_instruction"
    ]
    facts = routine.manifest["groups"]["definitions/facts"]
    digest = next(iter(facts["chunks"].values()))["sha256"]
    buffer = routine._loaded[digest]
    routine._loaded["unreferenced"] = ["not authority"]
    changed = disable(routine)
    assert changed._loaded[digest] is buffer
    assert "unreferenced" not in changed._loaded
    assert changed._loaded is not routine._loaded
    assert changed.value("definitions/facts") == original_facts
    assert changed.value("source_globals/labels") == original_labels
    assert (
        old_view.query(0, expected_revision=routine.revision, rendered=True)[
            "rendered_instruction"
        ]
        == before
    )
    assert (
        "Cell_phase"
        not in changed.view().query(
            0, expected_revision=changed.revision, rendered=True
        )["rendered_instruction"]
    )
    annotated = changed.add_comment(
        offset=6, text="preserved", expected_revision=changed.revision
    )
    assert annotated._loaded[digest] is buffer
    restored = annotated.reset_routine_source_inputs(
        start=0, expected_revision=annotated.revision
    )
    assert restored._loaded[digest] is buffer
    assert (
        restored.remove_comment(offset=6, expected_revision=restored.revision).revision
        == routine.revision
    )


def test_reused_buffer_never_bypasses_fresh_file_authentication(routine):
    routine.value("definitions/facts")
    changed = disable(routine)
    descriptor = next(
        iter(changed.manifest["groups"]["definitions/facts"]["chunks"].values())
    )
    assert descriptor["sha256"] in changed._loaded
    path = changed.store.root / "objects" / (descriptor["sha256"] + ".json")
    path.chmod(0o600)
    path.write_text("[]")
    with pytest.raises(ValueError, match="component bytes"):
        changed.reset_routine_source_inputs(start=0, expected_revision=changed.revision)
    assert changed.store.resolve_head() == changed.revision


def test_legacy_current_transform_adopts_shared_ownership_without_analysis(
    routine, tmp_path, monkeypatch
):
    from amiga_reversing.tools import definition_expression_ownership as eo

    changed = disable(routine)
    doc = changed.document()
    ownership = doc.pop(eo.GROUP)
    claims = ownership["owners"][0]["claims"]
    legacy = doc[ri.GROUP][0]
    del legacy["expression_owner"]
    legacy["base_expressions"] = [c["baseline"] for c in claims]
    legacy["current_expressions"] = [
        c["value"] for c in claims if c["value"] is not None
    ]
    legacy["base_expression_positions"] = sorted(
        [[c["ordinal"], c["baseline"]] for c in claims]
    )
    legacy["current_expression_identity"] = dc.sha(
        dc.canonical(doc["source_globals"]["expressions"])
    )
    legacy = RevisionStore(tmp_path / "legacy").import_current(
        dc.seal(doc), routine.original, expected_parent=None
    )
    monkeypatch.setattr(dc, "migrate", lambda *a, **k: pytest.fail("readmission"))
    monkeypatch.setattr(
        dc, "open_artifact", lambda *a, **k: pytest.fail("whole analysis")
    )
    restored = legacy.reset_routine_source_inputs(
        start=0, expected_revision=legacy.revision
    )
    assert restored.revision == routine.revision


def test_ownership_coherence_required_for_portable_snapshot(routine, tmp_path):
    from amiga_reversing.tools import definition_expression_ownership as eo

    doc = disable(routine).document()
    doc.pop(eo.GROUP)
    with pytest.raises(ValueError, match="missing shared expression ownership"):
        RevisionStore(tmp_path / "missing").import_current(
            dc.seal(doc), routine.original, expected_parent=None
        )


def test_flat_export_checks_shared_ownership_before_preparing_source(
    routine, monkeypatch
):
    from amiga_reversing.tools import definition_expression_ownership as eo
    from amiga_reversing.tools import source_definition_records as sr

    document = disable(routine).document()
    document[eo.GROUP]["baseline_identity"] = "0" * 64
    document = dc.seal(document)
    monkeypatch.setattr(
        sr,
        "prepare_program",
        lambda *a: pytest.fail("incoherent owner reached source preparation"),
    )
    with pytest.raises(ValueError, match="unowned expression dependencies"):
        sr.open_source_artifact(document, routine.original)


def test_flat_and_component_export_agree_for_saved_owned_source(routine):
    from amiga_reversing.tools import source_definition_records as sr

    changed = disable(routine)
    changed = changed.add_comment(
        offset=6, text="Saved revision annotation", expected_revision=changed.revision
    )
    packages = []
    for subject in (changed, changed.document()):
        artifact = sr.open_source_artifact(subject, routine.original)
        try:
            packages.append(artifact.source_package_payload())
        finally:
            artifact.close()
    assert packages[0] == packages[1]
    assert "Saved revision annotation" in packages[0]["source_text"]


@pytest.fixture
def pointer_routine(tmp_path):
    """A pointer producer and its consumer, using ordinary accepted definitions."""
    original = tmp_path / "pointer.bin"
    original.write_bytes(bytes.fromhex("206b0000302800044e75"))
    policy = {
        "entry_comments": [],
        "entry_register_seeds": [
            {
                "register": "A3",
                "kind": "struct_ptr",
                "struct_name": "Container",
                "entry_offset": 0,
                "note": "accepted declared input",
            }
        ],
        "custom_structs": [
            {
                "name": "Container",
                "size": 4,
                "fields": [
                    {
                        "name": "child",
                        "offset": 0,
                        "size": 4,
                        "type": "long",
                        "pointer_struct": "Cell",
                        "value_kind": "struct_pointer",
                    }
                ],
            },
            {
                "name": "Cell",
                "size": 6,
                "fields": [{"name": "value", "offset": 4, "size": 2, "type": "word"}],
            },
        ],
    }
    doc, artifact, _ = dc.migrate(
        original,
        policy,
        member="pointer-routine",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    return RevisionStore(tmp_path / "pointer-state").import_current(
        doc, original, expected_parent=None
    )


def test_pointer_producer_durable_withdrawal_and_inverse(pointer_routine, monkeypatch):
    current = pointer_routine
    monkeypatch.setattr(
        dc, "open_artifact", lambda *a, **k: pytest.fail("whole analysis")
    )
    before = current.view().query(4, expected_revision=current.revision, rendered=True)
    assert "Cell_value" in before["rendered_instruction"]
    changed = current.set_routine_source_inputs(
        start=0, end=10, enabled_registers=[], expected_revision=current.revision
    )
    fresh = changed.store.open_current(changed.original, revision=changed.revision)
    assert (
        "Cell_value"
        not in fresh.view().query(4, expected_revision=fresh.revision, rendered=True)[
            "rendered_instruction"
        ]
    )
    dependencies = fresh.value(ri.GROUP)[0]["native_dependencies"]
    assert any(d["result"] == "Cell" and d.get("field_size") == 4 for d in dependencies)
    restored = fresh.reset_routine_source_inputs(
        start=0, expected_revision=fresh.revision
    )
    assert restored.revision == current.revision


def test_pointer_producer_matches_clean_role_removal(pointer_routine):
    current = pointer_routine
    changed = current.set_routine_source_inputs(
        start=0, end=10, enabled_registers=[], expected_revision=current.revision
    )
    policy = current.document()["policy"]
    policy["entry_register_seeds"] = []
    doc, artifact, _ = dc.migrate(
        current.original,
        policy,
        member="pointer-routine",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    assert [u["instruction_definition"] for u in ri._units(changed, 0, 10)] == [
        u["instruction_definition"] for u in doc["source_selections"]
    ]


def test_scalar_long_is_not_a_pointee_contract(pointer_routine):
    current = pointer_routine
    types = current.value("policy/custom_structs")
    field = types[0]["fields"][0]
    field.pop("pointer_struct")
    field["value_kind"] = "scalar"
    from amiga_reversing.tools.definition_revisions import _pin_decoder

    dll, _ = _pin_decoder(current.manifest["header"]["backend_sha256"])
    with pytest.raises(ValueError, match="scalar field ownership"):
        ri._native(
            current.raw,
            ri._units(current, 0, 10),
            types,
            ri._baseline_inputs(current, 0),
            [],
            dll,
        )


def test_pointer_producer_fresh_client_annotation_and_inverse(pointer_routine):
    import json
    import subprocess
    import sys

    current = pointer_routine
    changed = current.set_routine_source_inputs(
        start=0, end=10, enabled_registers=[], expected_revision=current.revision
    )
    annotated = changed.add_comment(
        offset=4, text="Pointer consumer control", expected_revision=changed.revision
    )
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.definition_edit_session",
            "--store",
            str(annotated.store.root),
            "--original",
            str(annotated.original),
            "--revision",
            annotated.revision,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        state = json.loads(process.stdout.readline())
        assert state["semantic_prepared"] is False

        def request(operation, **fields):
            process.stdin.write(
                json.dumps(
                    {
                        "operation": operation,
                        "expected_revision": state["revision"],
                        **fields,
                    }
                )
                + "\n"
            )
            process.stdin.flush()
            state.update(json.loads(process.stdout.readline()))
            assert "error" not in state, state
            return state

        source = request("view", offset=4)["view"]["rendered_instruction"]
        assert "Pointer consumer control" in source and "Cell_value" not in source
        request("reset_routine_source_inputs", start=0)
        assert state["timings"]["whole_member_analysis_runs"] == 0
        source = request("view", offset=4)["view"]["rendered_instruction"]
        assert "Pointer consumer control" in source and "Cell_value" in source
        assert request("remove_comment", offset=4)["revision"] == current.revision
    finally:
        process.stdin.close()
        assert process.wait(timeout=10) == 0, process.stderr.read()


def test_pointer_producer_source_round_trip(pointer_routine):
    current = pointer_routine
    changed = current.set_routine_source_inputs(
        start=0, end=10, enabled_registers=[], expected_revision=current.revision
    )
    for state in (current, changed):
        view = state.view()
        source = " SECTION text,CODE\nContainer_child EQU 0\nCell_value EQU 4\n ORG 0\n"
        for offset in (0, 4, 8):
            source += view.query(
                offset, expected_revision=state.revision, rendered=True
            )["rendered_instruction"]
        rebuilt, _ = dc.cb.assemble_platform_source_text_with_c_backend(
            "amiga-raw", source, project_root=dc.ROOT
        )
        assert rebuilt == current.raw
