"""Shared projection queries and unresolved-consumer provenance boundary."""

import copy

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_record_dependencies as rd


def policy():
    return {
        "custom_structs": [
            {
                "name": "Cell",
                "size": 8,
                "fields": [
                    {"name": "head", "offset": 0, "size": 2, "type": "word"},
                    {"name": "phase", "offset": 2, "size": 2, "type": "word"},
                    {"name": "tail", "offset": 4, "size": 4, "type": "long"},
                ],
            }
        ]
    }


def query(displacement, **changes):
    return {
        "effective_displacement": displacement,
        "struct_size": 8,
        "array_count": 4,
        "array_index": 0,
        "access_width": 2,
        "memory_access": 1,
        "enforce_row_footprint": 1,
        "span_known": 1,
        "base_cursor": 0,
        **changes,
    }


def test_shared_resolver_finds_previously_unresolved_rows_and_removes():
    q = [query(n) for n in (10, 18, 26)]
    before = rd.project(policy(), "Cell", [{**r, "array_count": 0} for r in q])
    added = rd.project(policy(), "Cell", q)
    removed = rd.project(policy(), "Cell", [{**r, "array_count": 0} for r in q])
    assert all(not r["resolved"] for r in before)
    assert [(r["field_expression"], r["array_addend"]) for r in added] == [
        ("Cell_phase", n) for n in (1, 2, 3)
    ]
    assert removed == before


@pytest.mark.parametrize(
    "change",
    [
        {"effective_displacement": 32},
        {"effective_displacement": 15, "access_width": 2},
        {"span_known": 0},
        {"effective_displacement": 32768},
    ],
)
def test_unproved_or_crossing_footprint_stays_unresolved(change):
    assert not rd.project(policy(), "Cell", [query(10, **change)])[0]["resolved"]


def test_backwards_row_sign_and_invalid_type_count():
    row = rd.project(policy(), "Cell", [query(-6, array_index=1)])[0]
    assert row["resolved"] and row["array_addend"] == -1 and row["field_offset"] == 2
    with pytest.raises(ValueError, match="wider analysis"):
        rd.project(policy(), "Wrong", [query(10)])
    with pytest.raises(ValueError, match="wider analysis"):
        rd.project(policy(), "Cell", [query(10, array_index=4)])
    with pytest.raises(ValueError, match="scalar domain"):
        rd.project(policy(), "Cell", [query(10, array_count=65536)])


@pytest.fixture
def native_gap(tmp_path):
    original = tmp_path / "input.bin"
    original.write_bytes(bytes.fromhex("41f9000000103140000a4e75") + bytes(36))
    p = policy()
    p["entry_comments"] = [{"addr": 0, "hunk": 0, "comment": "existing"}]
    p["seeded_entities"] = [
        {
            "addr": 16,
            "end": 18,
            "hunk": 0,
            "type": "data",
            "unit": "word",
            "struct_name": "Cell",
            "field_name": "head",
            "field_type": "word",
            "c_type": "word",
        }
    ]
    document, artifact, _ = dc.migrate(
        original,
        p,
        member="fixture",
        source_revision="synthetic",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    try:
        analysis, _ = artifact.analysis_payload()
    finally:
        artifact.close()
    return original, document, analysis


def test_native_gap_keeps_preprojection_input_and_complete_provenance(native_gap):
    original, doc, analysis = native_gap
    index = rd.capture_record_uses(doc, original, analysis)
    selection = rd.owner_candidates(
        index, doc, original, section=0, start=16, end=48, struct_name="Cell"
    )
    candidates = selection["candidates"]
    assert len(candidates) == 1 and candidates[0]["offset"] == 6
    assert candidates[0]["resolved"] is False
    q = candidates[0]["input"]
    assert (
        q["effective_displacement"] == 10
        and q["array_count"] == 0
        and q["access_width"] == 2
    )
    assert q["provenance_truncated"] == 0 and q["provenance_conflicted"] == 0
    assert selection["authoring_status"] == "wider_analysis_required"
    assert (
        rd.project(doc["policy"], "Cell", [{**q, "array_count": 4}])[0][
            "field_expression"
        ]
        == "Cell_phase"
    )


def test_stale_index_and_incomplete_provenance_refuse(native_gap):
    original, doc, analysis = native_gap
    index = rd.capture_record_uses(doc, original, analysis)
    stale = copy.deepcopy(index)
    stale["backend_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="stale"):
        rd.owner_candidates(
            stale, doc, original, section=0, start=16, end=48, struct_name="Cell"
        )
    for field in ("provenance_truncated", "provenance_conflicted", "base_cursor"):
        changed = copy.deepcopy(index)
        changed["uses"][0]["input"][field] = 1
        selected = rd.owner_candidates(
            changed, doc, original, section=0, start=16, end=48, struct_name="Cell"
        )
        assert not selected["candidates"] and selected["blocked"]


def test_projection_inputs_survive_fresh_portable_checkpoint_without_analysis(
    native_gap, tmp_path, monkeypatch
):
    import json
    import subprocess
    import sys

    from amiga_reversing.tools import source_definition_records as sr
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, analysis = native_gap
    index = rd.capture_record_uses(document, original, analysis)
    enriched = dc.seal({**document, "record_projection_inputs": index})
    store = RevisionStore(tmp_path / "state")
    state = store.import_current(enriched, original, expected_parent=None)
    assert "record_projection_inputs" not in state.manifest["header"]
    assert state.document() == enriched
    code = """import json,sys
from amiga_reversing.tools.definition_revisions import RevisionStore
from amiga_reversing.tools.definition_record_dependencies import owner_candidates
state=RevisionStore(sys.argv[1]).open_current(sys.argv[2],revision=sys.argv[3])
doc=state.document();index=state.value('record_projection_inputs')
print(json.dumps(owner_candidates(index,doc,sys.argv[2],section=0,start=16,end=48,struct_name='Cell')))
"""
    result = subprocess.run(
        [sys.executable, "-c", code, str(store.root), str(original), state.revision],
        cwd=dc.ROOT,
        capture_output=True,
        check=True,
        text=True,
    )
    assert len(json.loads(result.stdout)["candidates"]) == 1
    import amiga_reversing.tools.definition_components as cp

    original_read = cp._read

    def checked_read(root, descriptor, *, parse=True):
        if (
            descriptor["sha256"]
            == state.manifest["groups"]["record_projection_inputs"]["object"]["sha256"]
        ):
            assert parse is False, "export parsed unused edit observations"
        return original_read(root, descriptor, parse=parse)

    monkeypatch.setattr(cp, "_read", checked_read)
    artifact = sr.open_source_artifact(state, original)
    try:
        assert artifact.source_package_payload()["source_text"]
    finally:
        artifact.close()


def test_bounded_component_query_survives_lexical_changes(
    native_gap, tmp_path, monkeypatch
):
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, analysis = native_gap
    index = rd.capture_record_uses(document, original, analysis)
    enriched = dc.seal({**document, "record_projection_inputs": index})
    state = RevisionStore(tmp_path / "owner").import_current(
        enriched, original, expected_parent=None
    )
    monkeypatch.setattr(
        state, "document", lambda: pytest.fail("whole-member materialization")
    )
    result = state.record_array_projection(
        section=0, start=16, end=48, struct_name="Cell", array_count=4
    )
    assert result["projections"][0]["field_expression"] == "Cell_phase"
    assert not result["latest_head_claimed"] and result["semantic_analysis_runs"] == 0
    assert result["authoring_status"] == "wider_analysis_required"
    assert (
        len(state._loaded) == 2
    )  # observations and type definitions, not member facts/rows
    changed = state.replace_comment(
        offset=0, text="changed", expected_revision=state.revision
    )
    preview = changed.record_array_projection(
        section=0, start=16, end=48, struct_name="Cell", array_count=4
    )
    assert preview["projections"] == result["projections"]
    restored = changed.replace_comment(
        offset=0, text="existing", expected_revision=changed.revision
    )
    assert restored.revision == state.revision
    assert (
        restored.record_array_projection(
            section=0, start=16, end=48, struct_name="Cell", array_count=0
        )["projections"][0]["resolved"]
        == 0
    )


def test_competing_operand_contexts_are_not_silently_selected(native_gap):
    original, document, analysis = native_gap
    index = rd.capture_record_uses(document, original, analysis)
    index["uses"].append(copy.deepcopy(index["uses"][0]))
    selected = rd.owner_candidates(
        index, document, original, section=0, start=16, end=48, struct_name="Cell"
    )
    assert not selected["candidates"]
    assert all(
        r["reason"] == "ambiguous operand input contexts" for r in selected["blocked"]
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema", "future"),
        ("backend_sha256", "0" * 64),
        ("semantic_policy_sha256", "0" * 64),
        ("input", {"size": 48, "sha256": "0" * 64}),
    ],
)
def test_component_migration_refuses_mismatched_observation_bindings(
    native_gap, tmp_path, field, value
):
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, analysis = native_gap
    index = rd.capture_record_uses(document, original, analysis)
    index[field] = value
    enriched = dc.seal({**document, "record_projection_inputs": index})
    with pytest.raises(ValueError, match="stale record projection"):
        RevisionStore(tmp_path / "invalid").import_current(
            enriched, original, expected_parent=None
        )


def test_readonly_projection_cli_uses_pinned_components(native_gap, tmp_path):
    import json
    import subprocess
    import sys

    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, analysis = native_gap
    enriched = dc.seal(
        {
            **document,
            "record_projection_inputs": rd.capture_record_uses(
                document, original, analysis
            ),
        }
    )
    store = RevisionStore(tmp_path / "cli-state")
    state = store.import_current(enriched, original, expected_parent=None)
    output = tmp_path / "projection"
    p = subprocess.run(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.source_definition_records",
            "project-record",
            "--component-state",
            "--revision-store",
            str(store.root),
            "--revision",
            state.revision,
            "--original",
            str(original),
            "--owner-start",
            "16",
            "--owner-end",
            "48",
            "--struct-name",
            "Cell",
            "--array-count",
            "4",
            "--output",
            str(output),
        ],
        cwd=dc.ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    receipt = json.loads(p.stdout)
    result = json.loads((output / "projection.json").read_bytes())
    assert (
        receipt["authoring_status"] == "wider_analysis_required"
        and not receipt["disk_verified"]
    )
    assert result["projections"][0]["field_expression"] == "Cell_phase"
    assert store.resolve_head() == state.revision


@pytest.mark.parametrize(
    ("callee", "invalid", "memory_effects"),
    [("4e75", 0, 0), ("314000004e75", 0, 1), ("4e914e75", 1, 0)],
)
def test_portable_native_call_obligations_and_negative_type_read(
    tmp_path, callee, invalid, memory_effects
):
    code = bytes.fromhex("41fa001e3028000261044e754e71" + callee)
    original = tmp_path / "call.bin"
    original.write_bytes(code + bytes(48 - len(code)))
    p = policy()
    p["seeded_entities"] = [
        {"addr": 32, "end": 48, "hunk": 0, "type": "data", "unit": "byte"}
    ]
    doc, artifact, _ = dc.migrate(
        original,
        p,
        member="call-fixture",
        source_revision="synthetic",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    result = rd.dependency_scope(doc, original, start=32, end=48, struct_name="Cell")
    assert result["source_reads"] == 1 and result["source_misses"] == 1
    assert result["ordinary_nodes"] < result["graph_nodes"]
    assert (
        result["first_outgoing_caller"] == 8 and result["first_outgoing_target"] == 14
    )
    contract = result["outgoing_contract"]
    assert contract["present"] == 1 and contract["invalid"] == invalid
    assert contract["memory_effects"] == memory_effects
    assert contract["closed_no_effect"] == (callee == "4e75")
    if invalid:
        assert contract["stop_offset"] == 14 and contract["terminal_reason"] == 3
        assert contract["memory_state"] == 2  # INVALID, never proof of no writes.
    elif memory_effects:
        assert (
            contract["memory_state"] == 1 and contract["first_memory_subject_kind"] == 1
        )
    assert result["solve_visits"] == 0 and result["full_analysis_runs"] == 0
    assert result["authoring_status"] == "wider_analysis_required"


def test_annotation_membership_preserves_preview_but_semantic_change_refuses(
    native_gap, tmp_path
):
    from amiga_reversing.tools import definition_components as cp
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, analysis = native_gap
    enriched = dc.seal(
        {
            **document,
            "record_projection_inputs": rd.capture_record_uses(
                document, original, analysis
            ),
        }
    )
    state = RevisionStore(tmp_path / "sequence").import_current(
        enriched, original, expected_parent=None
    )

    def preview(s):
        return s.record_array_projection(
            section=0, start=16, end=48, struct_name="Cell", array_count=4
        )["projections"]

    before = preview(state)
    added = state.add_comment(
        offset=6, text="new comment", expected_revision=state.revision
    )
    fresh = state.store.open_current(original, revision=added.revision)
    assert preview(fresh) == before
    assert (
        "new comment"
        in fresh.view().query(6, expected_revision=fresh.revision, rendered=True)[
            "rendered_instruction"
        ]
    )
    replaced = fresh.replace_comment(
        offset=6, text="replacement", expected_revision=fresh.revision
    )
    assert preview(replaced) == before
    removed = replaced.remove_comment(offset=6, expected_revision=replaced.revision)
    assert removed.revision == state.revision and preview(removed) == before
    # Test-only publication of a semantic type change cannot reuse that index.
    manifest = copy.deepcopy(removed.manifest)
    records = removed.value("policy/custom_structs")
    records[0]["size"] += 2
    manifest["groups"]["policy/custom_structs"] = cp._group(
        state.store.root, ["policy", "custom_structs"], records
    )
    with state.store._lock(exclusive=True):
        manifest = cp._publish(state.store, manifest)
    stale = cp.CurrentDefinitions(state.store, manifest, original)
    with pytest.raises(ValueError, match="affinity"):
        preview(stale)


def test_record_scope_cli_reports_partial_inference_not_zero_analysis(
    native_gap, tmp_path
):
    import json
    import subprocess
    import sys

    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, _ = native_gap
    store = RevisionStore(tmp_path / "scope-state")
    state = store.import_current(document, original, expected_parent=None)
    out = tmp_path / "scope"
    p = subprocess.run(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.source_definition_records",
            "record-scope",
            "--component-state",
            "--revision-store",
            str(store.root),
            "--revision",
            state.revision,
            "--original",
            str(original),
            "--owner-start",
            "16",
            "--owner-end",
            "48",
            "--struct-name",
            "Cell",
            "--output",
            str(out),
        ],
        cwd=dc.ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    receipt = json.loads(p.stdout)
    result = json.loads((out / "dependency-scope.json").read_bytes())
    assert receipt["semantic_analysis_runs"] == 1 and receipt["full_analysis_runs"] == 0
    assert receipt["typed_flow_visits"] == 0 and not receipt["disk_verified"]
    assert (
        result["authoring_status"] == "wider_analysis_required"
        and result["memory_frontiers"] > 0
    )
    assert store.resolve_head() == state.revision


def test_owner_roundtrip_reconciles_only_changed_definitions_and_commits(
    native_gap, tmp_path
):
    from amiga_reversing.tools import source_definition_records as sr
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, seed, _ = native_gap
    p = copy.deepcopy(seed["policy"])
    p["seeded_entities"] = [
        {
            "addr": 16 + row * 8 + offset,
            "name": f"cells{row}_{name}",
            "end": 16 + row * 8 + offset + size,
            "hunk": 0,
            "type": "data",
            "unit": unit,
            "c_type": unit,
            "struct_name": "Cell",
            "field_name": name,
            "field_type": unit,
        }
        for row in range(4)
        for name, offset, size, unit in (
            ("head", 0, 2, "word"),
            ("phase", 2, 2, "word"),
            ("tail", 4, 4, "long"),
        )
    ]
    p["seeded_entities"].append(
        {"addr": 24, "end": None, "hunk": 0, "type": "data", "name": "cell1"}
    )
    before, a, _ = dc.migrate(
        original,
        p,
        member="fixture",
        source_revision="owner-test",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    a.close()
    store = RevisionStore(tmp_path / "components")
    base = store.import_current(before, original, expected_parent=None)
    annotated = base.add_comment(
        offset=6, text="Retain this annotation.", expected_revision=base.revision
    )
    before = annotated.document()
    trial = rd.owner_roundtrip_candidate(
        before, original, start=16, end=48, struct_name="Cell"
    )
    stages = trial["stages"]
    changed_policy = copy.deepcopy(before["policy"])
    changed_policy["seeded_entities"][0].update(
        source_owner_start=16, source_owner_size=32
    )
    added = rd.reconcile_owner_trial(
        before,
        stages[0],
        stages[1],
        changed_policy,
        expected_revision=before["revision"],
    )
    clean, artifact, _ = dc.migrate(
        original,
        changed_policy,
        member="fixture",
        source_revision="owner-test",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    try:
        clean_package = artifact.source_package_payload()
    finally:
        artifact.close()
    assert added == clean
    saved = store.import_current(added, original, expected_parent=annotated.revision)
    text = saved.view().query(6, expected_revision=saved.revision, rendered=True)[
        "rendered_instruction"
    ]
    assert "Retain this annotation." in text and "Cell_phase+Cell_SIZEOF" in text
    with pytest.raises(ValueError, match="stale"):
        store.import_current(added, original, expected_parent=annotated.revision)
    removed = rd.reconcile_owner_trial(
        added,
        stages[1],
        stages[2],
        before["policy"],
        expected_revision=added["revision"],
    )
    assert removed == before
    undone = store.import_current(removed, original, expected_parent=saved.revision)
    assert undone.revision == annotated.revision
    assert (
        undone.remove_comment(offset=6, expected_revision=undone.revision).revision
        == base.revision
    )
    artifact = sr.open_source_artifact(saved, original)
    try:
        assert artifact.source_package_payload() == clean_package
    finally:
        artifact.close()
    stale = copy.deepcopy(before)
    row = next(r for r in stale["source_selections"] if r["source_offset"] == 6)
    row["instruction_definition"]["comment"] = "competing source definition"
    with pytest.raises(ValueError, match="stale"):
        rd.reconcile_owner_trial(
            stale,
            stages[0],
            stages[1],
            changed_policy,
            expected_revision=before["revision"],
        )
    wider = copy.deepcopy(stages[1])
    wider["source_globals"]["labels"].append({"name": "new-interior-root"})
    with pytest.raises(ValueError, match="wider declaration"):
        rd.reconcile_owner_trial(
            before,
            stages[0],
            wider,
            changed_policy,
            expected_revision=before["revision"],
        )
    interior = copy.deepcopy(changed_policy)
    interior.setdefault("seeded_code_labels", []).append(
        {"addr": 1, "hunk": 0, "name": "interior"}
    )
    with pytest.raises(ValueError, match="wider policy"):
        rd.reconcile_owner_trial(
            before, stages[0], stages[1], interior, expected_revision=before["revision"]
        )
    wrong = original.with_name("wrong-member.bin")
    wrong.write_bytes(b"x" * len(original.read_bytes()))
    with pytest.raises(ValueError, match="original"):
        rd.owner_roundtrip_candidate(
            before, wrong, start=16, end=48, struct_name="Cell"
        )


def test_resident_session_lazy_durable_owner_inverse_and_annotation(
    native_gap, tmp_path
):
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, seed, _ = native_gap
    p = copy.deepcopy(seed["policy"])
    p["seeded_entities"] = [
        {
            "addr": 16 + row * 8 + offset,
            "name": f"cells{row}_{name}",
            "end": 16 + row * 8 + offset + size,
            "hunk": 0,
            "type": "data",
            "unit": unit,
            "c_type": unit,
            "struct_name": "Cell",
            "field_name": name,
            "field_type": unit,
        }
        for row in range(4)
        for name, offset, size, unit in (
            ("head", 0, 2, "word"),
            ("phase", 2, 2, "word"),
            ("tail", 4, 4, "long"),
        )
    ]
    p["seeded_entities"].append(
        {"addr": 24, "end": None, "hunk": 0, "type": "data", "name": "cell1"}
    )
    document, artifact, _ = dc.migrate(
        original,
        p,
        member="fixture",
        source_revision="session",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    store = RevisionStore(tmp_path / "session")
    base = store.import_current(document, original, expected_parent=None)
    with base.edit_session() as session:
        assert session.timings == [] and not session._handle.value
        added = session.save_owner(start=16, end=48, struct_name="Cell", enabled=True)
        assert (
            "Cell_phase+Cell_SIZEOF"
            in added.view().query(6, expected_revision=added.revision, rendered=True)[
                "rendered_instruction"
            ]
        )
        annotated = added.add_comment(
            offset=6, text="Keep across type removal.", expected_revision=added.revision
        )
        removed = session.save_owner(
            start=16, end=48, struct_name="Cell", enabled=False, current=annotated
        )
        fresh = store.open_current(original, revision=removed.revision)
        row = fresh.view().query(6, expected_revision=fresh.revision, rendered=True)[
            "rendered_instruction"
        ]
        assert (
            "Keep across type removal." in row and "Cell_phase+Cell_SIZEOF" not in row
        )
        assert (
            fresh.remove_comment(offset=6, expected_revision=fresh.revision).revision
            == base.revision
        )
        stages = [r for r in session.timings if "initialization_cpu_seconds" in r]
        assert len(stages) == 3 and stages[0]["initialization_cpu_seconds"] > 0
        assert all(r["initialization_cpu_seconds"] == 0 for r in stages[1:])
        with pytest.raises(ValueError, match="stale"):
            session.save_owner(start=16, end=48, struct_name="Cell", enabled=True)


def test_session_stale_subject_and_wrong_bytes_refuse_before_native(
    native_gap, tmp_path
):
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, _ = native_gap
    store = RevisionStore(tmp_path / "session")
    base = store.import_current(document, original, expected_parent=None)
    with base.edit_session() as session:
        moved = base.add_comment(
            offset=6, text="other writer", expected_revision=base.revision
        )
        with pytest.raises(ValueError, match="stale"):
            session.save_owner(start=16, end=48, struct_name="Cell", enabled=True)
        original.write_bytes(
            bytes([original.read_bytes()[0] ^ 1]) + original.read_bytes()[1:]
        )
        with pytest.raises(ValueError, match="original input bytes"):
            session.save_owner(
                start=16, end=48, struct_name="Cell", enabled=True, current=moved
            )
        assert not session._handle.value and session.timings == []


def test_session_rejects_other_owner_before_native(native_gap, tmp_path):
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, _ = native_gap
    one = RevisionStore(tmp_path / "one").import_current(
        document, original, expected_parent=None
    )
    two = RevisionStore(tmp_path / "two").import_current(
        document, original, expected_parent=None
    )
    with one.edit_session() as session:
        with pytest.raises(ValueError, match="unchanged owner"):
            session.save_owner(
                start=16, end=48, struct_name="Cell", enabled=True, current=two
            )
        assert not session._handle.value and session.timings == []


def test_session_unrepresented_rows_refuse_before_native(native_gap, tmp_path):
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, seed, _ = native_gap
    p = copy.deepcopy(seed["policy"])
    p["seeded_entities"][0]["name"] = "cells"
    document, artifact, _ = dc.migrate(
        original,
        p,
        member="fixture",
        source_revision="incomplete-row-views",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    store = RevisionStore(tmp_path / "incomplete")
    base = store.import_current(document, original, expected_parent=None)
    with base.edit_session() as session:
        with pytest.raises(ValueError, match="unrepresented or ambiguous row field"):
            session.save_owner(start=16, end=48, struct_name="Cell", enabled=True)
        assert not session._handle.value and session.timings == []
        assert (
            store.open_current(original, revision=base.revision).revision
            == base.revision
        )


def test_session_json_lines_entry_blank_comment_view_and_exact_undo(
    native_gap, tmp_path
):
    import json
    import subprocess
    import sys

    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, _ = native_gap
    store = RevisionStore(tmp_path / "worker")
    base = store.import_current(document, original, expected_parent=None)
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.definition_edit_session",
            "--store",
            str(store.root),
            "--original",
            str(original),
            "--revision",
            base.revision,
        ],
        cwd=dc.ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        opened = json.loads(process.stdout.readline())
        assert opened["revision"] == base.revision and not opened["semantic_prepared"]
        revision = base.revision

        def command(operation, **values):
            nonlocal revision
            process.stdin.write(
                json.dumps(
                    {"operation": operation, "expected_revision": revision, **values}
                )
                + "\n"
            )
            process.stdin.flush()
            reply = json.loads(process.stdout.readline())
            assert "error" not in reply, reply
            revision = reply["revision"]
            return reply

        command("add_comment", offset=6, text="blank-site worker comment")
        assert (
            "blank-site worker comment"
            in command("view", offset=6)["view"]["rendered_instruction"]
        )
        command("replace_comment", offset=6, text="replacement")
        assert (
            "replacement" in command("view", offset=6)["view"]["rendered_instruction"]
        )
        command("remove_comment", offset=6)
        assert revision == base.revision
    finally:
        process.stdin.close()
        process.wait(timeout=10)
        assert process.returncode == 0, process.stderr.read()


def test_pc_literal_call_merge_keeps_original_image_rmw_refusal(tmp_path):
    """Literal numeric proof cannot certify an original-image memory read."""
    from amiga_reversing.tools.definition_revisions import RevisionStore

    raw = bytearray(96)
    for row in range(4):
        pc = row * 12
        raw[pc : pc + 4] = bytes.fromhex("47fa") + (64 + 8 * row - pc - 2).to_bytes(
            2, "big"
        )
        raw[pc + 4 : pc + 8] = bytes.fromhex("302b000a")
        raw[pc + 8 : pc + 12] = bytes.fromhex("6100") + (50 - pc - 10).to_bytes(
            2, "big", signed=True
        )
    raw[48:60] = bytes.fromhex("4e75536b0002d16b00024e75")
    original = tmp_path / "calls.bin"
    original.write_bytes(raw)
    p = policy()
    p["seeded_entities"] = [
        {
            "addr": 64 + 8 * row + offset,
            "end": 64 + 8 * row + offset + size,
            "name": f"row{row}_{name}",
            "hunk": 0,
            "type": "data",
            "unit": unit,
            "c_type": unit,
            "struct_name": "Cell",
            "field_name": name,
            "field_type": unit,
        }
        for row in range(4)
        for name, offset, size, unit in (
            ("head", 0, 2, "word"),
            ("phase", 2, 2, "word"),
            ("tail", 4, 4, "long"),
        )
    ]

    def clean(policy):
        doc, artifact, _ = dc.migrate(
            original,
            policy,
            member="fixture",
            source_revision="call-merge",
            load_address=0x800,
            entry_address=0x800,
            capture_source_definitions=True,
        )
        artifact.close()
        return doc

    before = clean(p)
    base = RevisionStore(tmp_path / "state").import_current(
        before, original, expected_parent=None
    )
    with base.edit_session() as session:
        with pytest.raises(ValueError, match="original-image scalar context"):
            session.save_owner(start=64, end=96, struct_name="Cell", enabled=True)
        refusal = session.last_refusal["native"]
        assert refusal["refusal_offset"] == 50
        frontier = refusal["dependency_frontier"]
        assert frontier["scope"] == "static_dependency_upper_envelope"
        assert frontier["admission"] is False
        assert frontier["direct_calls"] == 4
        assert frontier["scalar_moves"] == 0  # The fixture's MOVEs are reads.
        assert frontier["scalar_destructive_writes"] >= 2
        assert frontier["nodes"] <= refusal["graph_nodes"]
        assert refusal["storage_effect_inputs"]["admission"] is False
        assert refusal["storage_effect_inputs"]["before"]["snapshot_context"] != 0
        assert (
            base.store.open_current(original, revision=base.revision).revision
            == base.revision
        )
