"""Strictly local source-input typing; no global semantic-session setup."""

import copy

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_record_view as rv
from amiga_reversing.tools.definition_revisions import RevisionStore


@pytest.fixture
def leaf(tmp_path):
    original = tmp_path / "original.bin"
    original.write_bytes(
        bytes.fromhex("41fa001e314000023140000a314000123140001a4e75") + bytes(44)
    )
    record = {
        "name": "Cell",
        "size": 8,
        "fields": [
            {"name": "head", "offset": 0, "size": 2, "type": "word"},
            {"name": "phase", "offset": 2, "size": 2, "type": "word"},
            {"name": "tail", "offset": 4, "size": 4, "type": "long"},
        ],
    }
    p = {
        "entry_comments": [],
        "custom_structs": [record],
        "seeded_entities": [
            {
                "addr": 32 + 8 * row + f["offset"],
                "end": 32 + 8 * row + f["offset"] + f["size"],
                "name": f"cells{row}_{f['name']}",
                "hunk": 0,
                "type": "data",
                "unit": f["type"],
                "c_type": f["type"],
                "struct_name": "Cell",
                "field_name": f["name"],
                "field_type": f["type"],
            }
            for row in range(4)
            for f in record["fields"]
        ],
    }
    document, artifact, _ = dc.migrate(
        original,
        p,
        member="fixture",
        source_revision="local-view",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    store = RevisionStore(tmp_path / "state")
    return store.import_current(document, original, expected_parent=None)


def bind(current, **kw):
    return current.bind_record_view(
        producer=0,
        end=22,
        struct_name="Cell",
        count=4,
        expected_revision=current.revision,
        **kw,
    )


def test_local_view_new_consumers_fresh_read_and_inverse_with_annotation(
    leaf, monkeypatch
):
    # A whole solver or source planner is not reachable through this API.
    monkeypatch.setattr(
        type(leaf), "document", lambda *a: pytest.fail("whole document")
    )
    base = leaf.add_comment(offset=8, text="retained", expected_revision=leaf.revision)
    added = bind(base)
    for key, value in base.manifest["groups"].items():
        if key not in ("source_selections", "source_globals/expressions"):
            assert added.manifest["groups"][key] == value
    assert added.commit_profile["semantic_solver_initializations"] == 0
    assert added.commit_profile["changed_instructions"] == 3
    fresh = base.store.open_current(base.original, revision=added.revision)
    for offset, expr in [
        (8, "Cell_phase+Cell_SIZEOF"),
        (12, "Cell_phase+2*Cell_SIZEOF"),
        (16, "Cell_phase+3*Cell_SIZEOF"),
    ]:
        assert (
            expr
            in fresh.view().query(
                offset, expected_revision=fresh.revision, rendered=True
            )["rendered_instruction"]
        )
    assert (
        "retained"
        in fresh.view().query(8, expected_revision=fresh.revision, rendered=True)[
            "rendered_instruction"
        ]
    )
    removed = fresh.remove_record_view(producer=0, expected_revision=fresh.revision)
    assert removed.revision == base.revision
    assert rv.GROUP not in removed.manifest["groups"]


def test_annotations_after_binding_survive_removal_and_crash_before_head(leaf):
    added = bind(leaf)
    annotated = added.add_comment(
        offset=8, text="new annotation", expected_revision=added.revision
    )
    removed = annotated.remove_record_view(
        producer=0, expected_revision=annotated.revision
    )
    assert (
        removed.remove_comment(offset=8, expected_revision=removed.revision).revision
        == leaf.revision
    )

    def crash(phase):
        if phase == "manifest_durable":
            raise RuntimeError("crash control")

    with pytest.raises(RuntimeError, match="crash control"):
        bind(leaf, fault=crash)
    assert leaf.store.resolve_head() == leaf.revision
    assert (
        leaf.store.open_current(leaf.original, revision=leaf.revision).revision
        == leaf.revision
    )


def test_native_projection_rejects_wrong_width_displacement_and_extent(leaf):
    view = rv._derive(leaf, 0, 22, "Cell", 4)
    definition = view["unbound_definitions"][0]
    record = leaf.value("policy/custom_structs")[0]
    dll, _ = rv._pin_decoder(leaf.manifest["header"]["backend_sha256"])
    q = next(
        r["input"] for r in view["inputs"] if r["offset"] == definition["source_offset"]
    )
    for change in (
        {"access_width": 1},
        {"effective_displacement": 11},
        {"array_count": 1},
    ):
        with pytest.raises(ValueError, match="projection refused"):
            rv._project(dll, leaf.raw, definition, record, {**q, **change})


def test_projected_symbols_parse_back_to_original_bytes(leaf):
    added = bind(leaf)
    source = " SECTION text,CODE\ncells0_head EQU 32\nCell_phase EQU 2\nCell_SIZEOF EQU 8\n ORG 0\n"
    view = added.view()
    for offset in (0, 4, 8, 12, 16, 20):
        source += view.query(offset, expected_revision=added.revision, rendered=True)[
            "rendered_instruction"
        ]
    rebuilt, _ = dc.cb.assemble_platform_source_text_with_c_backend(
        "amiga-raw", source, project_root=dc.ROOT
    )
    assert rebuilt == leaf.raw[:22]


def test_portable_current_view_without_history_and_stale_binding_refusal(
    leaf, tmp_path
):
    added = bind(leaf)
    document = added.document()
    other = RevisionStore(tmp_path / "isolated")
    copied = other.import_current(document, leaf.original, expected_parent=None)
    assert copied.revision == added.revision
    assert (
        copied.remove_record_view(
            producer=0, expected_revision=copied.revision
        ).revision
        == leaf.revision
    )
    malformed = copy.deepcopy(document)
    malformed[rv.GROUP][0]["dependencies"]["backend_sha256"] = "0" * 64
    malformed = dc.seal(malformed)
    with pytest.raises(ValueError, match="incompatible source record-view binding"):
        RevisionStore(tmp_path / "wrong").import_current(
            malformed, leaf.original, expected_parent=None
        )


def test_removal_refuses_changed_dependency_or_producer(leaf, monkeypatch):
    added = bind(leaf)
    real = rv._dependencies
    monkeypatch.setattr(
        rv, "_dependencies", lambda *args: {**real(*args), "type_name": "changed"}
    )
    with pytest.raises(ValueError, match="changed source-view dependencies"):
        added.remove_record_view(producer=0, expected_revision=added.revision)
    monkeypatch.setattr(rv, "_dependencies", real)
    rows = rv._pages

    def changed(current, key, start, end):
        result = copy.deepcopy(rows(current, key, start, end))
        if key == "source_selections":
            for _, page in result:
                for _, row in page:
                    if row["source_offset"] == 0:
                        row["instruction_definition"]["comment"] = "changed producer"
        return result

    monkeypatch.setattr(rv, "_pages", changed)
    with pytest.raises(ValueError, match="changed producer/return"):
        added.remove_record_view(producer=0, expected_revision=added.revision)
    assert added.store.resolve_head() == added.revision


def test_stale_concurrent_annotation_refuses_and_corrected_retry_preserves(leaf):
    observed = []

    def race(phase):
        if phase == "prepared":
            observed.append(
                leaf.add_comment(
                    offset=8, text="other writer", expected_revision=leaf.revision
                )
            )

    with pytest.raises(ValueError, match="stale source-view writer"):
        bind(leaf, fault=race)
    moved = observed[0]
    assert leaf.store.resolve_head() == moved.revision
    added = bind(moved)
    assert (
        "other writer"
        in added.view().query(8, expected_revision=added.revision, rendered=True)[
            "rendered_instruction"
        ]
    )
    assert (
        added.remove_record_view(producer=0, expected_revision=added.revision).revision
        == moved.revision
    )


def test_out_of_bounds_unknown_fields_wrong_bytes_and_stale_base_refuse(leaf):
    with pytest.raises(ValueError, match="footprint"):
        leaf.bind_record_view(
            producer=0,
            end=22,
            struct_name="Cell",
            count=2,
            expected_revision=leaf.revision,
        )
    with pytest.raises(ValueError, match="stale"):
        leaf.remove_record_view(producer=0, expected_revision="0" * 64)
    leaf.original.write_bytes(b"x" * len(leaf.raw))
    with pytest.raises(ValueError, match="original input bytes"):
        bind(leaf)


def test_interior_entry_and_read_frontier_refuse(leaf, monkeypatch):
    old = rv._rows

    def interior(current, key, start, end):
        return (
            [{"offset": 8}]
            if key == "definitions/labels"
            else old(current, key, start, end)
        )

    monkeypatch.setattr(rv, "_rows", interior)
    with pytest.raises(ValueError, match="interior label"):
        bind(leaf)
    monkeypatch.setattr(rv, "_rows", old)
    decode = rv._decode_retained_instruction

    def read(*args):
        ev = copy.deepcopy(decode(*args))
        if ev["operation"] == "move":
            ev["operand_facts"][0]["access"] = "memory_read"
            ev["operand_facts"][0]["direct_register"] = None
        return ev

    monkeypatch.setattr(rv, "_decode_retained_instruction", read)
    with pytest.raises(ValueError, match="frontier"):
        bind(leaf)


def test_successful_semantic_candidate_cannot_overwrite_concurrent_comment(leaf):
    written = []
    with leaf.edit_session() as session:

        def annotate(event):
            if event["stage"] == "dependent_update_started":
                written.append(
                    leaf.add_comment(
                        offset=8, text="other client", expected_revision=leaf.revision
                    )
                )

        session.stage_sink = annotate
        with pytest.raises(ValueError, match="stale semantic session writer"):
            session.save_owner(start=32, end=64, struct_name="Cell", enabled=True)
    current = written[0]
    assert current.store.resolve_head() == current.revision
    source = current.view().query(8, expected_revision=current.revision, rendered=True)[
        "rendered_instruction"
    ]
    assert "other client" in source and "Cell_SIZEOF" not in source
    with current.edit_session() as retry:
        added = retry.save_owner(start=32, end=64, struct_name="Cell", enabled=True)
        assert (
            "other client"
            in added.view().query(8, expected_revision=added.revision, rendered=True)[
                "rendered_instruction"
            ]
        )
        restored = retry.save_owner(start=32, end=64, struct_name="Cell", enabled=False)
    assert restored.revision == current.revision


def test_split_worker_job_status_pinned_read_and_explicit_refresh(leaf):
    import json
    import os
    import subprocess
    import sys
    import time

    p = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.definition_edit_session",
            "--store",
            leaf.store.root.name,
            "--original",
            leaf.original.name,
            "--revision",
            leaf.revision,
        ],
        cwd=leaf.original.parent,
        env={**os.environ, "PYTHONPATH": str(dc.ROOT)},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    revision = json.loads(p.stdout.readline())["revision"]
    p.stdin.write(
        json.dumps({"operation": "view", "offset": 8, "expected_revision": "0" * 64})
        + "\n"
    )
    p.stdin.flush()
    stale = json.loads(p.stdout.readline())
    assert stale["error"] == "stale command revision" and stale["revision"] == revision
    p.stdin.write("null\n")
    p.stdin.flush()
    assert json.loads(p.stdout.readline())["error"] == "commands must be JSON objects"

    def call(op, **args):
        nonlocal revision
        p.stdin.write(
            json.dumps({"operation": op, "expected_revision": revision, **args}) + "\n"
        )
        p.stdin.flush()
        result = json.loads(p.stdout.readline())
        revision = result["revision"]
        assert "error" not in result, result
        return result

    try:
        submitted = call(
            "start_owner", start=32, end=64, struct_name="Cell", enabled=True
        )
        key = submitted["job"]["job_id"]
        limit = time.monotonic() + 15
        while True:
            status = call("job_status", job_id=key)["job"]
            if not status["running"]:
                break
            assert time.monotonic() < limit
            time.sleep(0.02)
        assert status["exit_code"] == 0 and status["refresh_required"]
        assert any(
            r.get("stage") == "broad_preparation_started" for r in status["replies"]
        )
        assert revision == leaf.revision  # Completion does not silently rebase.
        assert (
            "Cell_SIZEOF" not in call("view", offset=8)["view"]["rendered_instruction"]
        )
        call("refresh")
        assert "Cell_SIZEOF" in call("view", offset=8)["view"]["rendered_instruction"]
        data = call("view", offset=32, rendered=False)["view"]
        assert data["accepted_instruction_span"] is None
        assert data["source_unit"]["selected_owner"]["struct_name"] == "Cell"
        assert data["source_unit"]["selected_owner"]["field_name"] == "head"
        call("owner", start=32, end=64, struct_name="Cell", enabled=False)
        assert revision == leaf.revision
    finally:
        p.stdin.close()
        p.wait(timeout=10)
        assert p.returncode == 0, p.stderr.read()


def test_record_and_routine_share_cells_without_undo_order(leaf, tmp_path):
    from amiga_reversing.tools import definition_routine_inputs as ri

    original = tmp_path / "mixed.bin"
    start = len(leaf.raw)
    original.write_bytes(leaf.raw + bytes.fromhex("302b00026708d16b0004446b00064e75"))
    policy = leaf.document()["policy"]
    policy["custom_structs"].append(
        {
            "name": "Receiver",
            "size": 8,
            "fields": [
                {"name": n, "offset": o, "size": 2, "type": "word"}
                for n, o in (("phase", 2), ("amount", 4), ("step", 6))
            ],
        }
    )
    policy["entry_register_seeds"] = [
        {
            "entry_offset": start,
            "kind": "struct_ptr",
            "register": "A3",
            "struct_name": "Receiver",
            "note": "independent receiver",
        }
    ]
    policy["seeded_code_entrypoints"] = [{"addr": start, "hunk": 0}]
    doc, artifact, _ = dc.migrate(
        original,
        policy,
        member="mixed",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    combined = []
    for record_first in (True, False):
        for record_reset_first in (True, False):
            store = RevisionStore(
                tmp_path / f"mixed-{record_first}-{record_reset_first}"
            )
            baseline = store.import_current(doc, original, expected_parent=None)
            current = baseline
            for kind in (
                ("record", "routine") if record_first else ("routine", "record")
            ):
                if kind == "record":
                    current = bind(current)
                else:
                    current = current.set_routine_source_inputs(
                        start=start,
                        end=start + 16,
                        enabled_registers=[],
                        expected_revision=current.revision,
                    )
            combined.append(current.revision)
            current = store.open_current(original, revision=current.revision)
            for kind in (
                ("record", "routine") if record_reset_first else ("routine", "record")
            ):
                if kind == "record":
                    current = current.remove_record_view(
                        producer=0, expected_revision=current.revision
                    )
                else:
                    current = current.reset_routine_source_inputs(
                        start=start, expected_revision=current.revision
                    )
            assert current.revision == baseline.revision
            assert ri.GROUP not in current.manifest["groups"]
    assert len(set(combined)) == 1


def test_legacy_record_transform_adopts_shared_ownership(leaf, tmp_path, monkeypatch):
    from amiga_reversing.tools import definition_expression_ownership as eo

    document = bind(leaf).document()
    document.pop(eo.GROUP)
    del document[rv.GROUP][0]["expression_owner"]
    current = RevisionStore(tmp_path / "legacy-record").import_current(
        dc.seal(document), leaf.original, expected_parent=None
    )
    monkeypatch.setattr(dc, "migrate", lambda *a, **k: pytest.fail("readmission"))
    monkeypatch.setattr(
        dc, "open_artifact", lambda *a, **k: pytest.fail("whole analysis")
    )
    assert (
        current.remove_record_view(
            producer=0, expected_revision=current.revision
        ).revision
        == leaf.revision
    )
