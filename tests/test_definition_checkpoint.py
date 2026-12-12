"""Review-prototype controls; FoFT acceptance is separately recorded, never embedded."""

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from amiga_reversing.tools import definition_checkpoint as dc


@pytest.fixture
def example(tmp_path):
    original = tmp_path / "original.bin"
    original.write_bytes(
        bytes.fromhex("203c000000014e75")
    )  # synthetic MOVE.L immediate/RTS
    document, artifact, _ = dc.migrate(
        original,
        {},
        member="fixture",
        source_revision="synthetic",
        load_address=0,
        entry_address=0,
    )
    try:
        package = artifact.source_package_payload()
    finally:
        artifact.close()
    return original, document, package


def test_reopen_fresh_process_without_histories_or_package(example, tmp_path):
    original, document, expected = example
    checkpoint = tmp_path / "definitions.json"
    checkpoint.write_bytes(dc.canonical(document))
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.definition_checkpoint",
            "export",
            "--checkpoint",
            str(checkpoint),
            "--original",
            str(original),
            "--output",
            str(tmp_path / "out"),
        ],
        cwd=dc.ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads((tmp_path / "out/package.json").read_bytes()) == expected
    receipt = json.loads((tmp_path / "out/receipt.json").read_bytes())
    assert receipt["profile"]["facts_v2"]["control_read_proof_passes"] == 0
    assert receipt["disk_verified"] is False
    assert run.returncode == 0


def test_same_size_wrong_bytes_refuse(example):
    original, document, _ = example
    original.write_bytes(bytes.fromhex("203c000000024e75"))
    with pytest.raises(ValueError, match="original input bytes"):
        dc.open_artifact(document, original)


def test_missing_original_refuses(example):
    original, document, _ = example
    original.unlink()
    with pytest.raises(FileNotFoundError):
        dc.open_artifact(document, original)


def test_incompatible_schema_refuses(example):
    original, document, _ = example
    document = dc.seal({**document, "schema": "future"})
    with pytest.raises(ValueError, match="schema"):
        dc.validate(document, original)


def test_changed_binding_without_revision_refuses(example):
    original, document, _ = example
    document["definitions"]["spans"][0]["size"] += 2
    with pytest.raises(ValueError, match="modified"):
        dc.validate(document, original)


def test_interior_label_requires_reanalysis(example):
    original, document, _ = example
    changed = copy.deepcopy(document)
    changed["definitions"]["labels"].append(
        {"section_index": 0, "offset": 2, "confidence": 3}
    )
    changed = dc.seal(changed)
    with pytest.raises(ValueError, match="interior label"):
        dc.open_artifact(changed, original)


def test_stale_parent_refuses(example):
    original, document, _ = example
    with pytest.raises(ValueError, match="stale"):
        dc.validate(document, original, expected_revision="0" * 64)


def test_integer_truncation_refuses():
    with pytest.raises(ValueError, match="integer"):
        dc._array(dc.Span, [{"section_index": 0, "offset": -1, "size": 2}])


def test_policy_added_interior_label_refuses_instead_of_reusing(example):
    original, document, _ = example
    changed = copy.deepcopy(document)
    changed["policy"]["absolute_code_labels"] = [{"address": 2, "name": "Interior"}]
    with pytest.raises(ValueError, match="fresh admission analysis"):
        dc.open_artifact(dc.seal(changed), original)


def test_typed_shape_edit_explicitly_requires_analysis(example):
    original, document, _ = example
    changed = copy.deepcopy(document)
    changed["policy"]["custom_structs"] = [
        {"name": "NewRecord", "size": 4, "fields": []}
    ]
    with pytest.raises(ValueError, match="local invalidation not implemented"):
        dc.open_artifact(dc.seal(changed), original)


def test_known_python_and_native_reads_cannot_open_forbidden_file(tmp_path):
    """Harness coverage, not a security-sandbox claim."""
    import os
    import shutil

    if not sys.platform.startswith("linux") or not shutil.which("cc"):
        pytest.skip("Linux libc preload fixture")
    guard = tmp_path / "guard.so"
    subprocess.run(
        [
            "cc",
            "-shared",
            "-fPIC",
            "-O2",
            str(dc.ROOT / "tests/fixtures/definition_checkpoint_read_guard.c"),
            "-ldl",
            "-o",
            str(guard),
        ],
        check=True,
    )
    denied = tmp_path / "forbidden.txt"
    denied.write_text("synthetic forbidden content")
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    positive = allowed / "positive.txt"
    positive.write_text("positive")
    script = """
import ctypes as C
from pathlib import Path
import sys
allow, deny = sys.argv[1:]
assert Path(allow).read_text() == 'positive'
try: Path(deny).read_bytes()
except PermissionError: pass
else: raise AssertionError('Python read escaped guard')
lib=C.CDLL(None); lib.fopen.argtypes=[C.c_char_p,C.c_char_p];lib.fopen.restype=C.c_void_p
lib.fclose.argtypes=[C.c_void_p]
f=lib.fopen(allow.encode(),b'rb'); assert f;lib.fclose(f)
assert not lib.fopen(deny.encode(),b'rb')
"""
    env = {
        **os.environ,
        "LD_PRELOAD": str(guard),
        "DEFINITION_ALLOWED_READS": ":".join(
            [
                "/usr",
                "/etc",
                str(Path(sys.base_prefix).resolve()),
                str(Path(sys.prefix).resolve()),
                str(allowed),
            ]
        ),
    }
    subprocess.run(
        [sys.executable, "-c", script, str(positive), str(denied)], env=env, check=True
    )


def test_saved_instruction_width_is_checked_against_original_decoder(example):
    original, document, _ = example
    changed = copy.deepcopy(document)
    changed["definitions"]["spans"][0]["size"] = 4
    # This is a deliberately authored new revision; its schema is well formed,
    # but its accepted instruction width no longer matches the original.
    with pytest.raises(ValueError, match="native definition constructor refused"):
        dc.open_artifact(dc.seal(changed), original)


def test_runtime_range_projection_preserves_external_address_ownership(tmp_path):
    original = tmp_path / "runtime.bin"
    original.write_bytes(bytes.fromhex("41f8000a4e75") + b"\0" * 10)
    document, reference, _ = dc.migrate(
        original,
        {},
        member="runtime",
        source_revision="synthetic",
        load_address=0x800,
        entry_address=0x800,
    )
    try:
        expected = reference.source_package_payload()
        expected_analysis = reference.analysis_payload()[0]
    finally:
        reference.close()
    reopened, _, _ = dc.open_artifact(document, original)
    try:
        assert reopened.source_package_payload() == expected
        assert reopened.analysis_payload()[0] == expected_analysis
    finally:
        reopened.close()


def test_wrong_backend_refuses(example):
    original, document, _ = example
    with pytest.raises(ValueError, match="backend"):
        dc.validate(dc.seal({**document, "backend_sha256": "0" * 64}), original)


def test_nondefault_analysis_settings_refuse(example, monkeypatch):
    original, document, _ = example
    monkeypatch.setenv("AMIGA_REVERSING_FACTS_V2_ASM_SOURCE", "0")
    with pytest.raises(ValueError, match="settings"):
        dc.validate(document, original)


def test_wrong_fact_owner_refuses(example):
    original, document, _ = example
    changed = copy.deepcopy(document)
    changed["definitions"]["facts"][0]["section_index"] = 1
    with pytest.raises(ValueError, match="source owner"):
        dc.validate(dc.seal(changed), original)


def test_view_queries_without_materializing_or_rendering(
    example, tmp_path, monkeypatch
):
    original, document, _ = example
    checkpoint = tmp_path / "view.json"
    checkpoint.write_bytes(dc.canonical(document))

    def forbidden(*_args, **_kwargs):
        raise AssertionError("view attempted semantic materialization")

    monkeypatch.setattr(dc, "open_artifact", forbidden)
    monkeypatch.setattr(dc.cb.CListingArtifact, "create", forbidden)
    view = dc.DefinitionView.open(checkpoint, original)
    result = view.query(0, expected_revision=document["revision"])
    assert result["accepted_instruction_span"]["size"] == 6
    assert result["instruction_evidence"]["size"] == 6
    assert result["native_catalog_available"] is False
    assert view.profile["native_artifact_constructions"] == 0
    assert view.profile["semantic_analysis_runs"] == 0
    assert view.profile["render_rows_built"] == 0
    result["accepted_instruction_span"]["size"] = 2
    assert view.query(0)["accepted_instruction_span"]["size"] == 6
    assert view.query(2)["exact_instruction_boundary"] is False


@pytest.mark.parametrize("changed", ["checkpoint", "original", "revision"])
def test_view_refuses_changed_inputs(example, tmp_path, changed):
    original, document, _ = example
    checkpoint = tmp_path / "view.json"
    checkpoint.write_bytes(dc.canonical(document))
    view = dc.DefinitionView.open(checkpoint, original)
    if changed == "checkpoint":
        checkpoint.write_bytes(checkpoint.read_bytes() + b" ")
    if changed == "original":
        original.write_bytes(b"\0" * original.stat().st_size)
    with pytest.raises(ValueError, match="changed|stale"):
        view.query(
            0,
            expected_revision="stale"
            if changed == "revision"
            else document["revision"],
        )


def test_view_detects_change_during_decode(example, tmp_path, monkeypatch):
    from amiga_reversing.disasm import app_access_audit

    original, document, _ = example
    checkpoint = tmp_path / "view.json"
    checkpoint.write_bytes(dc.canonical(document))
    view = dc.DefinitionView.open(checkpoint, original)

    def changed(_items, **_kwargs):
        original.write_bytes(b"\0" * original.stat().st_size)
        return [{}]

    monkeypatch.setattr(app_access_audit, "decode_retained_instructions", changed)
    with pytest.raises(ValueError, match="input changed"):
        view.query(0)


def test_view_cli_does_not_export_source_or_analysis(example, tmp_path):
    original, document, _ = example
    checkpoint = tmp_path / "view.json"
    checkpoint.write_bytes(dc.canonical(document))
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.definition_checkpoint",
            "inspect",
            "--checkpoint",
            str(checkpoint),
            "--original",
            str(original),
            "--offset",
            "0",
            "--output",
            str(tmp_path / "inspect"),
        ],
        cwd=dc.ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert run.returncode == 0
    assert {p.name for p in (tmp_path / "inspect").iterdir()} == {
        "query.json",
        "receipt.json",
    }
    assert (
        json.loads((tmp_path / "inspect/receipt.json").read_bytes())[
            "semantic_analysis_runs"
        ]
        == 0
    )


def test_source_export_defaults_to_no_full_analysis(example, tmp_path):
    original, document, expected = example
    checkpoint = tmp_path / "view.json"
    checkpoint.write_bytes(dc.canonical(document))
    subprocess.run(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.definition_checkpoint",
            "export",
            "--checkpoint",
            str(checkpoint),
            "--original",
            str(original),
            "--output",
            str(tmp_path / "source"),
        ],
        cwd=dc.ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert not (tmp_path / "source/analysis.json").exists()
    assert json.loads((tmp_path / "source/package.json").read_bytes()) == expected
    receipt = json.loads((tmp_path / "source/receipt.json").read_bytes())
    assert receipt["full_analysis_json_requested"] is False
    assert receipt["analysis_json_seconds"] == 0


def test_source_export_can_request_full_analysis(example, tmp_path):
    original, document, expected = example
    checkpoint = tmp_path / "view.json"
    checkpoint.write_bytes(dc.canonical(document))
    subprocess.run(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.definition_checkpoint",
            "export",
            "--checkpoint",
            str(checkpoint),
            "--original",
            str(original),
            "--analysis-json",
            "--output",
            str(tmp_path / "analysis"),
        ],
        cwd=dc.ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert (tmp_path / "analysis/analysis.json").exists()
    assert json.loads((tmp_path / "analysis/package.json").read_bytes()) == expected


def test_view_keeps_required_and_materialized_labels_distinct(example, tmp_path):
    original, document, _ = example
    document["definitions"]["label_requests"] = [
        {"section_index": 0, "offset": 6, "confidence": 3}
    ]
    document["definitions"]["labels"] = [
        {"section_index": 0, "offset": 0, "confidence": 3}
    ]
    document = dc.seal(document)
    checkpoint = tmp_path / "view.json"
    checkpoint.write_bytes(dc.canonical(document))
    view = dc.DefinitionView.open(checkpoint, original)
    assert view.query(0)["label_requirements"] == []
    assert view.query(0)["materialized_labels"] == document["definitions"]["labels"]
    assert (
        view.query(6)["label_requirements"] == document["definitions"]["label_requests"]
    )
    assert view.query(6)["materialized_labels"] == []


def test_view_refuses_retained_width_not_supported_by_original(example, tmp_path):
    original, document, _ = example
    document["definitions"]["spans"][0]["size"] = 4
    document = dc.seal(document)
    checkpoint = tmp_path / "view.json"
    checkpoint.write_bytes(dc.canonical(document))
    view = dc.DefinitionView.open(checkpoint, original)
    with pytest.raises(ValueError, match="width.*original decoder"):
        view.query(0)


def test_source_selection_probe_observes_admitted_statements_not_generated_rows(
    example,
):
    original, document, expected = example
    artifact, captured, _ = dc.open_artifact(
        document, original, capture_source_selections=True
    )
    try:
        assert artifact.source_package_payload() == expected
        assert all(
            s["complete_source_definition"] is False
            for s in captured["source_selections"]
        )
        assert all(s["instruction_definition"] for s in captured["source_selections"])
        assert captured["source_selection_outline"] == [
            {
                "section_index": 0,
                "source_offset": 0,
                "source_size": 6,
                "kind": 1,
                "has_structured_owner": False,
                "has_relocation": False,
            },
            {
                "section_index": 0,
                "source_offset": 6,
                "source_size": 2,
                "kind": 1,
                "has_structured_owner": False,
                "has_relocation": False,
            },
        ]
    finally:
        artifact.close()


@pytest.mark.parametrize("typed", [False, True])
def test_source_selection_distinguishes_unknown_tail_from_selected_owner(
    tmp_path, typed
):
    original = tmp_path / "tail.bin"
    original.write_bytes(bytes.fromhex("203c000000014e7501020304"))
    policy = {}
    if typed:
        policy = {
            "seeded_entities": [
                {
                    "hunk": 0,
                    "addr": 8,
                    "end": 12,
                    "name": "payload",
                    "type": "data",
                    "unit": "word",
                    "seed_origin": "manual_analysis",
                    "review_status": "seeded",
                    "citation": "fixture-data",
                }
            ],
            "data_block_layouts": [
                {
                    "version": 1,
                    "layout_id": "fixture-words",
                    "hunk": 0,
                    "source_start": 8,
                    "source_end": 12,
                    "name": "payload",
                    "default_unit": "word",
                    "elements": [],
                    "seed_origin": "manual_analysis",
                    "review_status": "seeded",
                    "citation": "fixture-data",
                }
            ],
        }
    document, initial, _ = dc.migrate(
        original,
        policy,
        member="fixture",
        source_revision="synthetic",
        load_address=0,
        entry_address=0,
    )
    try:
        expected = initial.source_package_payload()
    finally:
        initial.close()
    artifact, captured, _ = dc.open_artifact(
        document, original, capture_source_selections=True
    )
    try:
        assert artifact.source_package_payload() == expected
        selections = captured["source_selection_outline"]
        assert sum(s["source_size"] for s in selections) == original.stat().st_size
        cursor = 0
        for selection in selections:
            assert selection["source_offset"] == cursor
            cursor += selection["source_size"]
        tail = [s for s in selections if s["source_offset"] >= 8]
        assert tail
        assert all(s["kind"] == (5 if typed else 7) for s in tail)
        assert all(s["has_structured_owner"] == typed for s in tail)
        full_tail = [
            s for s in captured["source_selections"] if s["source_offset"] >= 8
        ]
        if typed:
            assert all(s["selected_owner"]["kind"] == "words" for s in full_tail)
            assert all("struct_id" not in s["selected_owner"] for s in full_tail)
        else:
            assert all("selected_owner" not in s for s in full_tail)
        forbidden = {
            "source_text",
            "data_hex",
            "source_bytes",
            "encoded_bytes",
            "exact_render_value",
            "value",
        }

        def check(value):
            if isinstance(value, dict):
                assert not forbidden.intersection(value)
                for child in value.values():
                    check(child)
            elif isinstance(value, list):
                for child in value:
                    check(child)

        check(captured["source_selections"])
        # This outline deliberately omits the owner's definition. It is a
        # producer probe, never a complete or promotable source checkpoint.
        assert all(
            set(s)
            == {
                "section_index",
                "source_offset",
                "source_size",
                "kind",
                "has_structured_owner",
                "has_relocation",
            }
            for s in selections
        )
    finally:
        artifact.close()


def test_source_selection_serializer_refuses_missing_owner_or_relocation():
    import ctypes as C

    dll = dc.cb._platform_file_dll(dc.ROOT)
    fn = dll.m68k_render_source_selection_json_alloc
    fn.argtypes = [C.POINTER(dc.SourceSelection), C.POINTER(C.c_void_p)]
    fn.restype = C.c_int
    for kind in (3, 4, 5):
        selection = dc.SourceSelection(
            section_index=0, source_offset=0, source_size=4, kind=kind
        )
        output = C.c_void_p()
        assert fn(C.byref(selection), C.byref(output)) != 0
        assert not output.value


def test_legacy_definition_entry_does_not_read_a_source_capture_tail(
    example, monkeypatch
):

    original, document, expected = example
    calls = []

    @dc.SelectionSink
    def unexpected(_selection, _user):
        calls.append(True)
        return 0

    class OversizedIO(dc.IO):
        _fields_ = [("unexpected_tail", dc.SelectionSink)]

        def __init__(self):
            super().__init__()
            self.unexpected_tail = unexpected

    assert [name for name,_ in dc.IO._fields_] == [
        'facts','spans','span_count','labels','label_count','capture','user',
        'dependencies','reconcile_control','data_only','control_output_owned','capture_ownership']
    monkeypatch.setattr(dc, "IO", OversizedIO)
    artifact, captured, _ = dc.open_artifact(document, original)
    try:
        assert not calls
        assert "source_selections" not in captured
        assert artifact.source_package_payload() == expected
    finally:
        artifact.close()
