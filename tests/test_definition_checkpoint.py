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
