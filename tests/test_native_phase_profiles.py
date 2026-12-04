"""Native profiling is numeric diagnostics, separate from verification policy."""

import hashlib
import json
from types import SimpleNamespace

from amiga_reversing.disasm import c_backend
from amiga_reversing.disasm.disk_member_artifacts import native_profile_for_source
from tests.test_disk_set_state import editable, request


def test_profile_filters_paths_and_keeps_phase_clock_and_inputs(tmp_path, monkeypatch):
    metadata = tmp_path / "metadata.json"
    metadata.write_text("{}")
    monkeypatch.setattr(
        c_backend,
        "native_backend_identity",
        lambda root: {"sha256": "a" * 64, "path": "/private/backend"},
    )
    summary = native_profile_for_source(
        {
            "path": "/private/source",
            "facts_v2": {
                "decode_seconds": 0.1,
                "fixed_point_seconds": 3.0,
                "nested": {"path": "private"},
                "bad": float("nan"),
            },
            "timing": {"source_seconds": 5.0},
        },
        SimpleNamespace(read_bytes=lambda: b"synthetic"),
        metadata,
        tmp_path,
    )
    assert summary["available"]
    assert summary["clock"] == "native_cpu_clock_seconds_nested"
    assert summary["coverage"] == "existing_counters_not_complete_partition"
    assert summary["facts_v2"] == {"decode_seconds": 0.1, "fixed_point_seconds": 3.0}
    assert (
        summary["inputs"]["source_sha256"] == hashlib.sha256(b"synthetic").hexdigest()
    )
    assert summary["inputs"]["backend_sha256"] == "a" * 64
    assert "/private" not in json.dumps(summary)


def test_real_edit_and_final_gate_keep_distinct_native_profiles(tmp_path, monkeypatch):
    _, target, _, call = editable(tmp_path, monkeypatch)
    inspected = call("inspect", source_offset=0)
    first = inspected["workflow_profile"]["pre_edit_analysis"][0][
        "artifact_construction_profile"
    ]
    edited = call("interpret", **request(inspected))
    profile = edited["workflow_profile"]
    assert profile["pre_edit_analysis"][0]["reused"]
    changed = profile["candidate_native_profiles"]["main"]
    assert first["available"] and changed["available"]
    assert first["inputs"]["metadata_sha256"] != changed["inputs"]["metadata_sha256"]
    assert first["inputs"]["source_sha256"] == changed["inputs"]["source_sha256"]
    checked = call(
        "verify",
        expected_revision=edited["revision"],
        output=str(tmp_path / "final-proof"),
    )
    independent = checked["regeneration"]["main"]["native_profile"]
    assert independent["inputs"] == changed["inputs"]
    assert checked["verification"]["kind"] == "disk_set_member_verification"
    assert (
        checked["coverage"]["complete"] and checked["coverage"]["independent_redecode"]
    )
    assert independent["facts_v2"]["decode_seconds"] >= 0
    assert (
        independent["inputs"]["metadata_sha256"]
        == hashlib.sha256((target / "analysis/main.json").read_bytes()).hexdigest()
    )
