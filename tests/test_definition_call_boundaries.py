"""Portable named call definitions: cold use, provenance and unknown controls."""

import copy
import subprocess
import sys

import pytest

from amiga_reversing.tools import definition_call_boundaries as cb
from amiga_reversing.tools import definition_checkpoint as dc


@pytest.fixture
def captured(tmp_path):
    original = tmp_path / "original.bin"
    original.write_bytes(bytes.fromhex("610000084e904e754e7170014e75"))
    doc, artifact, _ = dc.migrate(
        original,
        {},
        member="call-fixture",
        source_revision="original",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    clean_analysis, _ = artifact.analysis_payload()
    clean = next(
        s
        for s in clean_analysis["sections"][0]["function_summaries"]
        if s["entry_offset"] == 10
    )
    artifact.close()
    definition, timing = cb.admit(
        doc, original, [0, 4], expected_revision=doc["revision"]
    )
    assert definition["summaries"][0]["effects"] == clean["effects"]
    assert definition["summaries"][0]["terminal_reason"] == clean["terminal_reason"]
    path = tmp_path / "boundaries.json"
    path.write_bytes(dc.canonical(definition))
    return original, doc, definition, path, timing


def opened(captured):
    original, doc, d, path, _ = captured
    return cb.Boundaries(
        path,
        original,
        expected_revision=d["revision"],
        expected_subject=cb.subject(doc),
    )


def test_selected_summary_and_unknown_share_actual_transfer(captured):
    current = opened(captured)
    direct = current.require_closed(0)
    assert direct["target_offset"] == 10
    result = current.probe_effects(0)
    assert result["preserved_data_mask"] & 1 == 0
    assert result["preserved_address_mask"] == 255
    with pytest.raises(ValueError, match="opaque call"):
        current.require_closed(4)
    unknown = current.query(4)
    assert not unknown["target_known"] and unknown["summary"] is None
    assert current.probe_effects(4) == {
        "preserved_data_mask": 0,
        "preserved_address_mask": 0,
        "canonical_cells_remaining": 0,
    }


def test_deterministic_admission_and_fresh_process_without_history(captured, tmp_path):
    original, doc, d, path, timing = captured
    again, _ = cb.admit(doc, original, [0, 4], expected_revision=doc["revision"])
    assert again == d and timing["typed_flow_runs"] == 0
    binding = tmp_path / "subject.json"
    binding.write_bytes(dc.canonical(cb.subject(doc)))
    code = """import json,sys
from amiga_reversing.tools.definition_call_boundaries import Boundaries
b=Boundaries(sys.argv[1],sys.argv[2],expected_revision=sys.argv[3],expected_subject=json.load(open(sys.argv[4])))
print(json.dumps(b.probe_effects(0)))
try:b.require_closed(4)
except ValueError as e: print(str(e))
"""
    p = subprocess.run(
        [
            sys.executable,
            "-c",
            code,
            str(path),
            str(original),
            d["revision"],
            str(binding),
        ],
        cwd=dc.ROOT,
        text=True,
        capture_output=True,
        timeout=20,
    )
    assert p.returncode == 0, p.stderr
    assert "opaque call" in p.stdout and "preserved_address_mask" in p.stdout
    assert len(path.read_bytes()) < 20000
    assert not any(
        k in d
        for k in ("source_selections", "policy", "source_text", "arena", "journal")
    )


def test_wrong_same_size_bytes_stale_subject_schema_and_tampering_refuse(captured):
    original, doc, d, path, _ = captured
    stale = copy.deepcopy(cb.subject(doc))
    stale["accepted_revision"] = "0" * 64
    with pytest.raises(ValueError, match="stale boundary subject"):
        cb.Boundaries(
            path, original, expected_revision=d["revision"], expected_subject=stale
        )
    raw = original.read_bytes()
    original.write_bytes(b"x" * len(raw))
    with pytest.raises(ValueError, match="incorrect original"):
        opened(captured)
    original.write_bytes(raw)
    view = opened(captured)
    changed = dc.seal({**d, "schema": "wrong"})
    path.write_bytes(dc.canonical(changed))
    with pytest.raises(ValueError, match="incompatible or stale"):
        cb.Boundaries(
            path,
            original,
            expected_revision=changed["revision"],
            expected_subject=cb.subject(doc),
        )
    with pytest.raises(ValueError, match="changed"):
        view.query(0)
    changed = dc.seal({**d, "producer_python_sha256": "0" * 64})
    path.write_bytes(dc.canonical(changed))
    with pytest.raises(ValueError, match="incompatible boundary codec"):
        cb.Boundaries(
            path,
            original,
            expected_revision=changed["revision"],
            expected_subject=cb.subject(doc),
        )
    changed = copy.deepcopy(d)
    changed["producer_backend"] = "0" * 64
    changed = dc.seal(changed)
    path.write_bytes(dc.canonical(changed))
    with pytest.raises(ValueError, match="incompatible boundary engine"):
        cb.Boundaries(
            path,
            original,
            expected_revision=changed["revision"],
            expected_subject=cb.subject(doc),
        )


def test_effect_change_cannot_satisfy_admitted_probe(captured):
    original, doc, d, path, _ = captured
    changed = copy.deepcopy(d)
    locations = changed["summaries"][0]["effects"]["registers"]["locations"]
    for r in locations:
        if r["location"].get("register") == "D0":
            r["effect"] = "preserved"
    changed = dc.seal(changed)
    path.write_bytes(dc.canonical(changed))
    # An explicit new revision is not the old admission. Even when inspected
    # deliberately as a candidate, its constructor result must disagree.
    with pytest.raises(ValueError, match="stale boundary"):
        opened(captured)
    candidate = cb.Boundaries(
        path,
        original,
        expected_revision=changed["revision"],
        expected_subject=cb.subject(doc),
    )
    with pytest.raises(ValueError, match="differs from admitted transfer"):
        candidate.probe_effects(0)


def test_stale_admission_revision_refuses_before_native(captured):
    original, doc, _, _, _ = captured
    with pytest.raises(ValueError, match="stale accepted definitions"):
        cb.admit(doc, original, [0, 4], expected_revision="0" * 64)


@pytest.mark.parametrize(
    "mutation", ["target", "opaque_target", "duplicate_site", "unowned"]
)
def test_malformed_definition_relationship_refuses(captured, mutation):
    original, doc, d, path, _ = captured
    changed = copy.deepcopy(d)
    if mutation == "target":
        changed["sites"][0]["target_offset"] += 2
    elif mutation == "opaque_target":
        changed["sites"][1]["summary_id"] = changed["sites"][0]["summary_id"]
    elif mutation == "duplicate_site":
        changed["sites"].append(copy.deepcopy(changed["sites"][0]))
    else:
        changed["summaries"].append(
            {**changed["summaries"][0], "function_summary_id": "unowned"}
        )
    changed = dc.seal(changed)
    path.write_bytes(dc.canonical(changed))
    with pytest.raises(ValueError, match="definition|target|span"):
        cb.Boundaries(
            path,
            original,
            expected_revision=changed["revision"],
            expected_subject=cb.subject(doc),
        )
