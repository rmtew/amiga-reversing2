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
        "identity_results": [],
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
    stale["accepted_facts_sha256"] = "0" * 64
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


def test_typed_identity_results_keep_origin_and_aliases(tmp_path):
    original = tmp_path / "typed.bin"
    original.write_bytes(bytes.fromhex("610000084e904e754e712248204a4e75"))
    locations = [
        {
            "location": {"kind": "register", "register": f"{kind}{n}", "width": 4},
            "effect": "clobbered" if kind == "A" and n in (0, 1) else "preserved",
        }
        for kind in ("D", "A")
        for n in range(8)
    ]
    p = {
        "entry_comments": [],
        "custom_structs": [
            {
                "name": "Cell",
                "size": 8,
                "fields": [{"name": "value", "offset": 0, "size": 2, "type": "word"}],
            }
        ],
        "function_summaries": [
            {
                "function_summary_id": "typed_identity",
                "hunk": 0,
                "callable_kind": "direct",
                "entry_offset": 10,
                "inputs": [
                    {
                        "location": {"kind": "register", "register": "A0", "width": 4},
                        "value_kind": "struct_ptr",
                        "struct_name": "Cell",
                    }
                ],
                "results": [
                    {
                        "kind": "identity_input",
                        "location": {"kind": "register", "register": "A1", "width": 4},
                        "input_index": 0,
                    }
                ],
                "effects": {
                    "schema_version": 1,
                    "registers": {"state": "explicit", "locations": locations},
                    "memory": {"state": "explicit", "effects": []},
                    "escapes": {"state": "explicit", "escapes": []},
                },
                "note": "Exact input identity on return.",
            }
        ],
    }
    doc, artifact, _ = dc.migrate(
        original,
        p,
        member="typed",
        source_revision="clean",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    analysis, _ = artifact.analysis_payload()
    artifact.close()
    cap, _ = cb.admit(doc, original, [0, 4], expected_revision=doc["revision"])
    clean = analysis["sections"][0]["function_summaries"][0]
    for key in ("inputs", "results", "effects", "terminal_reason"):
        assert cap["summaries"][0][key] == clean[key]
    path = tmp_path / "typed.json"
    path.write_bytes(dc.canonical(cap))
    b = cb.Boundaries(
        path,
        original,
        expected_revision=cap["revision"],
        expected_subject=cb.subject(doc),
    )
    b.require_closed(0)
    transferred = b.probe_effects(0)
    assert (
        transferred["preserved_address_mask"] & 1 == 0
    )  # Clobbered source register is not resurrected.
    result = transferred["identity_results"][0]
    assert result == {
        "input_index": 0,
        "known": 1,
        "pointer_origin_preserved": True,
        "array_count": 4,
        "array_index": 1,
        "cursor": 2,
        "memory_origin_preserved": True,
        "table_origin_preserved": True,
    }
    # The same actual writer commits annotations; their lexical facets do not
    # require re-admission of the call definition.
    from amiga_reversing.tools.definition_revisions import RevisionStore

    base = RevisionStore(tmp_path / "state").import_current(
        doc, original, expected_parent=None
    )
    annotated = base.add_comment(
        offset=0, text="Unrelated annotation.", expected_revision=base.revision
    )
    composed = base.add_comment(
        offset=6, text="Disjoint annotation.", expected_revision=base.revision
    )
    fresh = RevisionStore(tmp_path / "state").open_current(original, revision=composed.revision)
    comments = {row['addr']:row['comment'] for row in fresh.value('policy/entry_comments')}
    assert comments == {0:"Unrelated annotation.",6:"Disjoint annotation."}
    with pytest.raises(ValueError, match="stale comment dependency_conflict"):
        base.add_comment(offset=0,text="Must not overwrite.",expected_revision=base.revision)
    assert fresh.store.resolve_head() == composed.revision
    assert fresh.document() == composed.document()
    after = fresh.document()
    assert cb.subject(after) == cb.subject(doc)
    reused = cb.Boundaries(
        path,
        original,
        expected_revision=cap["revision"],
        expected_subject=cb.subject(after),
    )
    assert reused.probe_effects(0) == b.probe_effects(0)
    uncomposed = fresh.remove_comment(offset=6,expected_revision=fresh.revision)
    assert uncomposed.revision == annotated.revision
    assert uncomposed.remove_comment(offset=0,expected_revision=uncomposed.revision).revision == base.revision
    label_change = copy.deepcopy(after)
    label_change["source_globals"]["labels"].append(
        {"name": "new_interior", "source_section_index": 0, "source_offset": 1}
    )
    with pytest.raises(ValueError, match="stale boundary subject"):
        cb.Boundaries(
            path,
            original,
            expected_revision=cap["revision"],
            expected_subject=cb.subject(dc.seal(label_change)),
        )
    shape_change = copy.deepcopy(after)
    shape_change["source_selections"][0]["source_size"] += 2
    with pytest.raises(ValueError, match="stale boundary subject"):
        cb.Boundaries(
            path,
            original,
            expected_revision=cap["revision"],
            expected_subject=cb.subject(dc.seal(shape_change)),
        )
    changed = copy.deepcopy(after)
    changed["policy"]["custom_structs"][0]["size"] = 10
    changed = dc.seal(changed)
    with pytest.raises(ValueError, match="stale boundary subject"):
        cb.Boundaries(
            path,
            original,
            expected_revision=cap["revision"],
            expected_subject=cb.subject(changed),
        )


@pytest.mark.parametrize(
    "boundary", ["stack_input", "platform_input", "generated_result", "invalid_result"]
)
def test_unimported_interfaces_refuse_instead_of_dropping_them(captured, boundary):
    _, _, definitions, _, _ = captured
    summary = copy.deepcopy(definitions["summaries"][0])
    if boundary in ("stack_input", "platform_input"):
        summary["inputs"] = [
            {
                "location": {
                    "kind": "stack" if boundary == "stack_input" else "register",
                    "register": "A0",
                    "width": 4,
                },
                "seed_kind": 3,
                "struct_name": "",
                "platform_input_identity": "opaque"
                if boundary == "platform_input"
                else None,
            }
        ]
    elif boundary == "generated_result":
        summary["results"] = [
            {
                "kind": "layout_base",
                "location": {"kind": "register", "register": "A0", "width": 4},
            }
        ]
    else:
        summary["result_contract_invalid"] = 1
    with pytest.raises(ValueError, match="requires wider|require wider|invalid result"):
        cb._effect_policy(summary)
