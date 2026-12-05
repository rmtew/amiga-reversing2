import hashlib

import pytest

from amiga_reversing.disasm.reconstruction_index import (
    build_index,
    normalized_export,
    symbol_offset,
)


def fixture():
    source = b"Code:\n\trts\n"
    analysis = {
        "sections": [
            {
                "section_index": 0,
                "section_size": 64,
                "symbol_origins": [],
                "runtime_views": [
                    {
                        "materialized": True,
                        "materialization_reason_name": "full_source_policy_load_view",
                        "runtime_address": 0x800,
                        "storage_offset": 0,
                        "size": 64,
                    }
                ],
                "blocks": [{"start_offset": 0, "end_offset": 4}],
                "range_ownerships": [
                    {"start_offset": a, "end_offset": b, "status_name": "accepted"}
                    for a, b in [(0, 4), (16, 32)]
                ],
            }
        ]
    }
    metadata = {
        "absolute_code_labels": [{"name": "Code", "addr": 0x800}],
        "data_block_layouts": [
            {
                "name": "Matrix",
                "hunk": 0,
                "source_start": 16,
                "source_end": 32,
                "elements": [{"type_binding": {"binding_kind": "custom_struct"}}],
            }
        ],
    }
    package = {
        "manifest": {
            "files": [
                {
                    "kind": "asset",
                    "source_offset": 48,
                    "size": 16,
                    "name": "Image",
                    "source_row_id": 8,
                    "source_row_count": 3,
                }
            ]
        }
    }
    summary = {
        "revision": "facts",
        "analysis_commit": "a" * 40,
        "verification_receipt": "proof",
        "decoded": {"main": {"size": 64}},
        "unique_owner_bytes": 64,
        "members": [
            {"id": "main", "owner": "main", "owner_offset": 0, "size": 64},
            {"id": "child", "owner": "main", "owner_offset": 32, "size": 16},
        ],
    }
    binding = {
        "file": "main.s",
        "commit": "b" * 40,
        "sha256": hashlib.sha256(source).hexdigest(),
    }
    item = {"member": "main", "kind": "layout", "name": "Matrix"}
    code = {
        "member": "main",
        "kind": "entry_block",
        "name": "Code",
        "line_anchor": {
            "line": 1,
            "listing_sha256": binding["sha256"],
            "provenance": "independently_verified_published_label",
        },
    }
    curation = {
        "schema": "reconstruction-curation/v1",
        "groups": [
            {
                "id": g,
                "name": g,
                "description": "partial",
                "evidence": ["public-note"],
                "gaps": ["unknown lifetime"],
                "items": items,
            }
            for g, items in [("map", [code, item]), ("shared", [item])]
        ],
    }
    return [
        summary,
        {"main": (analysis, metadata, package)},
        curation,
        {"main": binding},
        {"main": source},
    ]


def test_index_keeps_shared_alias_unassigned_and_exact_label_distinct():
    result = build_index(*fixture())
    assert result["unique_owner_bytes"] == 64 and result["assigned_unique_bytes"] == 20
    shared = next(e for e in result["entries"] if e["name"] == "Matrix")
    assert shared["groups"] == ["map", "shared"]
    assert shared["line_mapping"]["locations"] == []
    asset = next(e for e in result["entries"] if e["kind"] == "asset")
    assert (
        asset["groups"] == []
        and asset["line_mapping"]["status"] == "incbin_row_not_line"
    )
    code = next(e for e in result["entries"] if e["kind"] == "entry_block")
    loc = code["line_mapping"]["locations"][0]
    assert loc["line_start"] == 1 and loc["line_end_exclusive"] == 2
    assert loc["source_start"] == loc["source_end"] == 0
    assert code["end"] == 4 and "not a whole-routine" in code["scope"]
    assert result["aliases"][0]["id"] == "child"


@pytest.mark.parametrize("mutation", ["hash", "line", "unknown", "extent", "ambiguous"])
def test_index_rejects_stale_ambiguous_or_unaccepted_claims(mutation):
    args = fixture()
    if mutation == "hash":
        args[4]["main"] = (
            b"Code:\n\tbra\n"  # Same byte count; wrong source is still wrong.
        )
    elif mutation == "line":
        args[2]["groups"][0]["items"][0]["line_anchor"]["line"] = 2
    elif mutation == "unknown":
        args[1]["main"][0]["sections"][0]["range_ownerships"] = []
    elif mutation == "extent":
        args[1]["main"][1]["data_block_layouts"][0]["source_end"] = 65
    else:
        args[1]["main"][0]["sections"][0]["symbol_origins"] = [
            {"symbol_name": "Code", "offset": 8}
        ]
    with pytest.raises(ValueError, match="listing|anchor|unclassified|owner|ambiguous"):
        build_index(*args)


def test_sdk_only_transform_does_not_parse_addresses_or_accept_other_edits():
    source = (
        b' INCLUDE "hardware/custom.i"\n INCLUDE "graphics/display.i"\nCode:\n\trts\n'
    )
    expected = b' INCLUDE "platform/amiga-export-symbols.i"\nCode:\n\trts\n'
    assert normalized_export(source) == expected
    with pytest.raises(ValueError, match="transform"):
        normalized_export(b' INCLUDE "private.i"\n')


def test_symbol_mapping_needs_one_materialized_native_policy_view():
    args = fixture()
    analysis, metadata, _ = args[1]["main"]
    assert symbol_offset("Code", analysis, metadata) == 0
    analysis["sections"][0]["runtime_views"][0]["materialized"] = False
    with pytest.raises(ValueError, match="unmapped"):
        symbol_offset("Code", analysis, metadata)


def test_checked_window_has_exact_numbers_hash_and_bounded_text():
    import json

    from amiga_reversing.disasm.reconstruction_index import source_windows

    args = fixture()
    index = build_index(*args)
    windows = source_windows(index, args[4])
    assert len(windows) == 1
    data = next(iter(windows.values()))
    window = json.loads(data)
    assert window["line_start"] == 1 and window["line_end_exclusive"] == 3
    assert window["lines"] == ["Code:", "\trts"]
    entry = next(e for e in index["entries"] if e["name"] == "Code")
    excerpt = entry["line_mapping"]["locations"][0]["excerpt"]
    assert excerpt["sha256"] == hashlib.sha256(data).hexdigest()
    assert window["listing_sha256"] == index["listings"]["main"]["sha256"]
    assert len(window["lines"]) <= 61
    with pytest.raises(ValueError, match="pinned listing"):
        source_windows(index, {"main": b"Code:\n\tbra\n"})


def test_source_index_does_not_accept_member_scope_as_disk_proof(tmp_path):
    import json

    from amiga_reversing.tools.reconstruction_source_index import export_index

    data = json.dumps({"kind": "disk_set_member_verification"}).encode()
    (tmp_path / "verification.json").write_bytes(data)
    bundle = {
        "schema": "retained-reconstruction-evidence/v1",
        "target_id": "amiga_raw_foft",
        "accepted": True,
        "verification_result": {
            "path": "verification.json",
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
    }
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle))
    with pytest.raises(ValueError, match="full media"):
        export_index(
            path,
            tmp_path,
            tmp_path,
            "a" * 40,
            tmp_path / "curation.json",
            tmp_path / "out.json",
        )


def test_alias_cannot_escape_its_owner_or_inflate_global_bytes():
    args = fixture()
    args[0]["members"][1]["owner_offset"] = 63
    with pytest.raises(ValueError, match="outside"):
        build_index(*args)
