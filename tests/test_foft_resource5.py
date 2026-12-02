"""Distinct stored bank, conservative initial PCM ownership and inert run plan."""

import json
import struct
from contextlib import contextmanager
from pathlib import Path

import pytest

from amiga_reversing.tools.copperline_session import compile_scenario
from amiga_reversing.tools.original_media_prefix import validate_prefix_target
from tests.disk_set_fixture_helpers import member_metadata
from tools.foft_disk import resource_plan
from tools.import_foft_music_resource5 import BANK, instrument_spans

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "targets/amiga_raw_foft"


@contextmanager
def effective_metadata_file(_):
    yield member_metadata("music-5")


def load_target_metadata(_):
    from amiga_reversing.disasm.target_metadata import TargetMetadata

    return TargetMetadata.from_dict(json.loads(member_metadata("music-5").read_bytes()))


PLAN = ROOT / "docs/validation/plans/foft-natural-music-resource5.json"


def synthetic_bank():
    data = bytearray(BANK + 512)
    struct.pack_into(">8I", data, BANK, *([32] * 8))
    struct.pack_into(">2I2H", data, BANK + 32, 64, 264, 100, 50)
    return data


def test_initial_header_aliases_share_owned_pcm_and_lengths_are_words():
    records, spans = instrument_spans(synthetic_bank())
    assert len(records) == 8 and len({r["offset"] for r in records}) == 1
    assert [(s["start"], s["length"]) for s in spans] == [
        (BANK + 64, 200),
        (BANK + 264, 100),
    ]
    assert all(s["indices"] == list(range(8)) for s in spans)


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        (lambda b: b.clear(), "truncated"),
        (lambda b: struct.pack_into(">I", b, BANK, 31), "header"),
        (lambda b: struct.pack_into(">I", b, BANK + 32, 40), "overlaps a header"),
        (lambda b: struct.pack_into(">I", b, BANK + 32, 500), "outside bank"),
        (lambda b: struct.pack_into(">I", b, BANK + 36, 164), "overlapping PCM"),
    ],
)
def test_pcm_probe_refuses_bad_bounds_or_ambiguous_ownership(mutation, reason):
    data = synthetic_bank()
    mutation(data)
    with pytest.raises(ValueError, match=reason):
        instrument_spans(data)


def test_zero_length_repeat_is_not_promoted_to_a_reference_or_asset():
    data = synthetic_bank()
    struct.pack_into(">I", data, BANK + 36, 0xFFFFFFFF)
    struct.pack_into(">H", data, BANK + 42, 0)
    _, spans = instrument_spans(data)
    assert len(spans) == 1 and spans[0]["kind"] == "Sample"


def test_reviewed_resource_plan_keeps_distinct_identities_at_the_same_address():
    nine, _ = resource_plan(9)
    five, recipes = resource_plan(5)
    a = next(a for a in nine["actions"] if a["resource"]["id"] == "music-resource-9")
    b = next(a for a in five["actions"] if a["resource"]["id"] == "music-resource-5")
    assert a["resource"]["destination"] == b["resource"]["destination"] == 0x58000
    assert (
        a["sha256"] != b["sha256"]
        and a["resource"]["analysis_target"] != b["resource"]["analysis_target"]
    )
    assert len(recipes) == 2
    assert len(b["spans"]) == 5 and sum(s["length"] for s in b["spans"]) == 29578
    assert [(s["track"], s["side"]) for s in b["spans"]] == [
        (66, 1),
        (66, 0),
        (67, 1),
        (67, 0),
        (68, 1),
    ]
    with pytest.raises(ValueError, match="unsupported reviewed"):
        resource_plan(4)


def test_resource5_has_its_own_voice_type_and_shared_relative_long_aliases():
    with effective_metadata_file(TARGET) as path:
        payload = json.loads(Path(path).read_bytes())
    voice = next(s for s in payload["custom_structs"] if s["name"] == "Bank5Voice")
    assert voice["size"] == 40
    assert {f["name"]: f["offset"] for f in voice["fields"]}["update_callback"] == 32
    link = next(f for f in voice["fields"] if f["offset"] == 36)
    assert (
        link["value_kind"],
        link["pointer_struct"],
        link["pointer_address_domain"],
    ) == ("struct_pointer", "AudioInstrument", "runtime_only")
    assert not any(s["name"] == "Audio2" for s in payload["custom_structs"])
    text = (TARGET / "music-5.s").read_text()
    assert "Bank5Voice_update_callback" in text
    assert "dc.l bank5Instruments-bank5InstrumentOffsets" in text
    assert "dc.l bank5Repeat2_7-bank5InstrumentOffsets" in text
    assert len(load_target_metadata(TARGET).seeded_code_entrypoints) >= 3


def test_review_plan_is_inert_and_qualified_prefix_remains_owner_scoped(tmp_path):
    plan = json.loads(PLAN.read_bytes())
    assert (
        plan["execution_enabled"] is False
        and "phases" not in plan
        and "identifier" not in plan
    )
    with pytest.raises(ValueError, match="disabled"):
        compile_scenario("amiga_raw_foft", PLAN, tmp_path / "not-created.json")
    assert not (tmp_path / "not-created.json").exists()
    validate_prefix_target("foft", "amiga_raw_foft")
    with pytest.raises(ValueError, match="Original-media"):
        validate_prefix_target("foft", "amiga_raw_foft_music_resource5")
    import hashlib

    evidence = plan["source_build_evidence"]
    report_path = ROOT / evidence["path"]
    assert hashlib.sha256(report_path.read_bytes()).hexdigest() == evidence["sha256"]
    report = json.loads(report_path.read_bytes())
    assert evidence["owner_revision"] == report["revision"]
    assert evidence["verification"]["exact"]
    assert evidence["direct_placements"] == 4
    assert evidence["embedded_placements"] == 1
    for key, member in [
        ("program", "main"),
        ("resource", "music-5"),
        ("boot_loader", "boot"),
    ]:
        item = plan["inputs"][key]
        assert (item["target"], item["member_id"]) == ("amiga_raw_foft", member)
        assert item["owner_revision"] == evidence["owner_revision"]
        assert item["package_sha256"] == evidence["source_package_sha256"]
    for path, digest in plan["inputs"]["recipes"].items():
        assert hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest
    assert len(plan["inputs"]["recipes"]) == 1
    assert plan["mount_provenance_contract"]["same_hash_is_not_role_evidence"]
    assert plan["mount_provenance_contract"]["per_run_independent_record"]
    anchors = [
        plan["normal_input_steps"][1]["release_at"],
        plan["installed_bytes_contract"]["anchor"],
        plan["playback_contract"]["after"],
        plan["playback_contract"]["audio_stem"]["marker"],
    ]
    for anchor in anchors:
        assert anchor["member_id"] == "main"
        assert anchor["canonical_revision"] == evidence["owner_revision"]
    assert plan["installed_bytes_contract"]["read_count"] == 8


def test_track_prefixes_do_not_own_stride_gaps_or_the_adjacent_instrument_map():
    with effective_metadata_file(TARGET) as path:
        payload = json.loads(Path(path).read_bytes())
    definition = next(
        s for s in payload["custom_structs"] if s["name"] == "Bank5PatternTrackPrefix"
    )
    assert definition["size"] == 71
    assert (
        next(f for f in definition["fields"] if f["offset"] == 14)["value_kind"]
        == "scalar"
    )
    assert max(f["offset"] + f["size"] for f in definition["fields"]) == 71
    roots = [0xEF6, 0xF3E, 0xF86, 0xFCE]
    layouts = [
        r
        for r in payload["data_block_layouts"]
        if r["layout_id"].startswith("foft-bank5-track-prefix-")
    ]
    assert [(r["source_start"], r["source_end"]) for r in layouts] == [
        (r, r + 71) for r in roots
    ]
    assert roots[-1] + 71 == 0x1015 < roots[-1] + 72
    assert not any(
        r["addr"] in roots and r.get("end") == r["addr"] + 72
        for r in payload["seeded_entities"]
    )
    assert (
        len(
            [
                r
                for r in payload["suppressed_seeded_items"]
                if r["kind"] == "seeded_entity" and r["addr"] in roots
            ]
        )
        == 4
    )


def test_complete_voice_array_resolves_siblings_without_borrowing_track_gaps():
    with effective_metadata_file(TARGET) as path:
        payload = json.loads(Path(path).read_bytes())
    layout = next(
        r
        for r in payload["data_block_layouts"]
        if r["layout_id"] == "foft-bank5-voices"
    )
    assert (layout["source_start"], layout["source_end"]) == (0x1F8, 0x298)
    voice = next(s for s in payload["custom_structs"] if s["name"] == "Bank5Voice")
    occupied = [
        i for f in voice["fields"] for i in range(f["offset"], f["offset"] + f["size"])
    ]
    assert sorted(occupied) == list(range(40))
    (element,) = layout["elements"]
    assert (element["array_count"], element["array_stride"], element["width"]) == (
        4,
        40,
        160,
    )
    text = (TARGET / "music-5.s").read_text()
    for sibling in range(1, 4):
        multiplier = "" if sibling == 1 else f"{sibling}*"
        assert f"Bank5Voice_playback_phase+{multiplier}Bank5Voice_SIZEOF(a0)" in text
    # These separated partial records still have no packed-array declaration.
    assert (
        len(
            [
                r
                for r in payload["data_block_layouts"]
                if r["layout_id"].startswith("foft-bank5-track-prefix-")
            ]
        )
        == 4
    )
