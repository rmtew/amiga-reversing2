import importlib.util, json, runpy
from pathlib import Path
import pytest
from amiga_reversing.disasm import reconstruction_report as r


def test_partial_tiles_conserve_and_overlaps_do_not_double_count():
    ranges = r.partition(
        2051,
        dict(
            recognized=[(0, 2000), (0, 2000)],
            structure=[(100, 800)],
            assets=[(700, 1400), (900, 1100)],
        ),
    )
    tiles = r.tiles(2051, ranges)
    assert [len(tiles), tiles[-1]["end"] - tiles[-1]["start"]] == [3, 3]
    assert sum(sum(t["bytes"].values()) for t in tiles) == 2051
    assert sum(t["bytes"]["assets"] for t in tiles) == 700
    assert sum(t["bytes"]["structure"] for t in tiles) == 600
    assert sum(t["bytes"]["unclassified"] for t in tiles) == 51


def test_alias_inventory_views_not_double_counted():
    members = [
        dict(id="main", owner="main", owner_offset=0, size=100),
        dict(id="music9", owner="main", owner_offset=20, size=30),
        dict(id="boot", owner="boot", owner_offset=0, size=10),
    ]
    assert r.alias_inventory(members) == 110
    members[1]["owner_offset"] = 90
    with pytest.raises(ValueError, match="outside"):
        r.alias_inventory(members)


def test_comparability_requires_all_inputs_and_metric_identity():
    a = {
        k: "same"
        for k in [
            "payload_sha256",
            "backend_sha256",
            "scorecard_implementation_sha256",
            "inventory_implementation_sha256",
            "map_policy",
            "analysis_implementation_sha256",
        ]
    }
    assert r.comparable(a, a)["comparable"]
    for key in a:
        b = {**a, key: "changed"}
        assert not r.comparable(a, b)["comparable"]
        b = {k: v for k, v in a.items() if k != key}
        assert not r.comparable(a, b)["comparable"]


def test_existing_scorecard_and_structure_scope():
    fixture = runpy.run_path("tests/test_progress_scorecard.py")
    a, options = fixture["inputs"]()
    options["metadata"]["data_block_layouts"] = [
        dict(
            source_start=0,
            source_end=24,
            elements=[
                dict(offset=0, width=4, type_binding=dict(binding_kind="custom_struct"))
            ],
        )
    ]
    report = r.member_report(
        a, options["metadata"], options["package"], options["identity"]
    )
    assert report["metrics"]["payload.unclassified_bytes"]["value"] == 8
    assert (
        report["totals"]["structure"] == 0
    )  # metadata cannot turn accepted code into record data
    assert sum(report["totals"].values()) == 24
    assert "<svg" in r.heatmap("fixture", report)


def test_output_relative_links_markers_and_private_fact_filter(tmp_path):
    fixture = runpy.run_path("tests/test_progress_scorecard.py")
    a, options = fixture["inputs"]()
    report = r.member_report(
        a, options["metadata"], options["package"], options["identity"]
    )
    summary = dict(
        members=[dict(id="main", owner="main", owner_offset=0, size=24)],
        unique_owner_bytes=24,
        decoded=dict(main=report),
        assets=[],
        analysis_commit="a" * 40,
        revision="revision",
        verification_receipt="receipt",
        analysis_receipt_url="https://example.test/receipt",
        history_note="No comparable previous point.",
    )
    r.write_report(tmp_path, summary)
    text = (tmp_path / "README.md").read_text()
    assert (
        "(reports/main.svg)" in text
        and "(reports/ranges.md#main-tile-00000000)" in text
    )
    assert "### main tile 00000000" in (tmp_path / "reports/ranges.md").read_text()
    svg = (tmp_path / "reports/main.svg").read_text()
    assert "<path" in svg and "prefers-color-scheme:dark" in svg
    assert "no comparison line" in (tmp_path / "reports/history.svg").read_text()
    assert json.loads((tmp_path / "reports/summary.json").read_text()) == summary
    assert "/workspace/" not in text
    assert not text.endswith("\n\n")
    assert not (tmp_path / "reports/ranges.md").read_text().endswith("\n\n")


def test_read_bound_rejects_changed_or_escaping_snapshot(tmp_path):
    from amiga_reversing.tools.reconstruction_report import read_bound

    payload = b"{}"
    (tmp_path / "one.json").write_bytes(payload)
    record = dict(path="one.json", size=2, sha256=r.sha(payload))
    assert read_bound(tmp_path, record) == {}
    (tmp_path / "one.json").write_bytes(b"[]")
    with pytest.raises(ValueError, match="identity"):
        read_bound(tmp_path, record)
    with pytest.raises(ValueError, match="within"):
        read_bound(tmp_path, {**record, "path": "../other"})


def test_history_never_connects_noncomparable_points():
    def point(commit, comparison=None):
        return dict(
            analysis_commit=commit * 40,
            metrics={"payload.unclassified_bytes": 12},
            comparison=comparison or {},
        )

    assert "Single qualified point" in r.history_svg([point("a")])
    assert "<path" not in r.history_svg(
        [point("a"), point("b", dict(comparable=False, reasons=["changed backend"]))]
    )
    assert "<path" in r.history_svg([point("a"), point("b", dict(comparable=True))])


def test_alias_inventory_rejects_duplicate_canonical_identity():
    row = dict(id="main", owner="main", owner_offset=0, size=16)
    with pytest.raises(ValueError, match="duplicate"):
        r.alias_inventory([row, row])
    with pytest.raises(ValueError, match="zero"):
        r.alias_inventory([{**row, "owner_offset": 1}])
