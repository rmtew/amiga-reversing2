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
    assert "| Generic labels |" in text
    assert "Generic nonlocal labels" not in text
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


def _history_point(c, unknown=12, *, comparable=True, date=None, layout=10):
    return dict(
        analysis_commit=c * 40,
        publication_date=date,
        metrics={"payload.unclassified_bytes": unknown},
        comparison={"comparable": comparable},
        export_partition=None
        if layout is None
        else dict(
            owner_bytes=100,
            unclassified=unknown,
            recognized=100 - unknown - 20 - layout,
            structure=layout,
            assets=20,
        ),
        evidence=dict(
            owner_bytes=100,
            unclassified_bytes=unknown,
            classified_bytes=100 - unknown,
            intentional_asset_bytes=20,
            supported_record_layout_bytes=layout,
        ),
    )


def test_history_never_connects_noncomparable_points():
    assert "Single qualified point" in r.history_svg([_history_point("a")])
    assert "<path" not in r.history_svg(
        [_history_point("a"), _history_point("b", comparable=False)]
    )
    assert "<polygon" not in r.history_svg(
        [_history_point("a"), _history_point("b", comparable=False)]
    )
    assert "<path" in r.history_svg([_history_point("a"), _history_point("b")])
    assert "<circle" not in r.history_svg([_history_point("a"), _history_point("b")])


def test_alias_inventory_rejects_duplicate_canonical_identity():
    row = dict(id="main", owner="main", owner_offset=0, size=16)
    with pytest.raises(ValueError, match="duplicate"):
        r.alias_inventory([row, row])
    with pytest.raises(ValueError, match="zero"):
        r.alias_inventory([{**row, "owner_offset": 1}])


def test_history_scales_unequal_values_and_keeps_identity_break():
    from xml.etree import ElementTree as ET

    text = r.history_svg(
        [
            _history_point("a", 10),
            _history_point("b", 30),
            _history_point("c", 20, comparable=False),
        ]
    )
    svg = ET.fromstring(text)
    paths = svg.findall("{http://www.w3.org/2000/svg}path")
    classified = [p for p in paths if p.attrib["data-series"] == "classified"]
    assert len(classified) == 1
    assert classified[0].attrib["d"] == "M72.00,73.00L556.00,123.00"
    assert all(p.attrib["data-to"] != "2" for p in paths)
    assert "Fixed owner denominator: 100 bytes" in text and "100%" in text
    assert "unnamed gaps" in text and "field-level semantic coverage" in text


def test_heatmap_has_visible_swatches_and_tiny_gap_key():
    fixture = runpy.run_path("tests/test_progress_scorecard.py")
    analysis, options = fixture["inputs"]()
    report = r.member_report(
        analysis, options["metadata"], options["package"], options["identity"]
    )
    svg = r.heatmap("fixture", report)
    for category in r.CATEGORIES:
        assert r.COLORS[category] in svg
        assert r.LABELS[category] in svg
    assert "Corner marker: any unclassified bytes, including tiny gaps" in svg
    assert "A corner triangle marks any unclassified bytes" in svg


def test_history_distinguishes_record_progress_from_unchanged_classification():
    from xml.etree import ElementTree as ET

    fixture = runpy.run_path("tests/test_progress_scorecard.py")
    analysis, options = fixture["inputs"]()
    options["package"]["manifest"]["files"] = options["package"]["manifest"]["files"][
        :1
    ]
    before = r.member_report(
        analysis, options["metadata"], options["package"], options["identity"]
    )
    options["metadata"]["data_block_layouts"] = [
        dict(
            source_start=18,
            source_end=22,
            elements=[
                dict(offset=0, width=4, type_binding=dict(binding_kind="custom_struct"))
            ],
        )
    ]
    after = r.member_report(
        analysis, options["metadata"], options["package"], options["identity"]
    )
    a, b = r.history_evidence(before), r.history_evidence(after)
    assert a["unclassified_bytes"] == b["unclassified_bytes"] == 8
    assert a["classified_bytes"] == b["classified_bytes"] == 16
    assert (a["supported_record_layout_bytes"], b["supported_record_layout_bytes"]) == (
        0,
        4,
    )
    assert a["intentional_asset_bytes"] == b["intentional_asset_bytes"] == 4
    assert (
        a["explicitly_reviewed_source_bytes"]
        is b["explicitly_reviewed_source_bytes"]
        is None
    )
    points = [
        dict(
            analysis_commit=c * 40,
            evidence=e,
            export_partition={"owner_bytes": 24, **partition},
            metrics={"payload.unclassified_bytes": 8},
            comparison=dict(comparable=True),
        )
        for c, e, partition in [("a", a, before["totals"]), ("b", b, after["totals"])]
    ]
    svg = ET.fromstring(r.history_svg(points))
    paths = svg.findall("{http://www.w3.org/2000/svg}path")
    layout = next(p for p in paths if p.attrib["data-series"] == "layout")
    classified = next(p for p in paths if p.attrib["data-series"] == "classified")
    assert layout.attrib["d"] == "M72.00,298.00L1040.00,256.33"
    assert classified.attrib["d"] == "M72.00,131.33L1040.00,131.33"
    assert "reviewed source bytes are unavailable" in r.history_svg(points)


def test_history_uses_recorded_date_distances_and_does_not_bridge_missing_series():
    from xml.etree import ElementTree as ET

    points = [
        _history_point(c, date=d, layout=v)
        for c, d, v in [
            ("a", "2026-12-01", 0),
            ("b", "2026-12-02", None),
            ("c", "2026-12-05", 4),
        ]
    ]
    text = r.history_svg(points)
    svg = ET.fromstring(text)
    paths = svg.findall("{http://www.w3.org/2000/svg}path")
    assert not paths  # Missing exact partition is unavailable for every series.
    assert not any(p.attrib["data-series"] == "layout" for p in paths)
    assert not any(
        p.attrib["data-band"] == "layout"
        for p in svg.findall("{http://www.w3.org/2000/svg}polygon")
    )


def test_history_spaces_same_day_utc_exports_and_leaves_pending_unplaced():
    from xml.etree import ElementTree as ET

    points = [
        {**_history_point(c, v, comparable=i != 2), "export_commit_time_utc": t}
        for i, (c, t, v) in enumerate(
            [
                ("a", "2026-12-05T08:00:00Z", 30),
                ("b", "2026-12-05T08:01:00Z", 20),
                ("c", "2026-12-05T08:04:00Z", 10),
                ("d", None, 5),
            ]
        )
    ]
    text = r.history_svg(points)
    svg = ET.fromstring(text)
    classified = [
        p
        for p in svg.findall("{http://www.w3.org/2000/svg}path")
        if p.attrib["data-series"] == "classified"
    ]
    assert (
        len(classified) == 1
        and classified[0].attrib["d"] == "M72.00,123.00L314.00,98.00"
    )
    assert (
        "elapsed UTC export commit time" in text and "1 export time(s) pending" in text
    )
    assert "Single qualified point" not in r.history_svg([points[-1]])
    for bad in ["2026-12-05T08:00:00", "2026-12-05T08:00:00+01:00"]:
        with pytest.raises(ValueError, match="UTC"):
            r.history_svg([{**points[0], "export_commit_time_utc": bad}])


def test_export_history_joins_exact_revision_payload_and_metric_identity(tmp_path):
    import copy, subprocess
    from amiga_reversing.tools.reconstruction_report import bind_export_history

    repo = tmp_path / "exports"
    repo.mkdir()

    def git(*args, env=None):
        return subprocess.check_output(
            ["git", "-C", str(repo), *args], text=True, env=env
        ).strip()

    git("init")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    path = repo / "foft-sps0613/reports/summary.json"
    path.parent.mkdir(parents=True)
    old = dict(
        schema="reconstruction-publication-map/v1",
        revision="a" * 64,
        source_package_sha256="b" * 64,
        decoded={
            "main": {
                "identity": {
                    "payload_sha256": "c" * 64,
                    "source_version": "a" * 64,
                    "metric": "v1",
                }
            }
        },
    )
    old["decoded"]["main"].update(
        size=100, totals=dict(unclassified=12, recognized=58, structure=10, assets=20)
    )
    path.write_text(json.dumps(old))
    git("add", ".")
    git("commit", "-m", "Fixture export")
    commit = git("rev-parse", "HEAD")
    point = dict(
        revision=old["revision"],
        identity=old["decoded"]["main"]["identity"],
        comparison={"comparable": False},
    )
    summary = {
        "history": [
            copy.deepcopy(point),
            {**copy.deepcopy(point), "revision": "d" * 64},
            {
                **copy.deepcopy(point),
                "identity": {"payload_sha256": "e" * 64, "metric": "v1"},
            },
            {
                **copy.deepcopy(point),
                "identity": {"payload_sha256": "c" * 64, "metric": "v2"},
            },
        ]
    }
    before = copy.deepcopy(summary)
    bind_export_history(summary, repo)
    assert summary["history"][0]["export_commit"] == commit
    assert summary["history"][0]["export_commit_time_utc"].endswith("Z")
    assert summary["history"][0]["export_source_package_sha256"] == "b" * 64
    assert summary["history"][0]["export_partition"] == dict(
        owner_bytes=100, unclassified=12, recognized=58, structure=10, assets=20
    )
    assert all(p["export_commit_time_utc"] is None for p in summary["history"][1:])
    for a, b in zip(before["history"], summary["history"]):
        assert a == {k: v for k, v in b.items() if not k.startswith("export_")}
    # A dirty report is not a committed publication and cannot move its timestamp.
    path.write_text("{}")
    bind_export_history(summary, repo)
    assert summary["history"][0]["export_commit"] == commit

    legacy = copy.deepcopy(old)
    legacy["revision"] = "f" * 64
    legacy["decoded"]["main"]["identity"]["source_version"] = "f" * 64
    legacy["decoded"]["main"].pop("totals")
    legacy["decoded"]["main"].pop("size")
    path.write_text(json.dumps(legacy))
    git("add", ".")
    git("commit", "-m", "Legacy export")
    unavailable = {
        "history": [
            dict(
                revision=legacy["revision"],
                identity=legacy["decoded"]["main"]["identity"],
            )
        ]
    }
    bind_export_history(unavailable, repo)
    assert unavailable["history"][0]["export_commit"] is not None
    assert unavailable["history"][0]["export_partition"] is None


def test_history_refuses_overlapping_or_wrong_owner_bands():
    import copy

    for key, value in [("unclassified", -1), ("assets", 99), ("structure", 90)]:
        point = copy.deepcopy(_history_point("a"))
        point["export_partition"][key] = value
        with pytest.raises(ValueError, match="conserve"):
            r.history_svg([point])
    before = _history_point("a")
    after = _history_point("b")
    after["export_partition"]["owner_bytes"] = 200
    after["export_partition"]["recognized"] += 100
    assert "<path" not in r.history_svg([before, after])
    assert "unavailable" in r.history_svg(
        [dict(analysis_commit="a" * 40, metrics={"payload.unclassified_bytes": 12})]
    )


def test_history_bands_share_cumulative_boundaries_and_conserve_owner():
    from xml.etree import ElementTree as ET

    text = r.history_svg([_history_point("a"), _history_point("b", 10)])
    svg = ET.fromstring(text)
    polygons = svg.findall("{http://www.w3.org/2000/svg}polygon")
    assert [p.attrib["data-band"] for p in polygons] == [
        "layout",
        "other-recognized",
        "assets",
        "unknown",
    ]
    ranges = []
    for p in polygons:
        coords = [tuple(map(float, v.split(","))) for v in p.attrib["points"].split()]
        ranges.append((coords[0][1], coords[3][1]))
    assert ranges[0][0] == 298 and ranges[-1][1] == 48
    assert all(a[1] == b[0] for a, b in zip(ranges, ranges[1:]))
    assert all("fill-opacity" in p.attrib for p in polygons) and "<circle" not in text


def test_history_uses_exact_partition_not_estimates_from_raw_evidence():
    from xml.etree import ElementTree as ET

    points = [_history_point("a", 12, layout=20), _history_point("b", 12, layout=30)]
    points[0]["evidence"]["classified_bytes"] = 999  # Not the chart's authority.
    svg = ET.fromstring(r.history_svg(points))
    layout = next(
        p
        for p in svg.findall("{http://www.w3.org/2000/svg}path")
        if p.attrib["data-series"] == "layout"
    )
    assert layout.attrib["d"] == "M72.00,248.00L1040.00,223.00"
    del points[0]["export_partition"]
    assert "<path" not in r.history_svg(points)


def test_exact_asset_band_stays_constant_when_classification_changes():
    from xml.etree import ElementTree as ET

    svg = ET.fromstring(
        r.history_svg(
            [_history_point("a", 20, layout=10), _history_point("b", 10, layout=20)]
        )
    )
    band = next(
        p
        for p in svg.findall("{http://www.w3.org/2000/svg}polygon")
        if p.attrib["data-band"] == "assets"
    )
    pts = [tuple(map(float, v.split(","))) for v in band.attrib["points"].split()]
    assert pts[0][1] - pts[3][1] == pts[1][1] - pts[2][1] == 50
