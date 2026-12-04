"""Static reconstruction maps over retained native facts; no analysis or assembly."""

from html import escape
import hashlib
import json
from pathlib import Path

from amiga_reversing.disasm.progress_scorecard import build_scorecard, intervals

CATEGORIES = ("unclassified", "recognized", "structure", "assets")
COLORS = {
    "unclassified": "#969ca8",
    "recognized": "#547fbd",
    "structure": "#14866f",
    "assets": "#b46b16",
}
LABELS = {
    "unclassified": "Unclassified by accepted ownership",
    "recognized": "Recognized; semantic completeness unmeasured",
    "structure": "Supported typed record layout",
    "assets": "Intentional packaged asset",
}
POLICY = "native-record-layout-map-v1"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def partition(size, domains):
    """Clip, union and prioritize assets > record layout > accepted ownership."""
    if type(size) is not int or size <= 0:
        raise ValueError("positive stored member size required")
    normalized = {
        k: intervals(domains.get(k, []), size)
        for k in CATEGORIES
        if k != "unclassified"
    }
    points = sorted(
        {0, size, *[p for rows in normalized.values() for r in rows for p in r]}
    )
    out = []
    for a, b in zip(points, points[1:]):
        category = next(
            (
                k
                for k in ("assets", "structure", "recognized")
                if any(lo <= a and b <= hi for lo, hi in normalized[k])
            ),
            "unclassified",
        )
        if out and out[-1]["category"] == category and out[-1]["end"] == a:
            out[-1]["end"] = b
        else:
            out.append(dict(start=a, end=b, category=category))
    assert sum(x["end"] - x["start"] for x in out) == size
    return out


def tiles(size, ranges, tile_size=1024):
    if type(tile_size) is not int or tile_size <= 0:
        raise ValueError("positive tile size required")
    result = []
    for start in range(0, size, tile_size):
        end = min(size, start + tile_size)
        shares = {k: 0 for k in CATEGORIES}
        for row in ranges:
            shares[row["category"]] += max(
                0, min(end, row["end"]) - max(start, row["start"])
            )
        if sum(shares.values()) != end - start:
            raise ValueError("tile coverage does not conserve bytes")
        result.append(dict(start=start, end=end, bytes=shares))
    return result


def alias_inventory(members):
    by_id = {m["id"]: m for m in members}
    if len(by_id) != len(members):
        raise ValueError("duplicate member identity")
    total = 0
    for m in members:
        if type(m["size"]) is not int or m["size"] <= 0:
            raise ValueError("positive member size required")
        if m["owner"] == m["id"]:
            if m["owner_offset"] != 0:
                raise ValueError("canonical owner must start at zero")
            total += m["size"]
            continue
        if m["owner"] not in by_id or by_id[m["owner"]]["owner"] != m["owner"]:
            raise ValueError("view must name canonical owner")
        if (
            not 0
            <= m["owner_offset"]
            < m["owner_offset"] + m["size"]
            <= by_id[m["owner"]]["size"]
        ):
            raise ValueError("view outside owner")
    return total


def comparable(a, b):
    keys = (
        "payload_sha256",
        "backend_sha256",
        "scorecard_implementation_sha256",
        "inventory_implementation_sha256",
        "map_policy",
        "analysis_implementation_sha256",
    )
    missing = [k for k in keys if not a.get(k) or not b.get(k)]
    changed = [k for k in keys if a.get(k) != b.get(k) and k not in missing]
    return dict(
        comparable=not missing and not changed,
        reasons=[
            *["missing identity: " + k for k in missing],
            *["changed identity: " + k for k in changed],
        ],
    )


def ownership_overlaps(section):
    groups = {}
    for row in section["range_ownerships"]:
        if row["status_name"] == "accepted":
            groups.setdefault(row["kind_name"], []).append(
                (row["start_offset"], row["end_offset"])
            )
    groups = {k: intervals(v, section["section_size"]) for k, v in groups.items()}
    points = sorted({p for rows in groups.values() for r in rows for p in r})
    result = []
    for a, b in zip(points, points[1:]):
        kinds = sorted(
            k
            for k, rows in groups.items()
            if any(lo <= a and b <= hi for lo, hi in rows)
        )
        if len(kinds) > 1:
            if result and result[-1]["end"] == a and result[-1]["kinds"] == kinds:
                result[-1]["end"] = b
            else:
                result.append(dict(start=a, end=b, kinds=kinds))
    return result


def member_report(analysis, metadata, package, identity):
    section = next(s for s in analysis["sections"] if s["section_index"] == 0)
    size = section["section_size"]
    accepted = [
        (r["start_offset"], r["end_offset"])
        for r in section["range_ownerships"]
        if r["status_name"] == "accepted"
    ]
    record_ranges = []
    for owner in metadata.get("data_block_layouts", []):
        for element in owner.get("elements", []):
            binding = element.get("type_binding") or {}
            if (
                binding.get("binding_kind") == "custom_struct"
                or element.get("kind") == "record_list"
            ):
                a = owner["source_start"] + element["offset"]
                b = a + element["width"]
                if not owner["source_start"] <= a < b <= owner["source_end"] <= size:
                    raise ValueError("record outside member owner")
                record_ranges.append((a, b))
    assets = [
        (r["source_offset"], r["source_offset"] + r["size"])
        for r in package["manifest"]["files"]
        if r["kind"] == "asset" and r.get("source_section_index") == 0
    ]
    # A layout does not admit bytes: intersect authored contracts with native accepted ownership.
    data_accepted = [
        (r["start_offset"], r["end_offset"])
        for r in section["range_ownerships"]
        if r["status_name"] == "accepted" and r["kind_name"] == "structured_data"
    ]
    structures = [
        (max(a, c), min(b, d))
        for a, b in record_ranges
        for c, d in data_accepted
        if max(a, c) < min(b, d)
    ]
    ranges = partition(
        size, dict(recognized=accepted, structure=structures, assets=assets)
    )
    card = build_scorecard(
        analysis,
        identity=identity,
        metadata=metadata,
        package=package,
        detail=("control",),
    )
    metrics = {
        k: v
        for k, v in card["metrics"].items()
        if k
        in (
            "payload.unclassified_bytes",
            "payload.unclassified_intervals",
            "labels.generic",
            "control.accepted_cfg_blocks",
            "control.blocks_without_inbound",
            "control.disconnected_accepted_blocks",
            "assets.incbin_bytes",
            "typed.resolved",
            "typed.unresolved",
        )
    }
    return dict(
        size=size,
        identity=identity,
        map_policy=POLICY,
        ranges=ranges,
        tiles=tiles(size, ranges, 1024),
        totals={
            k: sum(r["end"] - r["start"] for r in ranges if r["category"] == k)
            for k in CATEGORIES
        },
        metrics=metrics,
        no_inbound_starts=card["detail"]["control"]["blocks_without_inbound"],
        ownership_overlaps=ownership_overlaps(section),
        scope_notes=[
            "Recognized code stays in the limited-semantics category regardless of label spelling.",
            "Supported structure means an accepted authored record layout, not complete behavioral understanding.",
            "Map assets include authenticated package ranges; native unclassified metrics retain their original accepted-ownership domain.",
            "No known inbound is not dead or unexecuted; runtime evidence is separate.",
            "Primitive-only versus fully semantically understood code is not exported as a native metric.",
        ],
    )


def heatmap(member, report):
    rows = (len(report["tiles"]) + 31) // 32
    height = 54 + rows * 20
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="720" height="{height}" viewBox="0 0 720 {height}" role="img" aria-labelledby="title desc">',
        f'<title id="title">{escape(member)} source evidence map</title>',
        f'<desc id="desc">Offset-aligned tiles. Stacked byte shares for unclassified, recognized, record layout and assets. Full text ranges are linked from the README.</desc>',
        "<style>text{fill:#20232a;font:11px monospace}.border{stroke:#56606d;stroke-width:.5}@media(prefers-color-scheme:dark){text{fill:#e3e7ed}.border{stroke:#c0c7d0}}</style>",
        f'<text x="4" y="14">{escape(member)}: {report["size"]} stored bytes; {report["tiles"][0]["end"]} bytes/tile (last may be partial)</text>',
    ]
    for i, t in enumerate(report["tiles"]):
        x = 65 + (i % 32) * 20
        y = 34 + (i // 32) * 20
        tooltip = f"{t['start']:08X}..{t['end']:08X}: " + ", ".join(
            k + "=" + str(t["bytes"][k]) for k in CATEGORIES
        )
        out.append(f"<g><title>{escape(tooltip)}</title>")
        pos = float(y)
        for k in CATEGORIES:
            h = 18 * t["bytes"][k] / (t["end"] - t["start"])
            if h:
                out.append(
                    f'<rect x="{x}" y="{pos:.5f}" width="18" height="{h:.5f}" fill="{COLORS[k]}"/>'
                )
                pos += h
        if t["bytes"]["unclassified"]:
            out.append(
                f'<path d="M{x},{y}h4v4z" fill="#21252d" stroke="#ffffff" stroke-width=".6"/>'
            )
        out.append(
            f'<rect class="border" x="{x}" y="{y}" width="18" height="18" fill="none"/></g>'
        )
        if i % 32 == 0:
            out.append(f'<text x="0" y="{y + 12}">{t["start"]:06X}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def write_report(output, summary):
    output = Path(output)
    reports = output / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    if alias_inventory(summary["members"]) != summary["unique_owner_bytes"]:
        raise ValueError("logical owner bytes differ")
    totals = []
    ranges = [
        "# Exact source-byte breakdown",
        "",
        "Ranges are half-open decoded-member source offsets. Embedded views are not added to owner totals.",
        "",
    ]
    for name, r in sorted(summary["decoded"].items()):
        (reports / (name + ".svg")).write_text(heatmap(name, r))
        totals.append(
            f"| {name} | " + " | ".join(str(r["totals"][k]) for k in CATEGORIES) + " |"
        )
        ranges.extend(
            [
                f"## {name}",
                "",
                f"Revision `{r['identity']['source_version']}`; payload SHA-256 `{r['identity']['payload_sha256']}`.",
                "",
                "| Start | End | Bytes | Evidence |",
                "|---:|---:|---:|---|",
            ]
        )
        ranges.extend(
            f"| `${x['start']:X}` | `${x['end']:X}` | {x['end'] - x['start']} | {LABELS[x['category']]} |"
            for x in r["ranges"]
        )
        ranges.extend(
            [
                "",
                "No recorded synchronous inbound (not dead): "
                + ", ".join(f"`${x:X}`" for x in r["no_inbound_starts"])
                + ".",
                "",
            ]
        )
    for name, r in sorted(summary["decoded"].items()):
        for t in r["tiles"]:
            if t["bytes"]["unclassified"]:
                ranges.extend(
                    [
                        f"### {name} tile {t['start']:08X}",
                        "",
                        f"Source `${t['start']:X}..${t['end']:X}`: "
                        + ", ".join(k + "=" + str(t["bytes"][k]) for k in CATEGORIES)
                        + ".",
                        "",
                    ]
                )
    (reports / "ranges.md").write_text("\n".join(ranges).rstrip() + "\n")
    (reports / "summary.json").write_text(
        json.dumps(summary, sort_keys=True, indent=2) + "\n"
    )
    member_rows = [
        "| Member | Stored bytes | Canonical owner / offset | Counting |",
        "|---|---:|---|---|",
    ]
    for m in summary["members"]:
        member_rows.append(
            f"| {m['id']} | {m['size']} | {m['owner']} + `${m['owner_offset']:X}` | "
            + (
                "independent owner"
                if m["id"] == m["owner"]
                else "shared view; excluded from sum"
            )
            + " |"
        )
    disk_rows = []
    for media in summary.get("media", []):
        disk_rows.extend(
            [
                f"Original {media['id']}: {media['size']} encoded bytes, SHA-256 `{media['sha256']}`.",
                "",
            ]
        )
    disk_rows.extend(
        [
            "| Physical placement | Member | Assembly owner | Bytes | Physical spans |",
            "|---|---|---|---:|---:|",
        ]
    )
    for i, placement in enumerate(summary.get("placements", [])):
        disk_rows.append(
            f"| {i + 1} | {placement['member']} | {placement['assembly_owner']} | {placement.get('size', 'unavailable')} | {placement['physical_span_count']} |"
        )
    readme = [
        "# F.O.F.T. SPS 0613 reconstruction map",
        "",
        f"Analysis: [{summary['analysis_commit'][:8]}](https://github.com/rmtew/amiga-reversing2/commit/{summary['analysis_commit']}). Facts revision `{summary['revision']}`.",
        "",
        "This is a static evidence map, not a completion percentage. Byte-identical reconstruction, supported layouts, and runtime witnesses are different claims.",
        "",
        "## Disk, members and assets",
        "",
        *member_rows,
        "",
        *disk_rows,
        "",
        f"Unique decoded owner bytes: **{summary['unique_owner_bytes']}**. The physical IPF is a different encoded domain; no percentage uses that denominator.",
        f"**{len(summary['assets'])} unchanged required INCBIN assets**. Exact paths, hashes, ranges and placements: [summary JSON](reports/summary.json).",
        "",
        "Music-9 is a 50,000-byte view at main source `$57800`; it has no independent build/heatmap and is not counted twice. Only members evidenced by this disk manifest are listed.",
        "",
        "## Offset-aligned maps",
        "",
        "Legend: gray = unclassified; blue = recognized with semantic completeness unmeasured; teal = supported typed record layout; amber = intentional packaged asset. Tiles show stacked byte shares, not a threshold-selected winning color. A corner marker locates every tile with unclassified bytes, including tiny shares. SVGs support light/dark backgrounds and exact tile tooltips.",
        "",
        "| Member | Unclassified | Recognized | Record layout | Assets |",
        "|---|---:|---:|---:|---:|",
        *totals,
        "",
        "[Accessible complete ranges and no-inbound lists](reports/ranges.md). Recognized code is never promoted to supported structure merely by renaming a label. Unresolved control flow is recorded separately; no-inbound does not mean dead.",
        "",
    ]
    for name in sorted(summary["decoded"]):
        readme.extend(
            [
                f"### {name}",
                "",
                f"![{name} source evidence heatmap](reports/{name}.svg)",
                "",
            ]
        )
        unusual = [
            t for t in summary["decoded"][name]["tiles"] if t["bytes"]["unclassified"]
        ]
        readme.extend(
            [
                "Unclassified tiles: "
                + (
                    ", ".join(
                        f"[{t['start']:08X} ({t['bytes']['unclassified']} B)](reports/ranges.md#{name}-tile-{t['start']:08x})"
                        for t in unusual
                    )
                    or "none"
                )
                + ".",
                "",
            ]
        )
    readme.extend(
        [
            "## Publication history and comparison",
            "",
            "![Publication history](reports/history.svg)",
            "",
            summary["history_note"],
            "",
            (
                "The previous report matches the pinned pre-edit revision; comparable counts are preserved in summary JSON."
                if summary.get("comparison", {}).get("paired_native_counts_available")
                else "The immediately preceding publication has no comparable full native snapshot. Its gap/label/block deltas are unavailable, not zero. The retained pre-edit profile provides the accepted-instruction control only. Scoped changes remain separate in the analysis receipt."
            ),
            "",
            "## Verification",
            "",
            f"Independent native/vasm, five disk placements and exact IPF reconstruction: receipt `{summary['verification_receipt']}`. No emulator run is implied. See [provenance](../PROVENANCE.md) and the [analysis receipt]("
            + summary["analysis_receipt_url"]
            + ").",
            "",
        ]
    )
    readme.extend(
        [
            "## Native publication counts",
            "",
            "| Member | Unclassified ranges | Unclassified bytes | Blocks with no recorded inbound | Generic nonlocal labels |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    keys = (
        "payload.unclassified_intervals",
        "payload.unclassified_bytes",
        "control.blocks_without_inbound",
        "labels.generic",
    )
    for name, r in sorted(summary["decoded"].items()):
        readme.append(
            "| "
            + name
            + " | "
            + " | ".join(
                str(r["metrics"][k]["value"])
                if r["metrics"][k]["status"] == "measured"
                else "unavailable"
                for k in keys
            )
            + " |"
        )
    readme.extend(
        [
            "",
            "Primitive-only versus semantically complete data is not an exported native measure. The maps' record-layout subset is narrower and does not turn the other data into proven primitive-only semantics.",
            "",
            "| Publication | Main unclassified bytes | Comparison |",
            "|---|---:|---|",
        ]
    )
    for point in summary.get("history", []):
        comparison = point.get("comparison", {})
        status = (
            "comparable"
            if comparison.get("comparable")
            else "; ".join(comparison.get("reasons", [])) or "first retained point"
        )
        commit = point["analysis_commit"]
        readme.append(
            f"| [{commit[:8]}](https://github.com/rmtew/amiga-reversing2/commit/{commit}) | {point['metrics']['payload.unclassified_bytes']} | {status} |"
        )
    readme.append("")
    (output / "README.md").write_text("\n".join(readme).rstrip() + "\n")
    (reports / "history.svg").write_text(history_svg(summary.get("history", [])))


def history_svg(points):
    """A publication timeline; connect points only under exact metric identities."""
    rows = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="720" height="120" role="img" aria-label="Publication history of native unclassified bytes">',
        "<style>text{fill:#20232a;font:11px sans-serif}@media(prefers-color-scheme:dark){text{fill:#e3e7ed}}</style>",
        '<text x="8" y="15">Main native unclassified bytes; breaks mean unavailable/noncomparable evidence</text>',
    ]
    if not points:
        rows.append(
            '<text x="8" y="50">No qualified history point; no comparison line</text>'
        )
    for i, point in enumerate(points):
        x = 40 + i * (640 / max(1, len(points) - 1))
        if i and point.get("comparison", {}).get("comparable"):
            old_x = 40 + (i - 1) * (640 / max(1, len(points) - 1))
            rows.append(
                f'<path d="M{old_x:.2f},55H{x:.2f}" stroke="#14866f" fill="none"/>'
            )
        rows.extend(
            [
                f'<circle cx="{x:.2f}" cy="55" r="5" fill="#14866f"/>',
                f'<text x="{max(4, x - 30):.2f}" y="80">{point["metrics"]["payload.unclassified_bytes"]} B</text>',
                f'<text x="{max(4, x - 30):.2f}" y="98">{escape(point["analysis_commit"][:8])}</text>',
            ]
        )
    if len(points) == 1:
        rows.append(
            '<text x="140" y="55">Single qualified point; no comparison line</text>'
        )
    rows.append("</svg>")
    return "\n".join(rows) + "\n"
