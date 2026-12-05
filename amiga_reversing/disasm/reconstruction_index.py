"""Filtered source coordinates from retained facts, never parsed assembly addresses."""

from collections import defaultdict
from hashlib import sha256

from amiga_reversing.disasm.progress_scorecard import intervals
from amiga_reversing.disasm.reconstruction_report import alias_inventory


def normalized_export(source):
    """Existing SDK-only publication transform; never used to derive coordinates."""
    lines = source.decode("utf-8").splitlines(keepends=True)
    includes = [line for line in lines if line.strip().lower().startswith("include ")]
    if not includes:
        return source
    if not all(
        "hardware/" in line or "graphics/display.i" in line for line in includes
    ):
        raise ValueError("unrecognized source publication transform")
    lines[lines.index(includes[0])] = ' INCLUDE "platform/amiga-export-symbols.i"\n'
    for line in includes[1:]:
        lines.remove(line)
    return "".join(lines).encode("utf-8")


def symbol_offset(name, analysis, metadata):
    section = analysis["sections"][0]
    values = {
        r["offset"] for r in section["symbol_origins"] if r["symbol_name"] == name
    }
    for key in ("seeded_entities", "seeded_code_labels"):
        values.update(
            r["addr"]
            for r in metadata.get(key, [])
            if r.get("name") == name and r.get("hunk", 0) == 0
        )
    for label in metadata.get("absolute_code_labels", []):
        if label.get("name") != name:
            continue
        candidates = {
            v["storage_offset"] + label["addr"] - v["runtime_address"]
            for v in section["runtime_views"]
            if v["materialized"]
            and v["materialization_reason_name"] == "full_source_policy_load_view"
            and v["runtime_address"] <= label["addr"] < v["runtime_address"] + v["size"]
        }
        if len(candidates) != 1:
            raise ValueError("ambiguous or unmapped source symbol")
        values.update(candidates)
    if len(values) != 1:
        raise ValueError("ambiguous or missing source symbol: " + name)
    return values.pop()


def build_index(summary, facts, curation, listings, listing_texts):
    """All input identities are authenticated by the CLI before this projection."""
    if curation.get("schema") != "reconstruction-curation/v1":
        raise ValueError("unknown curation schema")
    if alias_inventory(summary["members"]) != summary["unique_owner_bytes"]:
        raise ValueError("canonical owner or alias count differs")
    if len({r["commit"] for r in listings.values()}) != 1:
        raise ValueError("listing members must share one published commit")
    for owner, binding in listings.items():
        if sha256(listing_texts[owner]).hexdigest() != binding["sha256"]:
            raise ValueError("listing bytes differ from their pinned hash")
    groups, entries = [], {}
    for group in curation["groups"]:
        if not group["id"] or any(g["id"] == group["id"] for g in groups):
            raise ValueError("duplicate or empty group identity")
        groups.append(
            {k: group[k] for k in ("id", "name", "description", "evidence", "gaps")}
        )
        for selected in group["items"]:
            owner = selected["member"]
            if owner not in facts or owner not in listings:
                raise ValueError("curation requires a canonical decoded owner")
            analysis, metadata, package = facts[owner]
            section = analysis["sections"][0]
            name, kind = selected["name"], selected["kind"]
            if kind == "entry_block":
                start = symbol_offset(name, analysis, metadata)
                blocks = [b for b in section["blocks"] if b["start_offset"] == start]
                if len(blocks) != 1:
                    raise ValueError("entry is not one accepted native block")
                end = blocks[0]["end_offset"]
                state = "recognized_limited_semantics"
                scope = (
                    "Accepted entry/continuation block, not a whole-routine boundary"
                )
            elif kind == "layout":
                owners = [
                    r
                    for r in metadata["data_block_layouts"]
                    if r.get("name") == name and r["hunk"] == 0
                ]
                if len(owners) != 1:
                    raise ValueError("layout is missing or ambiguous")
                layout = owners[0]
                start, end = layout["source_start"], layout["source_end"]
                state = (
                    "supported_record_layout"
                    if any(
                        (e.get("type_binding") or {}).get("binding_kind")
                        == "custom_struct"
                        for e in layout["elements"]
                    )
                    else "recognized_limited_semantics"
                )
                scope = "Authored bounded data owner; mutable lifetime and global index bounds are separate"
            else:
                raise ValueError("unsupported curated evidence kind")
            size = summary["decoded"][owner]["size"]
            if not 0 <= start < end <= size:
                raise ValueError("curated range escapes its stored owner")
            accepted = intervals(
                [
                    (r["start_offset"], r["end_offset"])
                    for r in section["range_ownerships"]
                    if r["status_name"] == "accepted"
                ],
                size,
            )
            if (
                sum(max(0, min(end, b) - max(start, a)) for a, b in accepted)
                != end - start
            ):
                raise ValueError("unclassified bytes cannot become curated evidence")
            key = f"{owner}:{start:08X}:{end:08X}:{kind}"
            entry = entries.setdefault(
                key,
                {
                    "id": key,
                    "member": owner,
                    "section": 0,
                    "start": start,
                    "end": end,
                    "name": name,
                    "kind": kind,
                    "evidence_state": state,
                    "scope": scope,
                    "groups": [],
                    "line_mapping": {
                        "status": "not_retained",
                        "locations": [],
                        "reason": "No post-package file-line map was retained. Native row IDs are not file lines.",
                    },
                },
            )
            if entry["name"] != name:
                raise ValueError("distinct names require explicit alias handling")
            if group["id"] not in entry["groups"]:
                entry["groups"].append(group["id"])
            anchor = selected.get("line_anchor")
            if anchor:
                binding = listings[owner]
                lines = listing_texts[owner].decode("utf-8").splitlines()
                line = anchor["line"]
                if (
                    anchor["listing_sha256"] != binding["sha256"]
                    or type(line) is not int
                    or not 1 <= line <= len(lines)
                    or lines[line - 1] != name + ":"
                    or anchor["provenance"] != "independently_verified_published_label"
                ):
                    raise ValueError("stale or unsupported published label anchor")
                entry["line_mapping"] = {
                    "status": "exact_label_anchor",
                    "reason": "Validated independently supplied entry-label line only; neighbouring context is not byte-mapped.",
                    "locations": [
                        {
                            "file": binding["file"],
                            "line_start": line,
                            "line_end_exclusive": line + 1,
                            "coverage": "entry_label_only",
                            "source_start": start,
                            "source_end": start,
                        }
                    ],
                }
    # Include one filtered representative of the already authenticated INCBIN metadata.
    for owner in sorted(facts):
        for record in facts[owner][2]["manifest"]["files"]:
            if record["kind"] != "asset":
                continue
            start, end = (
                record["source_offset"],
                record["source_offset"] + record["size"],
            )
            key = f"{owner}:{start:08X}:{end:08X}:asset"
            entries[key] = {
                "id": key,
                "member": owner,
                "section": 0,
                "start": start,
                "end": end,
                "name": record["name"],
                "kind": "asset",
                "evidence_state": "intentional_asset",
                "groups": [],
                "scope": "Authenticated packaged asset, not an understood routine",
                "line_mapping": {
                    "status": "incbin_row_not_line",
                    "locations": [],
                    "native_row_id": record["source_row_id"],
                    "native_row_count": record["source_row_count"],
                    "reason": "INCBIN source-row metadata is retained; its final file line is not.",
                },
            }
            break
    assigned = defaultdict(list)
    for e in entries.values():
        if e["groups"]:
            assigned[e["member"]].append((e["start"], e["end"]))
    assigned_bytes = sum(
        sum(b - a for a, b in intervals(spans, summary["decoded"][owner]["size"]))
        for owner, spans in assigned.items()
    )
    return {
        "schema": "reconstruction-source-index/v1",
        "revision": summary["revision"],
        "analysis_commit": summary["analysis_commit"],
        "verification_receipt": summary["verification_receipt"],
        "listing_commit": next(iter(listings.values()))["commit"],
        "listings": listings,
        "groups": groups,
        "entries": sorted(
            entries.values(), key=lambda e: (e["member"], e["start"], e["kind"])
        ),
        "aliases": [r for r in summary["members"] if r["id"] != r["owner"]],
        "unique_owner_bytes": summary["unique_owner_bytes"],
        "assigned_unique_bytes": assigned_bytes,
        "classification": "Curated relationships are partial; unassigned does not mean unknown, dead or unexecuted.",
        "line_mapping_limit": "Only checked published label anchors are exact here. Full post-package line maps were not retained; no next-label or regex extent inference is used.",
    }


def source_windows(index, listing_texts):
    """Bounded context from checked public label anchors, not inferred byte extents."""
    import json

    windows = {}
    for entry in index["entries"]:
        if entry["line_mapping"]["status"] != "exact_label_anchor":
            continue
        owner = entry["member"]
        binding = index["listings"][owner]
        lines = listing_texts[owner].decode("utf-8").splitlines()
        for location in entry["line_mapping"]["locations"]:
            line = location["line_start"]
            if (
                sha256(listing_texts[owner]).hexdigest() != binding["sha256"]
                or not 1 <= line <= len(lines)
                or lines[line - 1] != entry["name"] + ":"
            ):
                raise ValueError("source window anchor is not the pinned listing")
            start = max(1, line - 8)
            end = min(len(lines) + 1, start + 61)
            payload = {
                "schema": "reconstruction-source-window/v1",
                "file": binding["file"],
                "listing_commit": binding["commit"],
                "listing_sha256": binding["sha256"],
                "line_start": start,
                "line_end_exclusive": end,
                "lines": lines[start - 1 : end - 1],
            }
            data = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode()
            if len(data) > 262144:
                raise ValueError("source context exceeds the bounded window budget")
            name = f"source-windows/{owner}-{line}.json"
            if name in windows and windows[name] != data:
                raise ValueError("conflicting source context identity")
            windows[name] = data
            location["excerpt"] = {
                "path": name,
                "sha256": sha256(data).hexdigest(),
                "size": len(data),
            }
    return windows
