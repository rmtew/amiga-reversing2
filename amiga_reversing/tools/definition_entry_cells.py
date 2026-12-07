"""Explicit, context-bound entry facts for a scoped source interpretation.

These are an author's accepted definitions, not a runtime receipt validator or
proof of all invocations. Evidence hashes identify private retained evidence;
ordinary reopening needs current definitions and authenticated original only.
No register pointee role or global field policy is added by a cell definition.
"""

import copy
import re

from amiga_reversing.tools import definition_checkpoint as dc

SCHEMA = "observed-entry-cells-v1"
_HASH = re.compile(r"[0-9a-f]{64}\Z")


def _hash(value):
    return dc.sha(dc.canonical(value))


def _seal(value):
    return _hash({k: v for k, v in value.items() if k != "identity"})


def _dependencies(header, policy, units, roots, cells):
    types = policy.get("custom_structs", [])
    spans = []
    registers = set()
    for root in roots:
        if (
            set(root) != {"register", "struct_name", "source_section", "source_offset"}
            or root["register"] not in [f"A{n}" for n in range(7)]
            or root["register"] in registers
            or any(
                type(root[k]) is not int or root[k] < 0
                for k in ("source_section", "source_offset")
            )
        ):
            raise ValueError("entry requires unique exact source roots")
        registers.add(root["register"])
        spans.append(
            (root["source_section"], root["source_offset"], root["struct_name"])
        )
    if len(roots) != 1 or len(cells) > 16:
        raise ValueError("entry cells require one bounded physical root")
    for cell in cells:
        if set(cell) != {
            "source_section",
            "source_offset",
            "target_section",
            "target_offset",
            "struct_name",
        }:
            raise ValueError("invalid entry cell")
        if any(
            type(cell[k]) is not int or cell[k] < 0
            for k in (
                "source_section",
                "source_offset",
                "target_section",
                "target_offset",
            )
        ):
            raise ValueError("invalid entry cell coordinates")
        spans.append(
            (cell["target_section"], cell["target_offset"], cell["struct_name"])
        )
        owners = []
        for root in roots:
            records = [t for t in types if t.get("name") == root["struct_name"]]
            if len(records) != 1:
                raise ValueError("ambiguous entry root type")
            for field in records[0].get("fields", []):
                if (
                    cell["source_section"] == root["source_section"]
                    and cell["source_offset"] == root["source_offset"] + field["offset"]
                    and field["size"] == 4
                    and field.get("type", "").lower() == "long"
                    and not field.get("pointer_struct")
                    and (field.get("value_kind") or "scalar") == "scalar"
                ):
                    owners.append(field)
        if len(owners) != 1:
            raise ValueError("entry cell needs one exact scalar LONG field")
    if len({(c["source_section"], c["source_offset"]) for c in cells}) != len(cells):
        raise ValueError("duplicate entry cells")
    selected = []
    for section, start, name in spans:
        records = [t for t in types if t.get("name") == name]
        if (
            section != 0
            or type(start) is not int
            or start < 0
            or len(records) != 1
            or not records[0].get("size")
            or start + records[0]["size"] > header["input"]["size"]
        ):
            raise ValueError("entry owner is outside the authenticated input")
        end = start + records[0]["size"]
        leaves = [
            r
            for r in policy.get("seeded_entities", [])
            if r.get("addr") == start and r.get("struct_name") == name and r.get("name")
        ]
        if len(leaves) != 1:
            raise ValueError("entry requires one named existing owner")
        if any(
            r.get("type") == "data"
            and r.get("struct_name") not in (None, "", name)
            and r.get("addr", end) < end
            and (r.get("end") or r.get("addr", start) + 1) > start
            for r in policy["seeded_entities"]
        ):
            raise ValueError("entry has competing typed ownership")
        record = records[0]
        fields = record.get("fields", [])
        if (
            record.get("base_struct")
            or record.get("has_tag_guard")
            or record.get("tag_guard")
            or not fields
            or any(f.get("struct") or f.get("size") not in (1, 2, 4) for f in fields)
        ):
            raise ValueError("entry needs existing primitive source fields")
        rows = [u for u in units if start <= u["source_offset"] < end]
        for field in fields:
            offset, width = start + field["offset"], field["size"]
            seeds = [
                r
                for r in policy["seeded_entities"]
                if r.get("addr") == offset
                and r.get("end") == offset + width
                and r.get("struct_name") == name
                and r.get("field_name") == field["name"]
                and str(r.get("field_type", "")).lower()
                == str(field.get("type", "")).lower()
                and (r.get("value_kind") or "scalar")
                == (field.get("value_kind") or "scalar")
                and (r.get("pointer_struct") or "")
                == (field.get("pointer_struct") or "")
            ]
            selections = [
                u
                for u in rows
                if u["source_offset"] == offset
                and u["source_size"] == width
                and u.get("selected_owner", {}).get("field_name") == field["name"]
            ]
            if len(seeds) != 1 or len(selections) != 1:
                raise ValueError("entry field is not uniquely source-owned")
        cursor = start
        for row in rows:
            if (
                row["kind"] != "structured_data"
                or row["source_offset"] != cursor
                or row["source_size"] <= 0
                or cursor + row["source_size"] > end
                or row.get("selected_owner", {}).get("struct_name") != name
            ):
                raise ValueError("entry owner has ambiguous source layout")
            cursor += row["source_size"]
        if cursor != end:
            raise ValueError("entry owner lacks complete retained fields")
        selected.append(
            {
                "section": section,
                "start": start,
                "type": records[0],
                "rows": rows,
                "seeds": [
                    r
                    for r in policy["seeded_entities"]
                    if r.get("addr", end) < end
                    and (r.get("end") or r.get("addr", start) + 1) > start
                ],
            }
        )
    return _hash(
        {
            "binding": {k: header[k] for k in ("input", "backend_sha256", "context")},
            "owners": selected,
        }
    )


def define(current, *, entry, roots, cells, evidence, enabled=True):
    """Author an accepted point/context definition; this does not run a capture.

    Callers must admit the evidence independently. Hashes are provenance, not
    authentication of a runtime claim. No bytes, paths, snapshots or trace are
    persisted. Disabling the same definition explicitly withdraws its cells.
    """
    if (
        type(entry) is not int
        or not 0 <= entry < len(current.raw)
        or type(enabled) is not bool
        or set(evidence) != {"context", "receipt_sha256", "acceptance_sha256"}
        or not isinstance(evidence["context"], str)
        or not evidence["context"].strip()
        or len(evidence["context"]) > 191
        or any(
            not isinstance(evidence[k], str) or not _HASH.fullmatch(evidence[k])
            for k in ("receipt_sha256", "acceptance_sha256")
        )
    ):
        raise ValueError("entry cells need explicit accepted context provenance")
    # This reads existing source-selected fields; it does not rebind their
    # owner. An enclosing primitive storage grid may coexist with the accepted
    # header. Keep the mutation owner's stricter overlap guard unchanged.
    types = current._borrow_value("policy/custom_structs")
    policy = {
        "custom_structs": types,
        "seeded_entities": current._borrow_value("policy/seeded_entities"),
    }
    units = _owner_units(current, roots, cells)
    value = {
        "schema": SCHEMA,
        "entry": entry,
        "roots": copy.deepcopy(roots),
        "observed_cells": copy.deepcopy(cells),
        "enabled": enabled,
        "evidence": copy.deepcopy(evidence),
        "dependencies": _dependencies(
            current.manifest["header"], policy, units, roots, cells
        ),
    }
    value["identity"] = _seal(value)
    return value


def validate(document, value, entry):
    if (
        not isinstance(value, dict)
        or not isinstance(value.get("evidence"), dict)
        or set(value["evidence"]) != {"context", "receipt_sha256", "acceptance_sha256"}
        or not isinstance(value["evidence"]["context"], str)
        or not value["evidence"]["context"].strip()
        or len(value["evidence"]["context"]) > 191
        or any(
            not isinstance(value["evidence"][k], str)
            or not _HASH.fullmatch(value["evidence"][k])
            for k in ("receipt_sha256", "acceptance_sha256")
        )
    ):
        raise ValueError("incompatible observed entry provenance")

    if (
        not isinstance(value, dict)
        or set(value)
        != {
            "schema",
            "entry",
            "roots",
            "observed_cells",
            "enabled",
            "evidence",
            "dependencies",
            "identity",
        }
        or value["schema"] != SCHEMA
        or value["entry"] != entry
        or type(value["enabled"]) is not bool
        or value["identity"] != _seal(value)
        or value["dependencies"]
        != _dependencies(
            document,
            document["policy"],
            document["source_selections"],
            value["roots"],
            value["observed_cells"],
        )
    ):
        raise ValueError("stale or incompatible observed entry cells")
    return {
        "identity": value["identity"],
        "cells": value["observed_cells"] if value["enabled"] else [],
    }


def _owner_units(current, roots, cells):
    from amiga_reversing.tools import definition_record_view as rv

    types = {t["name"]: t for t in current._borrow_value("policy/custom_structs")}
    spans = [(r["source_offset"], types[r["struct_name"]]["size"]) for r in roots]
    spans += [(c["target_offset"], types[c["struct_name"]]["size"]) for c in cells]
    rows = {}
    for start, size in spans:
        for u in rv._rows(current, "source_selections", start, start + size):
            if start <= u["source_offset"] < start + size:
                rows[u["source_offset"]] = u
    return [rows[k] for k in sorted(rows)]


def validate_current(current, value, entry):
    document = {
        **current.manifest["header"],
        "policy": {
            "custom_structs": current._borrow_value("policy/custom_structs"),
            "seeded_entities": current._borrow_value("policy/seeded_entities"),
        },
        "source_selections": _owner_units(
            current, value["roots"], value["observed_cells"]
        ),
    }
    return validate(document, value, entry)
