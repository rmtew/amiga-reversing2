"""Review-only source typing for a closed constant-base store suffix.

This is an explicit source-input definition, NOT a global solver/register seed.
The lane binds complete scalar stores after one byte-proved address producer up
to a return. It never infers memory contents, caller effects or alias lifetimes.
More general types/reads/flow retain the existing wider-analysis fallback.
"""

import copy
import ctypes as C
import json
import tempfile
import time
from pathlib import Path

from amiga_reversing.disasm.app_access_audit import _decode_retained_instruction
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools import definition_record_dependencies as rd
from amiga_reversing.tools import source_definition_records as sr
from amiga_reversing.tools.definition_edit_session import _owner_preflight
from amiga_reversing.tools.definition_revisions import _pin_decoder

GROUP = "source_record_views"


def _dependencies(current, origin, extent, name):
    groups = current.manifest["groups"]
    return {
        "input": current.manifest["header"]["input"],
        "backend_sha256": current.manifest["header"]["backend_sha256"],
        "context": current.manifest["header"]["context"],
        "types": groups["policy/custom_structs"],
        "known_control": {
            k: v
            for k, v in groups.items()
            if k.startswith("definitions/")
            or k in ("source_globals/labels", "policy/entry_register_seeds")
        },
        "owner_fields_sha256": dc.sha(
            dc.canonical(
                [
                    r
                    for r in _rows(
                        current, "policy/seeded_entities", origin, origin + extent
                    )
                    if origin <= r["addr"] < origin + extent
                ]
            )
        ),
        "type_name": name,
    }


def _pages(current, key, start, end):
    group = current.manifest["groups"][key]
    if group["kind"] == "value":
        return [(None, current._chunk(key, group["object"]))]
    if group["kind"] != "paged-list":
        raise ValueError("unrecognized current definition representation")
    return [
        (page, current._chunk(key, descriptor))
        for page, descriptor in group["chunks"].items()
        if int(page[:8], 16) == 0
        and start // cc.PAGE <= int(page[9:], 16) <= (end - 1) // cc.PAGE
    ]


def _rows(current, key, start, end):
    pages = _pages(current, key, start, end)
    if current.manifest["groups"][key]["kind"] == "value":
        return pages[0][1]
    return [row for _, rows in pages for _, row in rows]


def _project(dll, raw, definition, record, query):
    f = dll.platform_file_record_store_definition
    f.argtypes = [
        C.c_void_p,
        C.c_uint32,
        C.POINTER(sr.Instruction),
        C.c_char_p,
        C.c_char_p,
        C.POINTER(rd.ProjectionInput),
        C.c_uint8,
        C.POINTER(C.c_void_p),
        C.POINTER(C.c_void_p),
    ]
    f.restype = C.c_int
    source = C.create_string_buffer(raw, len(raw))
    instruction = sr.instruction(definition)
    q = rd.ProjectionInput(**query)
    output, error = C.c_void_p(), C.c_void_p()
    try:
        with tempfile.TemporaryDirectory(prefix="record-source-view-") as folder:
            metadata = Path(folder) / "type.json"
            metadata.write_bytes(dc.canonical({"custom_structs": [record]}))
            if f(
                source,
                len(raw),
                C.byref(instruction),
                str(metadata).encode(),
                record["name"].encode(),
                C.byref(q),
                1,
                C.byref(output),
                C.byref(error),
            ):
                raise ValueError(
                    C.string_at(error.value).decode()
                    if error.value
                    else "local projection refused"
                )
        result = json.loads(C.string_at(output.value))
        if not result.get("instruction_definition"):
            raise ValueError("local source definition not lossless")
        return result["instruction_definition"]
    finally:
        if output.value:
            dll.platform_file_free_text(output)
        if error.value:
            dll.platform_file_free_text(error)


def _derive(current, producer, end, name, count):
    if (
        type(producer) is not int
        or type(end) is not int
        or type(count) is not int
        or not 0 <= producer < end <= len(current.raw)
        or end - producer > 1024
        or not 1 < count <= 65535
        or not isinstance(name, str)
    ):
        raise ValueError("invalid bounded source record view")
    units = sorted(
        (
            u
            for u in _rows(current, "source_selections", producer, end)
            if producer <= u["source_offset"] < end
        ),
        key=lambda u: u["source_offset"],
    )
    cursor = producer
    for u in units:
        if (
            u["source_offset"] != cursor
            or u["kind"] != "instruction"
            or not u.get("instruction_definition")
            or u.get("unsupported")
        ):
            raise ValueError("view requires contiguous accepted instruction boundaries")
        cursor += u["source_size"]
    if cursor != end or len(units) < 3:
        raise ValueError("incomplete source view")
    # A shared terminal return is safe: it consumes none of the typed inputs.
    # Entries into the producer's store suffix are not equivalent and refuse.
    terminal = units[-1]["source_offset"]
    # Full accepted facts remain the authority for known entries/targets. A
    # source view is not a new code root or a proof about undiscovered transfers.
    for key in ("definitions/labels", "definitions/label_requests"):
        if key in current.manifest["groups"] and any(
            producer < r["offset"] < terminal
            for r in _rows(current, key, producer, end)
        ):
            raise ValueError("interior label/entry requires wider path proof")
    if any(
        producer < r.get("source_offset", -1) < terminal
        for r in current.value("source_globals/labels")
    ):
        raise ValueError("interior source label requires wider path proof")
    dll, _ = _pin_decoder(current.manifest["header"]["backend_sha256"])
    evidence = [
        _decode_retained_instruction(
            dll, current.raw[u["source_offset"] : u["source_offset"] + u["source_size"]]
        )
        for u in units
    ]
    first = evidence[0]
    ops = first["operand_facts"]
    if (
        not first["metadata_available"]
        or first["flow"] != "sequential"
        or len(ops) != 2
        or ops[0]["access"] != "address"
        or not ops[0]["pc_relative"]
        or ops[0]["indexed"]
        or "pc_relative_base_offset" not in ops[0]
        or ops[1]["access"] != "register_write"
        or ops[1]["direct_register"] not in [f"A{n}" for n in range(7)]
    ):
        raise ValueError("requires byte-local constant address producer")
    reg = ops[1]["direct_register"]
    origin = producer + ops[0]["pc_relative_base_offset"] + ops[0]["displacement"]
    types = [r for r in current.value("policy/custom_structs") if r["name"] == name]
    if len(types) != 1:
        raise ValueError("unknown or ambiguous record type")
    record = types[0]
    extent = record["size"] * count
    if not 0 <= origin < origin + extent <= len(current.raw):
        raise ValueError("record view outside authenticated member")
    if extent > cc.PAGE or len(record.get("fields", [])) * count > 512:
        raise ValueError("source owner exceeds bounded local validation budget")
    _owner_preflight(current, origin, origin + record["size"] * count, name, None)
    declarations = current.value("source_globals/declarations")
    declared = {d["name"] for d in declarations}
    if name + "_SIZEOF" not in declared:
        raise ValueError("new declarations require wider planning")
    if evidence[-1]["flow"] != "return" or evidence[-1]["operand_facts"]:
        raise ValueError("view must terminate at plain accepted return")
    before, after, expressions, inputs = [], [], [], []
    for u, ev in zip(units[1:-1], evidence[1:-1], strict=True):
        op = ev["operand_facts"]
        if (
            not ev["metadata_available"]
            or ev["flow"] != "sequential"
            or ev["operation"] != "move"
            or len(op) != 2
            or op[1]["access"] != "memory_write"
            or op[1]["base_register"] != reg
            or op[1]["indexed"]
            or op[1]["ea_update"]
            or not op[1]["displacement_known"]
            or op[1]["width_bytes"] not in (1, 2)
            or not (
                op[0]["immediate_value"] is not None
                or (
                    op[0]["access"] == "register_read"
                    and op[0]["direct_register"] in [f"D{n}" for n in range(8)]
                )
            )
        ):
            raise ValueError("read/control/escape frontier requires wider analysis")
        q = {
            "effective_displacement": op[1]["displacement"],
            "struct_size": record["size"],
            "array_count": count,
            "array_index": 0,
            "access_width": op[1]["width_bytes"],
            "memory_access": 1,
            "enforce_row_footprint": 1,
            "span_known": 1,
            "base_cursor": 0,
        }
        result = rd.project({"custom_structs": [record]}, name, [q], dll=dll)[0]
        if (
            not result["resolved"]
            or result["field_size"] != q["access_width"]
            or result["field_displacement"] != result["field_offset"]
            or result["field_expression"] not in declared
        ):
            raise ValueError("unproved exact scalar field footprint/declaration")
        field = next(f for f in record["fields"] if f["name"] == result["field_name"])
        if field.get("value_kind") not in (None, "scalar") or field.get(
            "pointer_struct"
        ):
            raise ValueError("constructive pointer field requires wider analysis")
        definition = u["instruction_definition"]
        if any(
            definition[key][1].get("manual_representation_style_id")
            for key in ("encoding_operands", "display_operands")
        ):
            raise ValueError("manual operand presentation requires wider admission")
        inputs.append({"offset": u["source_offset"], "operand_index": 1, "input": q})
        if definition["encoding_operands"][1]["symbol_ref"].get("has_name"):
            # Existing source names are independent accepted decisions. Do not
            # replace them with a newly inferred spelling or reinterpretation.
            continue
        new = _project(dll, current.raw, definition, record, q)
        before.append(copy.deepcopy(definition))
        after.append(new)
        expressions.append(
            {
                "expression": result["field_expression"],
                "kind": 1,
                "operand_index": 1,
                "outcome": 1,
                "source_offset": u["source_offset"],
            }
        )
    if not before:
        raise ValueError("no previously unbound consumers")
    return {
        "schema": "constant-base-source-record-view-v1",
        "producer": producer,
        "end": end,
        "origin": origin,
        "register": reg,
        "struct_name": name,
        "count": count,
        "inputs": inputs,
        "unbound_definitions": before,
        "bound_definitions": after,
        "expressions": expressions,
        "dependencies": _dependencies(current, origin, record["size"] * count, name),
        "extent": record["size"] * count,
        "unbound_region_sha256": dc.sha(dc.canonical(units)),
        "scope": "source operand typing only; global value/alias/control analysis unchanged",
    }


def save(
    current,
    *,
    producer,
    expected_revision,
    end=None,
    struct_name=None,
    count=None,
    remove=False,
    fault=None,
):
    """Request-to-durable typed source view, with exact stale-writer rejection.

    Current transformations keep their unbound source facet, not edit history or
    a solver snapshot. Removal withdraws exactly the expressions the view owns.
    Unrelated definitions, annotations, diagnostics and imports remain intact.
    """
    began = time.perf_counter()
    if type(producer) is not int or type(remove) is not bool:
        raise ValueError("invalid source record-view command")
    if expected_revision != current.revision:
        raise ValueError("stale source-view base")
    current._fresh_export_subject(current.original)
    current.authenticate_objects()
    authenticated = time.perf_counter()
    views = (
        copy.deepcopy(current.value(GROUP))
        if GROUP in current.manifest["groups"]
        else []
    )
    matches = [v for v in views if v["producer"] == producer]
    if remove:
        if len(matches) != 1:
            raise ValueError("source view absent or ambiguous")
        view = matches[0]
        if view.get("schema") != "constant-base-source-record-view-v1" or view.get(
            "dependencies"
        ) != _dependencies(
            current, view["origin"], view["extent"], view["struct_name"]
        ):
            raise ValueError("changed source-view dependencies require wider admission")
        replacements = view["unbound_definitions"]
        expected = view["bound_definitions"]
        views.remove(view)
    else:
        if matches:
            raise ValueError("remove existing view before changing its inputs")
        view = _derive(current, producer, end, struct_name, count)
        if any(v["producer"] < end and v["end"] > producer for v in views):
            raise ValueError("overlapping source view")
        replacements, expected = view["bound_definitions"], view["unbound_definitions"]
        views.append(view)
        views.sort(key=lambda v: v["producer"])
    derived = time.perf_counter()
    expressions = copy.deepcopy(current.value("source_globals/expressions"))
    if remove:
        for expr in view["expressions"]:
            if [
                e
                for e in expressions
                if e.get("kind") == 1
                and e.get("source_offset") == expr["source_offset"]
                and e.get("operand_index") == expr["operand_index"]
            ] != [expr]:
                raise ValueError("stale or ambiguous dependent expression")
            expressions.remove(expr)
    else:
        for expr in view["expressions"]:
            if any(
                e.get("kind") == 1
                and e.get("source_offset") == expr["source_offset"]
                and e.get("operand_index") == 1
                for e in expressions
            ):
                raise ValueError("competing operand expression")
            at = next(
                (
                    n
                    for n, e in enumerate(expressions)
                    if e.get("kind") == 1
                    and e.get("source_offset", -1) > expr["source_offset"]
                ),
                len(expressions),
            )
            expressions.insert(at, expr)
    pages = copy.deepcopy(_pages(current, "source_selections", producer, view["end"]))
    group = current.manifest["groups"]["source_selections"]
    all_rows = (
        [r for _, rows in pages for _, r in rows]
        if group["kind"] == "paged-list"
        else pages[0][1]
    )
    for old, new in zip(expected, replacements, strict=True):
        rows = [r for r in all_rows if r["source_offset"] == old["source_offset"]]
        if len(rows) != 1 or rows[0].get("instruction_definition") != old:
            raise ValueError("changed source-dependent operand requires rederivation")
        rows[0]["instruction_definition"] = copy.deepcopy(new)
    if remove:
        region = sorted(
            (u for u in all_rows if producer <= u["source_offset"] < view["end"]),
            key=lambda u: u["source_offset"],
        )
        if dc.sha(dc.canonical(region)) != view["unbound_region_sha256"]:
            raise ValueError("changed producer/return boundary requires rederivation")
    prepared = time.perf_counter()
    if fault:
        fault("prepared")
    waiting = time.perf_counter()
    with current.store._lock(exclusive=True):
        acquired = time.perf_counter()
        if current.store._head_unlocked() != expected_revision:
            raise ValueError("stale source-view writer base")
        current._fresh_export_subject(current.original)
        current.authenticate_objects()
        manifest = copy.deepcopy(current.manifest)
        changed = manifest["groups"]["source_selections"]
        if changed["kind"] == "paged-list":
            for page, rows in pages:
                changed["chunks"][page].update(cc._put(current.store.root, rows))
        else:
            changed["object"] = cc._put(current.store.root, pages[0][1])
        manifest["groups"]["source_globals/expressions"] = cc._group(
            current.store.root, ["source_globals", "expressions"], expressions
        )
        if views:
            manifest["groups"][GROUP] = cc._group(current.store.root, [GROUP], views)
        else:
            manifest["groups"].pop(GROUP, None)
        manifest = cc._publish(current.store, manifest, fault=fault)
    released = time.perf_counter()
    result = cc.CurrentDefinitions(current.store, manifest, current.original)
    result.commit_profile = {
        "scope": "constant-base-source-record-view",
        "preparation_seconds": prepared - began,
        "authentication_seconds": authenticated - began,
        "local_derivation_seconds": derived - authenticated,
        "reconciliation_seconds": prepared - derived,
        "solve_seconds": 0,
        "lock_wait_seconds": acquired - waiting,
        "lock_hold_seconds": released - acquired,
        "request_to_save_seconds": time.perf_counter() - began,
        "semantic_solver_initializations": 0,
        "solver_visits": 0,
        "full_source_plans": 0,
        "unique_instructions_examined": 0 if remove else len(view["inputs"]) + 2,
        "native_operand_projections": 0 if remove else len(replacements),
        "changed_instructions": len(replacements),
        "diagnostics": "unrelated current diagnostics retained; no new global diagnostics inferred",
    }
    return result
