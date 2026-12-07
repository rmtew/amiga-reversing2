"""Revision-bound scalar routine source inputs, using the existing native solver.

This edits a local source interpretation of already accepted input roles. It
never claims new global value, alias, allocation or call-effect facts.
"""

import copy
import ctypes as C
import json
import tempfile
import time
from pathlib import Path

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools import definition_record_view as rv
from amiga_reversing.tools import source_definition_records as sr
from amiga_reversing.tools.definition_revisions import _pin_decoder

GROUP = "source_routine_inputs"
SCHEMA = "scalar-routine-source-inputs-v1"


class RegisterInput(C.Structure):
    _fields_ = [
        ("address_register", C.c_uint8),
        ("struct_name", C.c_char_p),
        ("array_count", C.c_uint16),
        ("array_index", C.c_uint16),
        ("byte_cursor", C.c_int32),
        ("has_source_origin", C.c_uint8),
        ("source_section", C.c_uint32),
        ("source_offset", C.c_uint32),
        ("alias_of", C.c_int8),
    ]


def _native(raw, units, types, baseline, requested, dll):
    """No full program hydration, source planner, or whole-member analysis."""
    definitions = (sr.Instruction * len(units))(
        *(sr.instruction(u["instruction_definition"]) for u in units)
    )

    def inputs(rows):
        return (RegisterInput * len(rows))(
            *(
                RegisterInput(
                    address_register=int(r["register"][1]),
                    struct_name=r["struct_name"].encode(),
                    alias_of=-1,
                )
                for r in rows
            )
        )

    before, after = inputs(baseline), inputs(requested)
    source = C.create_string_buffer(raw, len(raw))
    output, error = C.c_void_p(), C.c_void_p()
    f = dll.platform_file_routine_source_definitions
    f.argtypes = [
        C.c_void_p,
        C.c_uint32,
        C.POINTER(sr.Instruction),
        C.c_size_t,
        C.c_char_p,
        C.c_uint32,
        C.c_uint32,
        C.POINTER(RegisterInput),
        C.c_size_t,
        C.POINTER(RegisterInput),
        C.c_size_t,
        C.POINTER(C.c_void_p),
        C.POINTER(C.c_void_p),
    ]
    f.restype = C.c_int
    try:
        with tempfile.TemporaryDirectory(prefix="routine-source-inputs-") as folder:
            metadata = Path(folder) / "types.json"
            metadata.write_bytes(dc.canonical({"custom_structs": types}))
            if f(
                source,
                len(raw),
                definitions,
                len(units),
                str(metadata).encode(),
                units[0]["source_offset"],
                units[-1]["source_offset"] + units[-1]["source_size"],
                before,
                len(before),
                after,
                len(after),
                C.byref(output),
                C.byref(error),
            ):
                raise ValueError(
                    C.string_at(error.value).decode()
                    if error.value
                    else "routine input refused"
                )
        return json.loads(C.string_at(output.value))
    finally:
        if output.value:
            dll.platform_file_free_text(output)
        if error.value:
            dll.platform_file_free_text(error)


def _dependencies(current):
    return {
        "input": current.manifest["header"]["input"],
        "backend_sha256": current.manifest["header"]["backend_sha256"],
        "context": current.manifest["header"]["context"],
        "definitions": {
            key: group
            for key, group in current.manifest["groups"].items()
            if key.startswith("definitions/")
            or key
            in (
                "policy/custom_structs",
                "policy/entry_register_seeds",
                "policy/seeded_code_entrypoints",
                "policy/function_summaries",
                "source_globals/labels",
                "source_globals/declarations",
            )
        },
    }


def _units(current, start, end):
    units = sorted(
        (
            u
            for u in rv._rows(current, "source_selections", start, end)
            if start <= u["source_offset"] < end
        ),
        key=lambda u: u["source_offset"],
    )
    cursor = start
    for u in units:
        if (
            u["source_offset"] != cursor
            or u["kind"] != "instruction"
            or not u.get("instruction_definition")
            or u.get("unsupported")
        ):
            raise ValueError("routine needs contiguous accepted instructions")
        cursor += u["source_size"]
    if cursor != end or not units:
        raise ValueError("incomplete routine source boundary")
    return units


def _list(current, key):
    return current._iter_rows(key) if key in current.manifest["groups"] else ()


def _control_preflight(current, units, start, end):
    starts = {u["source_offset"] for u in units}
    for key in (
        "source_globals/labels",
        "definitions/labels",
        "definitions/label_requests",
    ):
        for row in _list(current, key):
            offset = row.get("source_offset", row.get("offset"))
            if (
                row.get("source_section_index", row.get("section_index", 0)) == 0
                and type(offset) is int
                and start <= offset < end
                and offset not in starts
            ):
                raise ValueError("interior label invalidates routine ownership")
    for row in current._iter_rows("definitions/facts"):
        target = row.get("target_offset")
        if (
            row.get("target_section_index") == 0
            and target is not None
            and start < target < end
            and not start <= row.get("offset", -1) < end
        ):
            raise ValueError("external reference requires additional routine input")
    for row in _list(current, "policy/seeded_code_entrypoints"):
        if start < row["addr"] < end:
            raise ValueError("exposed interior routine entry")
    for row in _list(current, "policy/entry_register_seeds"):
        if start < row.get("entry_offset", -1) < end:
            raise ValueError("interior register input requires wider routine analysis")
    for row in _list(current, "policy/function_summaries"):
        if start < row.get("entry_offset", -1) < end:
            raise ValueError("interior callable contract requires wider analysis")


def _baseline_inputs(current, start):
    rows = []
    for r in current.value("policy/entry_register_seeds"):
        if r.get("entry_offset") != start:
            continue
        if (
            r.get("kind") != "struct_ptr"
            or r.get("register") not in [f"A{n}" for n in range(7)]
            or not r.get("struct_name")
            or r.get("array_element_count")
            or r.get("array_length")
            or not r.get("note")
        ):
            raise ValueError("unsupported routine input domain")
        rows.append({"register": r["register"], "struct_name": r["struct_name"]})
    rows.sort(key=lambda r: r["register"])
    if not rows or len({r["register"] for r in rows}) != len(rows):
        raise ValueError("routine requires unique already accepted input roles")
    return rows


def save(
    current,
    *,
    start,
    end=None,
    enabled_registers=None,
    expected_revision,
    reset=False,
    fault=None,
):
    """Atomically select existing nominal source roles for one scalar routine.

    This does not change the global legacy input policy or infer shared storage
    facts. The explicit current source transform owns only field operands and
    their expression rows. Adding types, changing layouts, inferred caller
    inputs and call/alias effects require wider admission.
    """
    began = time.perf_counter()
    if expected_revision != current.revision:
        raise ValueError("stale routine input writer base")
    if type(start) is not int or not 0 <= start < len(current.raw):
        raise ValueError("invalid routine input entry")
    current._fresh_export_subject(current.original)
    current.authenticate_objects()
    views = current.value(GROUP) if GROUP in current.manifest["groups"] else []
    matches = [v for v in views if v["start"] == start]
    if len(matches) > 1:
        raise ValueError("ambiguous routine input owner")
    previous = matches[0] if matches else None
    if reset:
        if previous is None:
            raise ValueError("routine input view absent")
        end = previous["end"]
    if (
        type(end) is not int
        or not start < end <= len(current.raw)
        or end - start > 4096
    ):
        raise ValueError("invalid bounded routine range")
    units = _units(current, start, end)
    dependencies = _dependencies(current)
    if previous:
        if (
            previous["schema"] != SCHEMA
            or previous["end"] != end
            or previous["dependencies"] != dependencies
            or previous["current_units"] != units
        ):
            raise ValueError("changed routine dependencies require fresh admission")
        base_units, baseline = previous["base_units"], previous["baseline_inputs"]
    else:
        if any(v["start"] < end and v["end"] > start for v in views):
            raise ValueError("overlapping routine input view")
        base_units, baseline = units, _baseline_inputs(current, start)
    _control_preflight(current, base_units, start, end)
    if reset:
        requested = baseline
    else:
        if (
            not isinstance(enabled_registers, list)
            or enabled_registers != sorted(set(enabled_registers))
            or any(
                r not in [b["register"] for b in baseline] for r in enabled_registers
            )
        ):
            raise ValueError("enable only unique already accepted routine roles")
        requested = [r for r in baseline if r["register"] in enabled_registers]
    if requested == (previous["inputs"] if previous else baseline):
        raise ValueError("routine inputs already have requested state")
    dll, _ = _pin_decoder(current.manifest["header"]["backend_sha256"])
    native_started = time.perf_counter()
    native = _native(
        current.raw,
        base_units,
        current.value("policy/custom_structs"),
        baseline,
        requested,
        dll,
    )
    native_finished = time.perf_counter()
    owned = native["owned"]
    replacements = copy.deepcopy(base_units)
    for row, result in zip(replacements, native["instructions"], strict=True):
        if (row["source_offset"], row["source_size"]) != (
            result["source_offset"],
            result["source_size"],
        ):
            raise ValueError("native routine ownership changed")
        row["instruction_definition"] = result["instruction_definition"]
    accepted_expressions = current.value("source_globals/expressions")
    expressions = list(accepted_expressions)
    current_expressions = []
    for own in owned:
        matches = [
            e
            for e in expressions
            if e.get("kind") == 1
            and e.get("source_offset", 0) == own["offset"]
            and e.get("operand_index", 0) == own["operand_index"]
        ]
        # Existing branch/other-operand references are independent and retained.
        expected = next(
            (
                e
                for e in (previous["current_expressions"] if previous else matches)
                if e.get("source_offset", 0) == own["offset"]
                and e.get("operand_index", 0) == own["operand_index"]
            ),
            None,
        )
        if matches != ([] if expected is None else [expected]):
            raise ValueError("changed or ambiguous routine operand expression")
        if expected is not None:
            if expected.get("expression") != own["expression"]:
                raise ValueError("competing routine expression")
            expressions.remove(expected)
    base_expressions = (
        previous["base_expressions"]
        if previous
        else [
            e
            for e in accepted_expressions
            if any(
                e.get("kind") == 1
                and e.get("source_offset", 0) == o["offset"]
                and e.get("operand_index", 0) == o["operand_index"]
                for o in owned
            )
        ]
    )
    for own in owned:
        row = next(u for u in replacements if u["source_offset"] == own["offset"])
        ref = row["instruction_definition"]["encoding_operands"][own["operand_index"]][
            "symbol_ref"
        ]
        if ref.get("has_name"):
            if ref["name"] != own["expression"]:
                raise ValueError("unexpected native routine expression")
            expression = next(
                e
                for e in base_expressions
                if e.get("source_offset", 0) == own["offset"]
                and e.get("operand_index", 0) == own["operand_index"]
            )
            current_expressions.append(expression)
    # Keep only the ten/small owned expression positions, not a second copy
    # of the global table. Unrelated expression changes require re-admission.
    if previous:
        if (
            dc.sha(dc.canonical(accepted_expressions))
            != previous["current_expression_identity"]
        ):
            raise ValueError(
                "changed expression table requires undoing later source views or fresh routine admission"
            )
        base_positions = previous["base_expression_positions"]
        base_order = list(expressions)
        for ordinal, expression in base_positions:
            base_order.insert(ordinal, expression)
    else:
        base_order = accepted_expressions
        base_positions = [
            [n, e] for n, e in enumerate(base_order) if e in base_expressions
        ]
    enabled_keys = {
        (e.get("source_offset", 0), e.get("operand_index", 0))
        for e in current_expressions
    }
    owned_keys = {
        (e.get("source_offset", 0), e.get("operand_index", 0)) for e in base_expressions
    }
    expressions = [
        e
        for e in base_order
        if e.get("kind") != 1
        or (e.get("source_offset", 0), e.get("operand_index", 0)) not in owned_keys
        or (e.get("source_offset", 0), e.get("operand_index", 0)) in enabled_keys
    ]
    if previous:
        views.remove(previous)
    if requested == baseline:
        if replacements != base_units:
            raise ValueError("routine inverse differs from accepted baseline")
    else:
        views.append(
            {
                "schema": SCHEMA,
                "start": start,
                "end": end,
                "dependencies": dependencies,
                "baseline_inputs": baseline,
                "inputs": requested,
                "base_units": base_units,
                "current_units": replacements,
                "base_expressions": base_expressions,
                "current_expressions": current_expressions,
                "base_expression_positions": base_positions,
                "current_expression_identity": dc.sha(dc.canonical(expressions)),
                "native_dependencies": native["dependencies"],
            }
        )
        views.sort(key=lambda v: v["start"])
    pages = copy.deepcopy(rv._pages(current, "source_selections", start, end))
    group = current.manifest["groups"]["source_selections"]
    rows = (
        [r for _, chunk in pages for _, r in chunk]
        if group["kind"] == "paged-list"
        else pages[0][1]
    )
    changes = {u["source_offset"]: u for u in replacements}
    for row in rows:
        if row["source_offset"] in changes:
            replacement = changes[row["source_offset"]]
            row.clear()
            row.update(copy.deepcopy(replacement))
    prepared = time.perf_counter()
    if fault:
        fault("prepared")
    waiting = time.perf_counter()
    with current.store._lock(exclusive=True):
        acquired = time.perf_counter()
        if current.store._head_unlocked() != expected_revision:
            raise ValueError("stale routine input writer base")
        current._fresh_export_subject(current.original)
        current.authenticate_objects()
        manifest = copy.deepcopy(current.manifest)
        target = manifest["groups"]["source_selections"]
        if target["kind"] == "paged-list":
            for page, chunk in pages:
                target["chunks"][page].update(cc._put(current.store.root, chunk))
        else:
            target["object"] = cc._put(current.store.root, pages[0][1])
        manifest["groups"]["source_globals/expressions"] = cc._group(
            current.store.root, ["source_globals", "expressions"], expressions
        )
        if views:
            manifest["groups"][GROUP] = cc._group(current.store.root, [GROUP], views)
        else:
            manifest["groups"].pop(GROUP, None)
        manifest = cc._publish(current.store, manifest, fault=fault)
    saved = current._successor(manifest)
    saved.commit_profile = {
        "scope": "routine-source-inputs",
        "prepare_seconds": prepared - began,
        "native_seconds": native_finished - native_started,
        "native_nodes": native["nodes"],
        "owned_scalar_operands": len(owned),
        "changed_instruction_definitions": sum(
            before["instruction_definition"] != after["instruction_definition"]
            for before, after in zip(units, replacements, strict=True)
        ),
        "native_visits": native["visits"],
        "lock_wait_seconds": acquired - waiting,
        "lock_hold_seconds": time.perf_counter() - acquired,
        "request_to_save_seconds": time.perf_counter() - began,
        "whole_member_analysis_runs": 0,
        "source_plans": 0,
    }
    return saved
