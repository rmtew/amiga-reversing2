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
from amiga_reversing.tools import definition_expression_ownership as eo
from amiga_reversing.tools import definition_record_view as rv
from amiga_reversing.tools import source_definition_records as sr
from amiga_reversing.tools.definition_revisions import _pin_decoder

GROUP = "source_routine_inputs"
SCHEMA = "scalar-routine-source-inputs-v1"
CALL_SCHEMA = "call-context-routine-source-inputs-v1"
LEGACY_REGION_SCHEMA = "accepted-region-call-input-v1"
PREVIOUS_REGION_SCHEMA = "accepted-region-call-input-v2"
REGION_SCHEMA = "accepted-region-call-input-v3"
SCHEMAS = (SCHEMA, CALL_SCHEMA, LEGACY_REGION_SCHEMA, PREVIOUS_REGION_SCHEMA, REGION_SCHEMA)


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


class CellInput(C.Structure):
    _fields_ = [
        ("source_section", C.c_uint32),
        ("source_offset", C.c_uint32),
        ("target_section", C.c_uint32),
        ("target_offset", C.c_uint32),
        ("struct_name", C.c_char_p),
    ]


class TypeImport(C.Structure):
    _fields_ = [("source_section", C.c_uint32), ("source_offset", C.c_uint32),
                ("state", C.c_uint8), ("struct_name", C.c_char_p),
                ("array_count", C.c_uint16), ("array_index", C.c_uint16), ("byte_cursor", C.c_int32)]


class AcceptedCall(C.Structure):
    _fields_=[('section',C.c_uint32),('entry',C.c_uint32),('function_summary_id',C.c_char_p)]


class Participant(C.Structure):
    _fields_=[('start',C.c_uint32),('end',C.c_uint32),('identity',C.c_char_p),
        ('independent_entry',C.c_uint8),('registers',C.POINTER(RegisterInput)),('register_count',C.c_size_t)]


class EntryInput(C.Structure):
    _fields_ = [
        ("identity", C.c_char_p),
        ("registers", C.POINTER(RegisterInput)),
        ("register_count", C.c_size_t),
        ("memory_unknown", C.c_uint8),
        ("stack_unknown", C.c_uint8),
        ("platform_unknown", C.c_uint8),
        ("cells", C.POINTER(CellInput)),
        ("cell_count", C.c_size_t),
        ("type_imports", C.POINTER(TypeImport)),
        ("type_import_count", C.c_size_t),
        ("call_targets", C.POINTER(sr.Instruction)),
        ("call_target_count", C.c_size_t),
        ("participants", C.POINTER(Participant)),
        ("participant_count", C.c_size_t),
    ]


def _native(raw, units, types, baseline, requested, dll, *, candidate_types=None, candidate_inputs=None):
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

    if candidate_types is not None:
        requested = baseline if candidate_inputs is None else candidate_inputs
    before, after = inputs(baseline), inputs(requested)
    source = C.create_string_buffer(raw, len(raw))
    output, error = C.c_void_p(), C.c_void_p()
    layout_change = candidate_types is not None
    f = dll.platform_file_routine_layout_definitions if layout_change else dll.platform_file_routine_source_definitions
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
    if layout_change:
        f.argtypes = f.argtypes[:5] + [C.c_char_p] + f.argtypes[5:]
    f.restype = C.c_int
    try:
        with tempfile.TemporaryDirectory(prefix="routine-source-inputs-") as folder:
            metadata = Path(folder) / "types.json"
            metadata.write_bytes(dc.canonical({"custom_structs": types}))
            args = [source, len(raw), definitions, len(units), str(metadata).encode()]
            if layout_change:
                candidate = Path(folder) / "candidate.json"
                candidate.write_bytes(dc.canonical({"custom_structs": candidate_types}))
                args.append(str(candidate).encode())
            args.extend([units[0]["source_offset"], units[-1]["source_offset"] + units[-1]["source_size"], before, len(before)])
            args.extend([after, len(after)])
            if f(*args, C.byref(output), C.byref(error)):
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


def _native_boundary(raw, units, policy, roots, dll, load_address=0, *, report=None, capture_storage=False, type_imports=()):
    """Admission only: ordinary solver proves a closed accepted control extent.

    No source projection or permission to edit call/memory effects is implied.
    """
    definitions=(sr.Instruction*len(units))(*(sr.instruction(u['instruction_definition']) for u in units))
    registers=(RegisterInput*len(roots))(*(RegisterInput(address_register=int(r['register'][1]),
        struct_name=r['struct_name'].encode(),alias_of=-1) for r in roots))
    output,error=C.c_void_p(),C.c_void_p();source=C.create_string_buffer(raw,len(raw))
    if report is not None:
        report['python_source_copy_bytes']+=len(raw)
        report['packed_instruction_definitions']+=len(units)
    if not hasattr(dll,'platform_file_routine_boundary'):
        raise ValueError('current engine lacks routine extent admission; retain wider fallback')
    name='platform_file_routine_storage_boundary' if capture_storage else 'platform_file_routine_boundary'
    if not hasattr(dll,name):raise ValueError('current engine lacks region storage boundary; retain wider fallback')
    if type_imports and not capture_storage:raise ValueError('type imports require explicit region storage boundary')
    states={'absent':0,'known':1,'unknown':2,'conflicting':3}
    imports=(TypeImport*len(type_imports))(*(TypeImport(**{**r,'state':states[r['state']],
        'struct_name':r.get('struct_name','').encode()}) for r in type_imports))
    function=getattr(dll,name)
    function.argtypes=[C.c_void_p,C.c_uint32,C.POINTER(sr.Instruction),C.c_size_t,C.c_char_p,
        C.c_uint32,C.c_uint32,C.POINTER(RegisterInput),C.c_size_t,C.c_uint32,
        C.POINTER(C.c_void_p),C.POINTER(C.c_void_p)]
    if capture_storage:function.argtypes=function.argtypes[:-2]+[C.POINTER(TypeImport),C.c_size_t]+function.argtypes[-2:]
    function.restype=C.c_int
    try:
        with tempfile.TemporaryDirectory(prefix='routine-extent-') as folder:
            metadata=Path(folder)/'policy.json';metadata.write_bytes(dc.native_policy_bytes(policy))
            if report is not None:report['native_c_calls']+=1
            args=[source,len(raw),definitions,len(units),str(metadata).encode(),units[0]['source_offset'],
                  units[-1]['source_offset']+units[-1]['source_size'],registers,len(roots),load_address]
            if capture_storage:args.extend([imports,len(imports)])
            if function(*args,C.byref(output),C.byref(error)):
                raise ValueError(C.string_at(error.value).decode() if error.value else 'routine extent refused')
        return json.loads(C.string_at(output.value))
    finally:
        if output.value:dll.platform_file_free_text(output)
        if error.value:dll.platform_file_free_text(error)


def _native_call(raw, units, types, roots, dll, entry_context=None, load_address=0, *, semantic_policy=None, definitions=None):
    if definitions is None:
        definitions = (sr.Instruction * len(units))(
            *(sr.instruction(u["instruction_definition"]) for u in units)
        )
    registers = (RegisterInput * len(roots))(
        *(
            RegisterInput(
                address_register=int(r["register"][1]),
                struct_name=r["struct_name"].encode(),
                alias_of=-1,
                has_source_origin=int("source_offset" in r),
                source_section=r.get("source_section", 0),
                source_offset=r.get("source_offset", 0),
            )
            for r in roots
        )
    )
    # Native consumes const bytes synchronously; the caller keeps raw alive.
    source = C.c_char_p(raw)
    output, error = C.c_void_p(), C.c_void_p()
    function = dll.platform_file_call_source_inputs
    function.argtypes = [
        C.c_void_p,
        C.c_uint32,
        C.POINTER(sr.Instruction),
        C.c_size_t,
        C.c_char_p,
        C.c_uint32,
        C.c_uint32,
        C.POINTER(RegisterInput),
        C.c_size_t,
        C.POINTER(C.c_void_p),
        C.POINTER(C.c_void_p),
    ]
    cells = None
    entry = None
    arguments = [registers, len(registers)]
    if entry_context is not None:
        cells = (CellInput * len(entry_context["cells"]))(
            *(
                CellInput(**{**c, "struct_name": c["struct_name"].encode()})
                for c in entry_context["cells"]
            )
        )
        entry = EntryInput(
            entry_context["identity"].encode(),
            registers,
            len(registers),
            1,
            1,
            1,
            cells,
            len(cells),
        )
        function = dll.platform_file_call_source_context
        function.argtypes = [
            C.c_void_p,
            C.c_uint32,
            C.POINTER(sr.Instruction),
            C.c_size_t,
            C.c_char_p,
            C.c_uint32,
            C.c_uint32,
            C.POINTER(EntryInput),
            C.c_uint32,
            C.POINTER(C.c_void_p),
            C.POINTER(C.c_void_p),
        ]
        arguments = [C.byref(entry), load_address]
    function.restype = C.c_int
    try:
        with tempfile.TemporaryDirectory(prefix="call-source-inputs-") as folder:
            metadata = Path(folder) / "types.json"
            metadata.write_bytes(dc.native_policy_bytes({"custom_structs": types} if semantic_policy is None else semantic_policy))
            if function(
                source,
                len(raw),
                definitions,
                len(units),
                str(metadata).encode(),
                units[0]["source_offset"],
                units[-1]["source_offset"],
                *arguments,
                C.byref(output),
                C.byref(error),
            ):
                raise ValueError(
                    C.string_at(error.value).decode()
                    if error.value
                    else "call input boundary refused"
                )
        return json.loads(C.string_at(output.value))
    finally:
        if output.value:
            dll.platform_file_free_text(output)
        if error.value:
            dll.platform_file_free_text(error)


_CALL_POLICY = sr.AcceptedCallBoundary.POLICY
_CALL_GLOBALS = ("labels", "declarations")


def _local_label_dependencies(rows, start, end, consumer=None):
    """Keep scope anchors globally and local labels in both checked ranges.

    Local labels inside the checked instruction range remain dependencies,
    including negative interior-boundary lookups. All nonlocal and malformed
    rows remain conservative dependencies. This does not filter references,
    declarations, type policy, or control-flow facts.
    """
    return [
        row
        for row in rows
        if not (
            isinstance(row.get("name"), str)
            and row["name"].startswith(".")
            and row["name"][1:].isascii()
            and row["name"][1:].isidentifier()
            and row.get("source_section_index", 0) == 0
            and type(row.get("source_offset")) is int
            and not start <= row["source_offset"] < end
            and not (consumer and consumer[0] <= row["source_offset"] < consumer[1])
        )
    ]


def _call_subject(
    header, policy, definitions, globals_, units, *, version=2, consumer=None
):
    """The legacy content read set; never history or a solver packet."""
    if version not in (1, 2, 4):
        raise ValueError("unsupported legacy call fingerprint version")
    if not units:
        raise ValueError("call context requires accepted producer instructions")
    return dc.sha(
        dc.canonical(
            {
                "binding": {
                    k: header[k] for k in (("member", "input", "backend_sha256", "context", *(("disk_owner_binding",) if "disk_owner_binding" in header else ())) if version==4 else ("input", "backend_sha256", "context"))
                },
                **({"subject_model":"portable-accepted-call-claims-v1"} if version==4 else {}),
                "policy": {k: policy.get(k, []) for k in _CALL_POLICY},
                "definitions": definitions,
                "globals": {
                    k: _local_label_dependencies(
                        globals_.get(k, []),
                        units[0]["source_offset"],
                        units[-1]["source_offset"] + units[-1]["source_size"],
                        consumer,
                    )
                    if k == "labels" and version in (2,4)
                    else globals_.get(k, [])
                    for k in _CALL_GLOBALS
                },
                "producer": [
                    {
                        k: u[k]
                        for k in (
                            "kind",
                            "source_offset",
                            "source_size",
                            "instruction_definition",
                        )
                    }
                    for u in units
                ],
            }
        )
    )


def _call_subject_version(schema):
    versions = {
        "nominal-direct-call-source-context-v1": 1,
        "nominal-direct-call-source-context-v2": 2,
        "nominal-direct-call-source-context-v3": 2,
        "nominal-direct-call-source-context-v4": 3,
    }
    if schema not in versions:
        raise ValueError("incompatible call source-input schema")
    return versions[schema]


def _call_group_names(names):
    return sorted(
        name
        for name in names
        if name.startswith("definitions/")
        or name
        in [*("policy/" + k for k in _CALL_POLICY), "source_globals/declarations"]
    )


def _component_call_subject(header, groups, labels, units, consumer):
    if not units:
        raise ValueError("call context requires accepted producer instructions")
    return dc.sha(
        dc.canonical(
            {
                "schema": "call-source-component-subject-v1",
                "component_schema": cc.SCHEMA,
                "page_bytes": cc.PAGE,
                "binding": {
                    k: header[k] for k in ("input", "backend_sha256", "context")
                },
                "groups": {k: groups[k] for k in _call_group_names(groups)},
                # Keep the same narrow local-label exclusion as v2/v3; neither a
                # whole labels component nor a page may hide a new in-range label.
                "labels": _local_label_dependencies(
                    labels,
                    units[0]["source_offset"],
                    units[-1]["source_offset"] + units[-1]["source_size"],
                    consumer,
                ),
                "producer": [
                    {
                        k: u[k]
                        for k in (
                            "kind",
                            "source_offset",
                            "source_size",
                            "instruction_definition",
                        )
                    }
                    for u in units
                ],
            }
        )
    )


def _document_component_call_subject(document, units, consumer):
    # The pure layout function is shared with import; this wider work belongs
    # to portable snapshot validation, never the ordinary edit path.
    values = {
        **{
            "policy/" + k: v for k, v in document["policy"].items() if k in _CALL_POLICY
        },
        **{"definitions/" + k: v for k, v in document["definitions"].items()},
        "source_globals/declarations": document["source_globals"]["declarations"],
    }
    groups = {k: cc._group_identity(k.split("/"), v) for k, v in values.items()}
    return _component_call_subject(
        document, groups, document["source_globals"]["labels"], units, consumer
    )


def _current_call_subject(current, units, *, version=2, consumer=None):
    if version == 3:
        return _component_call_subject(
            current.manifest["header"],
            current.manifest["groups"],
            current._borrow_value("source_globals/labels"),
            units,
            consumer,
        )
    policy = {
        k: current._borrow_value("policy/" + k)
        if "policy/" + k in current.manifest["groups"]
        else []
        for k in _CALL_POLICY
    }
    definitions = {
        k.split("/", 1)[1]: current._borrow_value(k)
        for k in current.manifest["groups"]
        if k.startswith("definitions/")
    }
    globals_ = {k: current._borrow_value("source_globals/" + k) for k in _CALL_GLOBALS}
    return _call_subject(
        current.manifest["header"],
        policy,
        definitions,
        globals_,
        units,
        version=version,
        consumer=consumer,
    )


def _call_range(current, request):
    if (
        not isinstance(request, dict)
        or set(request) != {"start", "site"}
        or any(type(request[k]) is not int for k in request)
        or not 0 <= request["start"] < request["site"] < len(current.raw)
        or request["site"] - request["start"] > 4096
    ):
        raise ValueError("invalid bounded call producer")
    return request["start"], request["site"]


def _call_units(current, request):
    start, site = _call_range(current, request)
    units = _units(current, start, site)
    calls = [
        u
        for u in rv._rows(current, "source_selections", site, site + 1)
        if u["source_offset"] == site and u["kind"] == "instruction"
    ]
    if len(calls) != 1:
        raise ValueError("call site requires one accepted instruction")
    call = _units(current, site, site + calls[0]["source_size"])
    _control_preflight(current, units, start, site)
    return [*units, *call]


def _derive_call(
    current,
    request,
    start,
    end,
    baseline,
    types,
    dll,
    entry_context=None,
    prepare_call=None,
):
    if current.manifest["header"]["context"]["platform"] != "amiga-raw":
        raise ValueError("call source-input view requires one raw Amiga member")
    from .definition_owned_program import present
    portable=present(current)
    if prepare_call is None:
        units = _call_units(current, request)
        subject = None
    else:
        units, subject = prepare_call(request, version=4 if portable else 3)
    # Store the checked coordinates, not a caller-owned mutable request dict.
    request = {"start": units[0]["source_offset"], "site": units[-1]["source_offset"]}
    producer_end = units[-1]["source_offset"] + units[-1]["source_size"]
    if request["start"] < end and start < producer_end:
        raise ValueError("recursive/overlapping call context requires wider admission")
    entry = None
    if entry_context is not None:
        from amiga_reversing.tools import definition_entry_cells as ec

        entry = ec.validate_current(current, entry_context, request["start"])
        roots = entry_context["roots"]
    else:
        roots = _baseline_inputs(current, request["start"])
    began = time.perf_counter()
    # New primary entries bind portable, owner-qualified accepted values.
    # Existing non-primary v4 proofs keep their original physical subject;
    # neither this provider nor readback silently refreshes an old proof.
    native = sr.AcceptedCallBoundary.current(
        current, units, (start, end), roots=roots, entry_context=entry
    ).solve(current.raw, dll)
    seconds = time.perf_counter() - began
    if native["target"] != start:
        raise ValueError("selected call does not target the source routine")
    declared = {r["register"]: r["struct_name"] for r in baseline}
    requested = []
    for row in native["inputs"]:
        if row["register"] not in declared:
            continue  # Unclaimed roles are not new callee type declarations.
        if declared[row["register"]] != row["struct_name"]:
            raise ValueError("call input type conflicts with accepted callee role")
        requested.append(row)
    if subject is None:
        subject = _current_call_subject(
            current, units, consumer=(start, end), version=4 if portable else 3
        )
    context = {
        "schema": "nominal-direct-call-source-context-v4",
        **({"subject_model":"portable-accepted-call-claims-v1"} if portable else {}),
        **({"entry_cells": copy.deepcopy(entry_context)} if entry_context else {}),
        "request": request,
        "producer_end": producer_end,
        "target": start,
        "root_inputs": roots,
        "inputs": requested,
        "subject_sha256": subject,
        "native_dependencies": native["dependencies"],
    }
    return (
        requested,
        context,
        {
            "call_input_native_seconds": seconds,
            "call_input_nodes": native["nodes"],
            "call_input_visits": native["visits"],
            "accepted_call_boundary": native["accepted_boundary_work"],
        },
    )


def validate_call_contexts(document):
    """Import/export rejects stale dependencies, without re-solving a routine."""
    views = document.get(GROUP, [])
    if not isinstance(views, list) or any(not isinstance(v, dict) for v in views):
        raise ValueError("incompatible routine source-input definitions")
    for view in views:
        if view.get('schema') in (REGION_SCHEMA,PREVIOUS_REGION_SCHEMA,LEGACY_REGION_SCHEMA):
            from .definition_region_storage import validate_context_output
            try:validate_context_output(document, view)
            except (KeyError,TypeError,ValueError) as error:
                raise ValueError('stale or incompatible accepted region call context') from error
            continue
        context = view.get("call_context")
        if context is None:
            if view.get("schema") == CALL_SCHEMA:
                raise ValueError("call source-input context is missing")
            continue
        if view.get("schema") != CALL_SCHEMA:
            raise ValueError("incompatible call source-input schema")
        try:
            if document["context"]["platform"] != "amiga-raw":
                raise ValueError("unsupported call source-input platform")
            request = context["request"]
            if (
                not isinstance(request, dict)
                or set(request) != {"start", "site"}
                or any(type(request[k]) is not int for k in request)
                or not 0
                <= request["start"]
                < request["site"]
                < document["input"]["size"]
            ):
                raise ValueError("invalid producer range")
            units = sorted(
                (
                    u
                    for u in document["source_selections"]
                    if request["start"] <= u["source_offset"] <= request["site"]
                ),
                key=lambda u: u["source_offset"],
            )
            version = _call_subject_version(context["schema"])
            if "subject_model" in context:
                if context["subject_model"]!="portable-accepted-call-claims-v1":raise ValueError("unknown accepted call subject model")
                version=4
            subject = (
                _document_component_call_subject(
                    document, units, (view["start"], view["end"])
                )
                if version == 3
                else _call_subject(
                    document,
                    document["policy"],
                    document["definitions"],
                    document["source_globals"],
                    units,
                    consumer=(view["start"], view["end"]),
                    version=version,
                )
            )
            entry_cells = context.get("entry_cells")
            entry = None
            if context["schema"] == "nominal-direct-call-source-context-v3" or (
                context["schema"] == "nominal-direct-call-source-context-v4"
                and "entry_cells" in context
            ):
                from amiga_reversing.tools import definition_entry_cells as ec

                entry = ec.validate(document, entry_cells, request["start"])
                roots = entry_cells["roots"]
            else:
                if entry_cells is not None:
                    raise ValueError("unexpected entry cells")
                roots = _baseline_inputs_rows(
                    document["policy"].get("entry_register_seeds", []), request["start"]
                )
            # Same typed input/contiguous-boundary contract as the current
            # producer. Keep legacy subject validation above unchanged: a new
            # input value does not migrate a persisted physical proof.
            boundary = sr.AcceptedCallBoundary.document(
                document, units, (view['start'], view['end']), roots=roots, entry_context=entry)
            cursor = boundary.value['producer'][-1]['source_offset'] + boundary.value['producer'][-1]['source_size']
            valid = (
                bool(units)
                and units[0]['source_offset'] == request['start']
                and units[-1]["source_offset"] == request["site"]
                and context["producer_end"] == cursor
                and not (request["start"] < view["end"] and view["start"] < cursor)
                and context["root_inputs"] == roots
                and context["schema"]
                in (
                    "nominal-direct-call-source-context-v1",
                    "nominal-direct-call-source-context-v2",
                    "nominal-direct-call-source-context-v3",
                    "nominal-direct-call-source-context-v4",
                )
                and context["target"] == view["start"]
                and context["inputs"] == view["inputs"]
                and context["subject_sha256"] == subject
            )
        except KeyError, TypeError, ValueError:
            valid = False
        if not valid:
            raise ValueError("stale or incompatible call source-input context")


def _dependencies(current, start=None, end=None):
    result = {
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
    if start is not None:
        result["local_label_range"] = [start, end]
        result["definitions"]["source_globals/labels"] = _local_label_dependencies(
            current.value("source_globals/labels"), start, end
        )
    return result


def _checked_units(units,start,end):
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


def _units(current, start, end):
    units = sorted(
        (
            u
            for u in rv._rows(current, "source_selections", start, end)
            if start <= u["source_offset"] < end
        ),
        key=lambda u: u["source_offset"],
    )
    units=_checked_units(units,start,end)
    if 'source_globals/symbol_program' in current.manifest['groups']:
        from .source_symbol_program import selected
        units=copy.deepcopy(units)
        for row in units:
            row['instruction_definition']=selected(current,4,row['source_symbol_row'],instruction=row['instruction_definition'])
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


def _baseline_inputs_rows(seeds, start):
    rows = []
    for r in seeds:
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


def _baseline_inputs(current, start):
    return _baseline_inputs_rows(current.value("policy/entry_register_seeds"), start)


def save(
    current,
    *,
    start,
    end=None,
    enabled_registers=None,
    from_call=None,
    entry_context=None,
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
    if entry_context is not None and (from_call is None or reset):
        raise ValueError("entry cells require an explicit call context")
    if expected_revision != current.revision:
        raise ValueError("stale routine input writer base")
    if type(start) is not int or not 0 <= start < len(current.raw):
        raise ValueError("invalid routine input entry")
    current._fresh_export_subject(current.original)
    current.authenticate_objects()
    expression_owners = eo.Transaction(current)
    views = expression_owners.view_groups[GROUP]
    matches = [v for v in views if v["start"] == start]
    if len(matches) > 1:
        raise ValueError("ambiguous routine input owner")
    previous = matches[0] if matches else None
    if previous and previous.get('schema') in (REGION_SCHEMA,PREVIOUS_REGION_SCHEMA,LEGACY_REGION_SCHEMA):
        raise ValueError('accepted region entry inputs use the normal definition reducer; legacy source-view writer is migration-only')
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
    dependencies = (
        _dependencies(current, start, end)
        if previous is None or "local_label_range" in previous["dependencies"]
        else _dependencies(current)
    )
    if previous:
        if (
            previous["schema"] not in SCHEMAS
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
    dll, _ = _pin_decoder(current.manifest["header"]["backend_sha256"])
    types = current.value("policy/custom_structs")
    call_profile = {}
    # One request, one immutable parent. Share only source preparation and its
    # exact fingerprint, never derived roles/effects or a prior save's result.
    prepared_calls = {}
    preparation_profile = {
        "call_preparation_count": 0,
        "call_preparation_reuses": 0,
        "call_producer_preflight_seconds": 0.0,
        "call_subject_seconds": 0.0,
    }

    def prepare_call(request, version=2):
        source_start, site = _call_range(current, request)  # even on a reuse
        key = (source_start, site, version)
        if key in prepared_calls:
            preparation_profile["call_preparation_reuses"] += 1
            return prepared_calls[key]
        began = time.perf_counter()
        call_units = _call_units(current, request)
        producer_end = call_units[-1]["source_offset"] + call_units[-1]["source_size"]
        if source_start < end and start < producer_end:
            raise ValueError(
                "recursive/overlapping call context requires wider admission"
            )
        fingerprint_started = time.perf_counter()
        subject = _current_call_subject(
            current, call_units, consumer=(start, end), version=version
        )
        preparation_profile["call_producer_preflight_seconds"] += (
            fingerprint_started - began
        )
        preparation_profile["call_subject_seconds"] += (
            time.perf_counter() - fingerprint_started
        )
        preparation_profile["call_preparation_count"] += 1
        prepared_calls[key] = (call_units, subject)
        return call_units, subject

    if previous and previous.get("call_context"):
        old_context = previous["call_context"]
        _, subject = prepare_call(
            old_context["request"],
            version=4 if old_context.get("subject_model")=="portable-accepted-call-claims-v1" else _call_subject_version(old_context["schema"]),
        )
        if old_context["subject_sha256"] != subject:
            raise ValueError("changed call dependencies require fresh admission")
    call_context = None
    if reset:
        requested = baseline
    elif from_call is not None:
        if enabled_registers is not None:
            raise ValueError("call-derived roles cannot be overridden manually")
        requested, call_context, call_profile = _derive_call(
            current,
            from_call,
            start,
            end,
            baseline,
            types,
            dll,
            entry_context,
            prepare_call=prepare_call,
        )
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
    if requested == (previous["inputs"] if previous else baseline) and call_context == (
        previous.get("call_context") if previous else None
    ):
        raise ValueError("routine inputs already have requested state")
    native_started = time.perf_counter()
    native = _native(
        current.raw,
        base_units,
        types,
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
        from .source_identifier_records import adopt_instruction
        adopt_instruction(row,result)
    locations = [(1, 0, own["offset"], own["operand_index"]) for own in owned]
    base_expressions = expression_owners.rows(locations)
    base_by_key = {eo.key(row): row for row in base_expressions}
    current_expressions = []
    for own, location in zip(owned, locations, strict=True):
        expression = base_by_key[location]
        if expression.get("expression") != own["expression"]:
            raise ValueError("competing routine expression")
        row = next(u for u in replacements if u["source_offset"] == own["offset"])
        ref = row["instruction_definition"]["encoding_operands"][own["operand_index"]][
            "symbol_ref"
        ]
        if ref.get("has_name"):
            if ref["name"] != own["expression"]:
                raise ValueError("unexpected native routine expression")
            current_expressions.append(expression)
    expression_owner = eo.owner_id("routine", start, end)
    if requested == baseline and call_context is None:
        expression_owners.release(expression_owner)
    else:
        expression_owners.replace(
            expression_owner, start, end, locations, current_expressions
        )
    if previous:
        views.remove(previous)
    if requested == baseline and call_context is None:
        if replacements != base_units:
            raise ValueError("routine inverse differs from accepted baseline")
    else:
        views.append(
            {
                "schema": CALL_SCHEMA if call_context else SCHEMA,
                "start": start,
                "end": end,
                "dependencies": dependencies,
                "baseline_inputs": baseline,
                "inputs": requested,
                "base_units": base_units,
                "current_units": replacements,
                "expression_owner": expression_owner,
                "native_dependencies": native["dependencies"],
                **({"call_context": call_context} if call_context else {}),
            }
        )
        views.sort(key=lambda v: v["start"])
    from . import definition_owned_program as primary
    if primary.present(current):
        # Entry admission changes a complete accepted context, not a legacy
        # source page. Use the existing wider preparer and atomic publisher;
        # this one-time entry operation makes no bounded-work claim.
        expression_owners._validate_views()
        document=current.document()
        changes={u['source_offset']:u for u in replacements}
        document['source_selections']=[changes.get(u['source_offset'],u) if u['section_index']==0 else u
            for u in document['source_selections']]
        document['source_globals']['expressions']=expression_owners.materialize()
        for name,value in {eo.GROUP:expression_owners.state(),**expression_owners.view_groups}.items():
            if value:document[name]=value
            else:document.pop(name,None)
        document['source_definition_admission_sha256']=dc.sha(dc.canonical({k:document[k]
            for k in ('source_globals','source_selections','source_presentation')}))
        bodies=primary.owned_body_proof(document)
        removed={name for name in (*eo.VIEW_GROUPS,eo.GROUP) if name in current.manifest['groups'] and name not in document}
        prepared=current.prepare_update(dc.seal(document),owned_bodies=bodies,remove_groups=removed)
        prepared.fault=fault
        saved=prepared.commit()
        saved.commit_profile.update(scope='accepted-routine-entry',native_nodes=native['nodes'],native_visits=native['visits'],
            whole_member_analysis_runs=0,source_plans=0,**call_profile,**preparation_profile)
        return saved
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
        expression_owners.write(current, manifest)
        manifest = cc._publish(current.store, manifest, fault=fault)
    released = time.perf_counter()
    saved = current._successor(manifest)
    successor_ready = time.perf_counter()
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
        "lock_hold_seconds": released - acquired,
        "successor_reopen_seconds": successor_ready - released,
        "request_to_save_seconds": time.perf_counter() - began,
        **call_profile,
        **preparation_profile,
        "whole_member_analysis_runs": 0,
        "source_plans": 0,
    }
    return saved
