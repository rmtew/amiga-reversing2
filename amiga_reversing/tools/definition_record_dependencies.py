"""Review-only record-use facts and shared native projection, not edit admission.

Both resolved and unresolved native observations are indexed. Absence of a
binding never means absence of a consumer. Input-state/control/alias closure is
reported separately; this module cannot certify it from a field-use list.

These observations cover existing typed roots, including field gaps. Failed
source-type lookups and the typed-flow/call graph are not captured here. An
empty selected subset never establishes absence of consumers.
"""

import ctypes as C
import tempfile
from collections import Counter
from pathlib import Path

from amiga_reversing.tools import definition_checkpoint as dc


class ProjectionInput(C.Structure):
    _fields_ = [
        ("effective_displacement", C.c_int32),
        ("struct_size", C.c_uint16),
        ("array_count", C.c_uint16),
        ("array_index", C.c_uint16),
        *[
            (n, C.c_uint8)
            for n in (
                "access_width",
                "memory_access",
                "enforce_row_footprint",
                "span_known",
            )
        ],
        ("base_cursor", C.c_int32),
    ]


class ProjectionResult(C.Structure):
    _fields_ = [
        ("field_displacement", C.c_int16),
        ("array_addend", C.c_int16),
        ("span_known", C.c_uint8),
        ("resolved", C.c_uint8),
        ("field_offset", C.c_int16),
        ("field_size", C.c_uint16),
        *[
            (n, C.c_char * 64)
            for n in ("root_struct_name", "owner_struct_name", "field_name")
        ],
        ("field_expression", C.c_char * 256),
    ]


def dependency_subject(document):
    """Bind disposable indexes to exact portable analysis inputs, not history.

    Adding these observations to the checkpoint must not create a circular
    self-revision. Comments currently invalidate conservatively too.
    """
    return dc.sha(
        dc.canonical(
            {
                k: document[k]
                for k in (
                    "schema",
                    "member",
                    "input",
                    "backend_sha256",
                    "context",
                    "policy",
                    "definitions",
                )
            }
        )
    )


def capture_record_uses(document, original, analysis):
    """One-time capture beside a clean native reference; no history or text scan.

    The caller must obtain analysis from that reference's artifact. The binding
    below prevents reusing it for another member/engine/policy, but is not a
    signature or an independent proof that an arbitrary report is genuine.
    """
    dc.validate(document, original)
    uses = []
    for section in analysis["sections"]:
        for category in (
            "recovered_platform_typed_accesses",
            "recovered_platform_unresolved_typed_accesses",
        ):
            for row in section.get(category, []):
                uses.append(
                    {
                        "section_index": section["section_index"],
                        "offset": row["offset"],
                        "operand_index": row["operand_index"],
                        "resolved": category == "recovered_platform_typed_accesses",
                        "root_struct_name": row.get("root_struct_name"),
                        "provenance_kind": row.get("type_provenance_kind_id"),
                        "provenance_section": row.get("type_provenance_section"),
                        "provenance_offset": row.get("type_provenance_offset"),
                        "input": row.get("record_projection_input"),
                        "classification": row.get("classification"),
                        "field_expression": row.get("field_expr"),
                    }
                )
    return {
        "schema": "record-projection-use-index-review-v1",
        "input": document["input"],
        "backend_sha256": document["backend_sha256"],
        "policy_sha256": document["admission_policy_sha256"],
        "reference_revision": document["revision"],
        "dependency_subject_sha256": dependency_subject(document),
        "analysis_sha256": dc.sha(dc.canonical(analysis)),
        "uses": sorted(
            uses,
            key=lambda r: (
                r["section_index"],
                r["offset"],
                r["operand_index"],
                r["resolved"],
            ),
        ),
        "dependency_closure": "not established; projection inputs are not the typed-state/control graph",
    }


def owner_candidates(index, document, original, *, section, start, end, struct_name):
    dc.validate(document, original)
    if (
        index.get("schema") != "record-projection-use-index-review-v1"
        or any(index.get(k) != document[k] for k in ("input", "backend_sha256"))
        or index.get("policy_sha256") != document["admission_policy_sha256"]
        or index.get("dependency_subject_sha256") != dependency_subject(document)
    ):
        raise ValueError("stale or mismatched record-use index")
    return select_owner_candidates(
        index,
        member_size=document["input"]["size"],
        section=section,
        start=start,
        end=end,
        struct_name=struct_name,
    )


def select_owner_candidates(index, *, member_size, section, start, end, struct_name):
    """Pure selection; callers authenticate and revision-bind its input first."""
    if not 0 <= start < end <= member_size or section != 0:
        raise ValueError("record owner outside authenticated member")
    candidates, blocked, frontiers = [], [], []
    counts = Counter(
        (u["section_index"], u["offset"], u["operand_index"]) for u in index["uses"]
    )
    for use in index["uses"]:
        origin = use["provenance_offset"]
        if use["root_struct_name"] == struct_name and use["provenance_kind"] != 12:
            frontiers.append(
                {**use, "reason": "same-type input without a static source origin"}
            )
        if (
            use["provenance_kind"] != 12
            or use["provenance_section"] != section
            or origin is None
            or not start <= origin < end
        ):
            continue
        q = use["input"]
        reason = None
        if counts[(use["section_index"], use["offset"], use["operand_index"])] != 1:
            reason = "ambiguous operand input contexts"
        elif use["root_struct_name"] != struct_name:
            reason = "competing source type"
        elif not q:
            reason = "missing fixed record projection input"
        elif not q["span_known"]:
            reason = "unproved memory span"
        elif q["provenance_truncated"] or q["provenance_conflicted"]:
            reason = "incomplete or merged provenance"
        elif q["base_cursor"] or q["array_index"] or origin != start:
            reason = "cursor/input-state invalidation required"
        if reason:
            blocked.append({**use, "reason": reason})
        else:
            candidates.append(use)
    return {
        "candidates": candidates,
        "blocked": blocked,
        "input_frontiers": frontiers,
        "status": "projection_only",
        "authoring_status": "wider_analysis_required",
        "missing_boundary": "closed typed-state, declaration and control dependencies, including uses without a surviving static origin",
    }


def project(policy, struct_name, queries, *, dll=None):
    """Batch through full analysis's C normalization/field resolver.

    A resolved field is not a proof of transfer containment, input-state
    preservation or edit admission; callers must retain those boundaries.
    """
    inputs = (ProjectionInput * len(queries))()
    for n, query in enumerate(queries):
        for name, field in ProjectionInput._fields_:
            value = query[name]
            if type(value) is not int or field(value).value != value:
                raise ValueError("projection input outside native scalar domain")
            setattr(inputs[n], name, value)
    outputs = (ProjectionResult * len(queries))()
    dll = dll or dc.cb._platform_file_dll(dc.ROOT)
    function = dll.platform_file_record_projection_batch
    function.argtypes = [
        C.c_char_p,
        C.c_char_p,
        C.POINTER(ProjectionInput),
        C.c_size_t,
        C.POINTER(ProjectionResult),
        C.POINTER(C.c_void_p),
    ]
    function.restype = C.c_int
    error = C.c_void_p()
    with tempfile.TemporaryDirectory(prefix="record-projection-") as folder:
        path = Path(folder) / "policy.json"
        path.write_bytes(dc.canonical(policy))
        try:
            if function(
                str(path).encode(),
                struct_name.encode(),
                inputs,
                len(inputs),
                outputs,
                C.byref(error),
            ):
                reason = (
                    C.string_at(error.value).decode()
                    if error.value
                    else "native projection refused"
                )
                raise ValueError(reason)
        finally:
            if error.value:
                dll.platform_file_free_text(error)
    return [
        {
            name: (
                getattr(row, name).decode()
                if issubclass(field, C.Array)
                else int(getattr(row, name))
            )
            for name, field in ProjectionResult._fields_
        }
        for row in outputs
    ]
