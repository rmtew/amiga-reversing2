"""Opt-in review prototype. Flat current definitions, never a production Restore mode.

The v1 seam persists code/fact admission, not text, bytes or a native cache.
Inspect reads those definitions and decodes only a queried instruction. Export
here still uses the explicit broad typed/source-analysis fallback. The separate
review-only source_definition_records consumer accepts complete captured source
definitions and uses the same emitter without analysis. Git supplies durable edit history; checkpoint files are complete current values.
"""

from __future__ import annotations

import argparse
import copy
import ctypes as C
import hashlib
import json
import os
import tempfile
import time
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path

from amiga_reversing.disasm import c_backend as cb

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "restore-current-definitions-review-v1"
_CODEC_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
U8, U16, U32, SIZE = C.c_uint8, C.c_uint16, C.c_uint32, C.c_size_t


class Fact(C.Structure):
    _fields_ = [
        ("kind", U8),
        ("confidence", U8),
        ("section_index", SIZE),
        ("offset", U32),
        ("reason", U32),
        ("code_start_evidence_kind", U32),
        ("has_runtime_address", U8),
        ("has_sink_address", U8),
        ("runtime_kind", U8),
        ("reserved", U8),
        ("runtime_address", U32),
        ("sink_address", U32),
        ("source_section_index", SIZE),
        ("source_offset", U32),
        ("target_section_index", SIZE),
        ("target_offset", U32),
        ("target_addend", C.c_int64),
        ("size", U32),
        ("platform_record_kind", U32),
        ("anchor_kind", U32),
    ]


class Label(C.Structure):
    _fields_ = [("section_index", SIZE), ("offset", U32), ("confidence", U8)]


class Span(C.Structure):
    _fields_ = [("section_index", U32), ("offset", U32), ("size", U32)]


class Dispatch(C.Structure):
    _fields_ = [
        ("table_section_index", SIZE),
        ("table_offset", U32),
        ("table_size", U32),
        ("base_section_index", SIZE),
        ("base_offset", U32),
        ("consumer_section_index", SIZE),
        ("consumer_offset", U32),
        ("producer_section_index", SIZE),
        ("producer_offset", U32),
        ("producer_operand_index", U16),
        ("has_producer", U8),
        ("entry_size", U8),
    ]


class Facts(C.Structure):
    _fields_ = (
        [
            ("arena", C.c_void_p),
            ("facts", C.POINTER(Fact)),
            ("fact_count", SIZE),
            ("fact_capacity", SIZE),
            ("label_requests", C.POINTER(Label)),
            ("label_request_count", SIZE),
            ("label_request_capacity", SIZE),
        ]
        + [
            (k, U32)
            for k in [
                "code_start_count",
                "code_accepted_count",
                "xref_count",
                "relocation_ref_count",
                "relocation_anchor_count",
                "runtime_address_ref_count",
                "runtime_address_range_count",
                "platform_media_transfer_count",
                "data_span_count",
                "violation_count",
            ]
        ]
        + [
            ("relative_dispatches", C.POINTER(Dispatch)),
            ("relative_dispatch_count", SIZE),
            ("relative_dispatch_capacity", SIZE),
        ]
    )


Sink = C.CFUNCTYPE(
    C.c_int, C.POINTER(Facts), C.POINTER(Span), SIZE, C.POINTER(Label), SIZE, C.c_void_p
)


class SourceSelection(C.Structure):
    _fields_ = [
        ("section_index", U32),
        ("source_offset", U32),
        ("source_size", U32),
        ("kind", U8),
        ("structured_owner", C.c_void_p),
        ("relocation", C.c_void_p),
        ("source_section", C.c_void_p),
        ("instruction", C.c_void_p),
    ]


SelectionSink = C.CFUNCTYPE(C.c_int, C.POINTER(SourceSelection), C.c_void_p)


# Native observation kinds are snapshots, not the dependency closure proof.
# Any source composition that cannot recompute them must withdraw them.
OPTIONAL_MODEL_OBSERVATIONS = frozenset((11, 12, 13))


class Dependency(C.Structure):
    _fields_ = [('kind', U8), ('section', U32), ('consumer', U32), ('target_section', U32),
                ('target', U32), ('width', U16), ('resolved_type', U16), ('displacement', C.c_int32),
                ('name', C.c_char_p), ('array_count', U16), ('array_index', U16), ('byte_cursor', C.c_int32),
                ('result_name', C.c_char_p), ('base_register', U8), ('register_index', U8),
                ('field_value_kind', U8), ('field_size', U16), ('origin_kind', U8),
                ('origin_base_register', U8), ('provenance_kind', U8), ('origin_displacement', C.c_int32),
                ('producer_offset', U32), ('has_source_root', U8), ('pointer_value_known', U8),
                ('hardware_input_available',U8), ('hardware_inputs_json',C.c_char_p),
                ('semantic_inputs_json',C.c_char_p)]


DependencySink = C.CFUNCTYPE(C.c_int, C.c_void_p, C.POINTER(Dependency))


class OutputOwnership(C.Structure):
    _fields_=[(name,U32) for name in ('version','complete','section','start','end')]+[(name,SIZE) for name in ('fact_count','label_request_count')]

OwnershipSink=C.CFUNCTYPE(C.c_int,C.POINTER(OutputOwnership),C.c_void_p)


class IO(C.Structure):
    _fields_ = [
        ("facts", C.POINTER(Facts)),
        ("spans", C.POINTER(Span)),
        ("span_count", SIZE),
        ("labels", C.POINTER(Label)),
        ("label_count", SIZE),
        ("capture", Sink),
        ("user", C.c_void_p),
        ('dependencies', DependencySink),
        ('reconcile_control', U8),
        ('data_only', U8),
        ('control_output_owned',U8),
        ('capture_ownership',OwnershipSink),
    ]


def _portable_mapping(value):
    # Immutable current-definition maps expose the same portable JSON values;
    # enumeration remains explicit, never a hidden persistence cache.
    from collections.abc import Mapping
    if isinstance(value, Mapping):
        return dict(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=_portable_mapping
    ).encode()


def native_policy_bytes(policy,owner=None):
    from amiga_reversing.disasm.authored_subjects import native_policy
    return canonical(native_policy(policy,owner))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def records(pointer, count, cls):
    return [
        {name: int(getattr(pointer[i], name)) for name, _ in cls._fields_}
        for i in range(count)
    ]


def _validate_rows(cls, rows):
    # Validate the same scalar wire domain without allocating native arrays.
    # These are schema constants, not a cache of project analysis.
    schema = []
    for name, field in cls._fields_:
        bits = C.sizeof(field) * 8
        signed = field(-1).value == -1
        schema.append(
            (
                name,
                -(1 << (bits - 1)) if signed else 0,
                (1 << (bits - 1 if signed else bits)) - 1,
            )
        )
    names = {name for name, _, _ in schema}
    for row in rows:
        if set(row) != names:
            raise ValueError("definition record schema mismatch")
        for name, low, high in schema:
            value = row[name]
            if type(value) is not int or not low <= value <= high:
                raise ValueError("definition integer out of range")


def _array(cls, rows):
    _validate_rows(cls, rows)
    return (cls * len(rows))(*(cls(**row) for row in rows))


def seal(document):
    doc = dict(document)
    doc.pop("revision", None)
    return {**doc, "revision": sha(canonical(doc))}


def validate(document, original, *, expected_revision=None):
    if hashlib.sha256(Path(__file__).read_bytes()).hexdigest() != _CODEC_SHA256:
        raise ValueError("checkpoint tooling changed; restart the process")
    if any(k.startswith(("AMIGA_REVERSING_", "M68K_")) for k in os.environ):
        raise ValueError("prototype requires default source-analysis settings")
    if document.get("schema") != SCHEMA:
        raise ValueError("incompatible definition schema")
    if document != seal(document) or (
        expected_revision and document["revision"] != expected_revision
    ):
        raise ValueError("stale or modified definition checkpoint")
    if document.get("admission_policy_sha256") != sha(canonical(document["policy"])):
        raise ValueError(
            "policy edit requires fresh admission analysis; local invalidation not implemented"
        )
    raw = Path(original).read_bytes()
    if {"size": len(raw), "sha256": sha(raw)} != document["input"]:
        raise ValueError("original input bytes do not match checkpoint")
    if cb.native_backend_identity(ROOT)["sha256"] != document["backend_sha256"]:
        raise ValueError("incompatible native backend")
    validate_definition_rows(document, raw)
    return raw


def require_data_only_policy(policy):
    """Explicit data declarations cannot grant an executable entry implicitly.

    This is the same policy contract for admission and contribution replacement;
    an unclassified entity is unknown, not an empty code contribution.
    """
    if (policy.get('seeded_code_entrypoints') or policy.get('seeded_code_labels') or
            any(row.get('type') != 'data' for row in policy.get('seeded_entities', []))):
        raise ValueError('data-only current owner requires explicit data declarations; code claims require data-to-code owner admission')


def validate_definition_rows(document, raw):
    """Shared row/domain and interior-label guards, after envelope authentication."""
    defs = document["definitions"]
    if document['context'].get('entry_address') is None and (defs['spans'] or any(
            r['kind'] in (1,2) for r in defs['facts'])):
        raise ValueError('data-only current owner cannot contain executable roots or instructions')
    if document['context'].get('entry_address') is None:
        require_data_only_policy(document['policy'])
    for name, cls in [
        ("facts", Fact),
        ("label_requests", Label),
        ("relative_dispatches", Dispatch),
        ("spans", Span),
        ("labels", Label),
    ]:
        _validate_rows(cls, defs[name])
    spans = sorted(defs["spans"], key=lambda x: (x["section_index"], x["offset"]))
    end = 0
    for row in spans:
        if (
            row["section_index"] != 0
            or row["size"] < 2
            or row["offset"] < end
            or row["offset"] + row["size"] > len(raw)
        ):
            raise ValueError("invalid or overlapping instruction span")
        end = row["offset"] + row["size"]
    starts = [s["offset"] for s in spans]
    for fact in defs["facts"]:
        if fact["section_index"] != 0 or fact["offset"] > len(raw):
            raise ValueError("fact outside authenticated source owner")
    for label in [*defs["labels"], *defs["label_requests"]]:
        if label["section_index"] != 0 or label["offset"] > len(raw):
            raise ValueError("invalid label binding")
        i = bisect_right(starts, label["offset"]) - 1
        if (
            label["confidence"] >= 3
            and i >= 0
            and spans[i]["offset"]
            < label["offset"]
            < spans[i]["offset"] + spans[i]["size"]
        ):
            raise ValueError("required interior label invalidates accepted instruction")


def open_artifact(
    document, original, *, capture=False, capture_source_selections=False
):
    """Only direct native policy parsing; no target, history, server or package input."""
    return _construct_artifact(document, original, capture=capture,
                               capture_source_selections=capture_source_selections, reconcile_only=False)


def reconcile_artifact(document, original, *, control=False, runtime_views=False, canonical_output=False, accepted_preimage=None, accepted_inputs=None):
    """Recompute accepted-CFG decisions, or current-root closure; no text/listing build.

    This is explicitly wider semantic work, not ordinary reopen/view/export.
    The caller must reconcile its result and commit against an exact parent.
    """
    if accepted_preimage is not None:
        if control or runtime_views or canonical_output:
            raise ValueError('accepted caller/body generation cannot replace wider control or canonical admission')
        from .source_definition_records import reconcile_owned_binding
        from .definition_type_scopes import native_allocation_snapshot,WiderAnalysisRequired
        if accepted_inputs is not None:
            from .definition_physical_policy import AcceptedPhysicalBinding
            if type(accepted_inputs) is not AcceptedPhysicalBinding:
                raise ValueError('unknown accepted physical input contract')
        raw=validate(document,original) if accepted_inputs is None else accepted_inputs.raw
        dll=cb._platform_file_dll(ROOT);allocation=native_allocation_snapshot(dll);started=time.perf_counter()
        try:result,work=reconcile_owned_binding(accepted_preimage,document,raw,dll,accepted_inputs=accepted_inputs)
        except WiderAnalysisRequired as refusal:
            after=native_allocation_snapshot(dll)
            refusal.accepted_program_attempt={'seconds':time.perf_counter()-started,
                'native_allocation_instrumentation':bool(after.enabled),
                'native_allocation_calls':after.calls-allocation.calls if after.enabled else None,
                'native_allocation_requested_bytes':after.requested_bytes-allocation.requested_bytes if after.enabled else None,
                'published':False,'reason':str(refusal)}
            raise
        class AcceptedGeneration:
            # Accepted outputs own their values. Immutable code/control input
            # and resettable solve scratch belong to this operation's frame;
            # publication releases them before durable staging.
            _definition_profile={'scope':work['scope'],'accepted_program_work':work,
                'listing_rows_built':work['listing_rows_built'],
                'native_profile':{'control_discovery_seconds':0,'control_read_proof_passes':0,
                    'preview_source_bytes':work['source_text_bytes']}}
            def close(self):pass
        return AcceptedGeneration(),{'accepted_program_replacement':result},work['seconds']
    artifact, captured, elapsed = _construct_artifact(
        document, original, capture=False, capture_source_selections=True, reconcile_only=True,
        reconcile_control=2 if runtime_views else control, canonical_output=canonical_output)
    try:
        summary, profile = artifact.summary_payload()
        native = profile['facts_v2']
        if (summary['total_rows'] != 0 or (not control and native['control_discovery_seconds'] != 0)
                or (not control and native['control_read_proof_passes'] != 0) or native['asm_source_plan_bytes'] != 0
                or native['preview_source_bytes'] != 0):
            raise ValueError('semantic reconciliation attempted discovery or text/listing emission')
        artifact._definition_profile.update(scope='whole_accepted_cfg_reconciliation',
                                            listing_rows_built=0, native_profile=native)
        if control:
            old = {(r['section_index'],r['offset'],r['size']) for r in document['definitions']['spans']}
            new = {(r['section_index'],r['offset'],r['size']) for r in captured['spans']}
            artifact._definition_profile.update(scope=('native_runtime_view_current_roots_reconciliation' if runtime_views else 'native_root_reachability_and_accepted_cfg_reconciliation'),
                whole_owner_root_rebuild=True,
                control_work={'prior_instructions':len(old),'retained':len(old & new),
                    'admitted':len(new-old),'retracted':len(old-new),
                    'prior_facts_count':len(document['definitions']['facts']),
                    'provenance_edge_reads':native['control_root_provenance_edge_reads'],
                    'queue_iterations':native.get('queue_iterations'),
                    'control_discovery_seconds':native['control_discovery_seconds'],
                    'control_read_proof_passes':native['control_read_proof_passes']})
        return artifact, captured, elapsed
    except BaseException:
        artifact.close()
        raise


def _construct_artifact(document, original, *, capture, capture_source_selections, reconcile_only,
                        reconcile_control=False, canonical_output=False):
    opened_at = time.perf_counter()
    authenticated = validate(document, original)
    authenticated_at = time.perf_counter()
    dll = cb._platform_file_dll(ROOT)
    if capture_source_selections:
        from .source_definition_records import require_body_abi
        require_body_abi(dll)
    if reconcile_only:
        function = dll.platform_file_definition_reconcile_raw_path_create
    elif capture_source_selections:
        try:
            function = dll.platform_file_definition_checkpoint_with_selection_sink_raw_path_create
        except AttributeError as exc:
            raise ValueError("native backend lacks source-selection capture") from exc
    else:
        function = dll.platform_file_definition_checkpoint_raw_path_create
    function.argtypes = [
        C.c_char_p,
        C.c_char_p,
        U32,
        U32,
        U32,
        C.c_char_p,
        C.c_char_p,
        C.POINTER(C.c_void_p),
        C.POINTER(C.c_void_p),
        C.POINTER(IO),
    ]
    if capture_source_selections:
        function.argtypes = [*function.argtypes, SelectionSink]
    function.restype = C.c_int
    captured = {}
    selection_json = None
    if capture_source_selections:
        try:
            selection_json = dll.m68k_render_source_selection_json_alloc
        except AttributeError as exc:
            raise ValueError("native backend lacks source-selection capture") from exc
        selection_json.argtypes = [C.POINTER(SourceSelection), C.POINTER(C.c_void_p)]
        selection_json.restype = C.c_int

    def record_outline(value):
        captured.setdefault('source_selection_outline',[]).append(
            {name:int(getattr(value,name)) for name in ('section_index','source_offset','source_size','kind')} |
            {'has_structured_owner':bool(value.structured_owner),'has_relocation':bool(value.relocation)})

    @SelectionSink
    def save_selection(selection, _user):
        try:
            value = selection.contents
            output = C.c_void_p()
            try:
                if int(value.kind)!=1:
                    # Body payloads are owned by the native generation before
                    # formatting. One batch serializer replaces per-body FFI /
                    # JSON capture; retain the existing compatibility outline.
                    record_outline(value)
                    return 0
                if canonical_output and int(value.kind)==1:
                    if value.structured_owner or value.relocation:
                        raise ValueError('canonical instruction source has an unqualified fragment owner')
                    captured.setdefault("source_selections",[]).append({'schema':'restore-source-selection-review-v1','complete_source_definition':False,
                        'section_index':int(value.section_index),'source_offset':int(value.source_offset),
                        'source_size':int(value.source_size),'kind':'instruction'})
                    return 0
                if selection_json(selection, C.byref(output)) or not output.value:
                    raise ValueError("source selection serialization refused")
                captured.setdefault("source_selections", []).append(
                    json.loads(C.string_at(output.value))
                )
            finally:
                if output.value:
                    dll.platform_file_free_text(output)
            record_outline(value)
            return 0
        except Exception as exc:
            captured["source_selection_error"] = str(exc)
            return -1

    @Sink
    def save(facts, spans, count, labels, label_count, _user):
        try:
            f = facts.contents
            captured.update(
                facts=records(f.facts, f.fact_count, Fact),
                label_requests=records(f.label_requests, f.label_request_count, Label),
                relative_dispatches=records(
                    f.relative_dispatches, f.relative_dispatch_count, Dispatch
                ),
                spans=records(spans, count, Span),
                labels=records(labels, label_count, Label),
            )
            return 0
        except Exception as exc:
            captured["error"] = str(exc)
            return -1

    @OwnershipSink
    def save_ownership(pointer,_user):
        value=pointer.contents
        if value.version!=1:
            captured['ownership_error']='incompatible native output ownership version'
            return -1
        captured['output_ownership']={'schema':'accepted-control-output-v1','producer':'native-control-region-v1','complete':bool(value.complete),
            'region':{'section':int(value.section),'start':int(value.start),'end':int(value.end)},
            'facts':int(value.fact_count),'label_requests':int(value.label_request_count)}
        return 0

    arrays = {}
    io = IO()
    io.capture_ownership=save_ownership
    from .source_definition_records import require_control_output_ownership
    if not capture and document['definitions'].get('output_ownership') is not None:
        if document['definitions']['output_ownership'].get('complete'):
            require_control_output_ownership(document)
            io.control_output_owned=1
    @DependencySink
    def save_dependency(_user, pointer):
        try:
            row = pointer.contents
            captured.setdefault('source_dependencies', []).append({
                name: (getattr(row, name).decode('utf-8') if getattr(row, name) else None)
                if kind is C.c_char_p else int(getattr(row, name))
                for name, kind in Dependency._fields_})
            return 0
        except Exception as exc:
            captured['dependency_error'] = str(exc)
            return -1
    if capture_source_selections:
        io.dependencies = save_dependency
    io.data_only = int(document["context"]["entry_address"] is None)
    io.reconcile_control = int(reconcile_control)
    # Every source-producing generation must export its actual complete
    # control contribution too, including authenticated accepted-CFG imports.
    # Otherwise ownership/body capture cannot qualify ordinary wider output.
    if capture or reconcile_control or capture_source_selections:
        io.capture = save
    if not capture:
        defs = document["definitions"]
        arrays = {
            k: _array(t, defs[k])
            for k, t in [
                ("facts", Fact),
                ("label_requests", Label),
                ("relative_dispatches", Dispatch),
                ("spans", Span),
                ("labels", Label),
            ]
        }
        facts = Facts(
            facts=arrays["facts"],
            fact_count=len(arrays["facts"]),
            label_requests=arrays["label_requests"],
            label_request_count=len(arrays["label_requests"]),
            relative_dispatches=arrays["relative_dispatches"],
            relative_dispatch_count=len(arrays["relative_dispatches"]),
        )
        io.facts = C.pointer(facts)
        io.spans, io.span_count = arrays["spans"], len(arrays["spans"])
        io.labels, io.label_count = arrays["labels"], len(arrays["labels"])
    handle, error = C.c_void_p(), C.c_void_p()
    before = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="definition-policy-") as tmp:
        snapshot = Path(tmp) / "original.bin"
        snapshot.write_bytes(authenticated)
        metadata = Path(tmp) / "metadata.json"
        metadata.write_bytes(native_policy_bytes(document["policy"],document['member']))
        context = document["context"]
        parameters = [
            context["platform"].encode(),
            str(snapshot).encode(),
            context["entry_address"] if context["entry_address"] is not None else 0,
            1,
            context["load_address"],
            str(metadata).encode(),
            str(ROOT / "knowledge").encode(),
            C.byref(handle),
            C.byref(error),
            C.byref(io),
        ]
        if capture_source_selections:
            parameters.append(save_selection)
        status = function(*parameters)
    if error.value:
        message = C.string_at(error).decode()
        dll.platform_file_free_text(error)
    else:
        message = ""
    if status or not handle.value:
        raise ValueError("native definition constructor refused: " + (next((captured[k] for k in ("error","ownership_error","source_selection_error","dependency_error") if k in captured),None) or message))
    artifact = cb.CListingArtifact(dll, handle)
    if capture_source_selections:
        from .definition_resources import freeze
        from .source_definition_records import body_output_binding
        families=('facts','spans','labels','label_requests','relative_dispatches')
        if 'output_ownership' not in captured or any(name not in captured for name in families):
            artifact.close()
            raise ValueError('native control capture contribution is missing')
        # One immutable output generation. Convenience callback fields and its
        # witness share these arrays; no second complete control tree is kept.
        for name in (*families,'output_ownership'):captured[name]=freeze(captured[name])
        control=freeze({'binding':body_output_binding(document),'ownership':captured['output_ownership'],
            'families':{name:captured[name] for name in families}})
        captured['owned_control_output']=control
        artifact._definition_owned_control=control
        name=('platform_file_definition_checkpoint_canonical_program_json_alloc' if canonical_output
              else 'platform_file_definition_checkpoint_source_bodies_json_alloc')
        function=getattr(dll,name)
        function.argtypes=[C.c_void_p,C.POINTER(C.c_void_p)];function.restype=C.c_int
        from .definition_type_scopes import native_allocation_snapshot
        allocation_before=native_allocation_snapshot(dll);capture_started=time.perf_counter()
        try:
            encoded=artifact._text_from_artifact_call(function);generation=json.loads(encoded)
            from .source_definition_records import body_output_binding
            from .definition_resources import freeze
            expected={'schema':'accepted-source-bodies-v1','complete':True,'section':0,'start':0,'end':len(authenticated)}
            if generation.get('body_scope')!=expected or 'body_units' not in generation:
                raise ValueError('full producer lacks complete typed body generation')
            generation['body_units']=freeze(generation['body_units'])
            generation['body_scope']=freeze(generation['body_scope'])
            body=freeze({'scope':generation['body_scope'],'units':generation['body_units'],
                         'binding':body_output_binding(document)})
            captured['owned_body_output']=body
            artifact._definition_owned_bodies=body
            units=captured.setdefault('source_selections',[])
            units.extend(generation['body_units'])
            units.sort(key=lambda row:(row['section_index'],row['source_offset']))
            allocation_after=native_allocation_snapshot(dll)
            work={'native_handoff':True,'serialized_output_bytes':len(encoded.encode()),
                'seconds':time.perf_counter()-capture_started,
                'native_allocator':{'enabled':bool(allocation_after.enabled),'calls':allocation_after.calls-allocation_before.calls,
                    'requested_bytes':allocation_after.requested_bytes-allocation_before.requested_bytes}}
            captured['owned_body_work']=work
            if canonical_output:
                captured['canonical_program']=generation;generation['work'].update(work)
        except BaseException:artifact.close();raise

    # Fresh source identity is mandatory both before and after native construction.
    try:
        validate(document, original)
    except Exception:
        artifact.close()
        raise
    finished_at = time.perf_counter()
    artifact._definition_profile = {
        "owned_body_capture":captured.get('owned_body_work'),
        "authentication_seconds": authenticated_at - opened_at,
        "hydration_seconds": before - authenticated_at,
        "construction_and_freshness_seconds": finished_at - before,
        "reopen_after_authentication_seconds": finished_at - authenticated_at,
        "total_open_seconds": finished_at - opened_at,
    }
    return artifact, captured, finished_at - before


def migrate(
    original,
    policy,
    *,
    member,
    source_revision,
    load_address,
    entry_address=0,
    capture_source_definitions=False,
    disk_owner_binding=None,
):
    if disk_owner_binding is not None and (not isinstance(disk_owner_binding,dict) or set(disk_owner_binding)!={"owner","input_revision"} or disk_owner_binding["owner"]!=member or not isinstance(disk_owner_binding["input_revision"],str) or len(disk_owner_binding["input_revision"])!=64 or any(c not in "0123456789abcdef" for c in disk_owner_binding["input_revision"])):
        raise ValueError("invalid canonical disk owner capture binding")
    raw = Path(original).read_bytes()
    document = seal(
        {
            "schema": SCHEMA,
            "member": member,
            "source_revision": source_revision,
            **({"disk_owner_binding":dict(disk_owner_binding)} if disk_owner_binding is not None else {}),
            "backend_sha256": cb.native_backend_identity(ROOT)["sha256"],
            "input": {"size": len(raw), "sha256": sha(raw)},
            "policy": policy,
            "admission_policy_sha256": sha(canonical(policy)),
            "context": {
                "platform": "amiga-raw",
                "load_address": load_address,
                "entry_address": entry_address,
            },
            "definitions": {
                k: []
                for k in [
                    "facts",
                    "label_requests",
                    "relative_dispatches",
                    "spans",
                    "labels",
                ]
            },
        }
    )
    artifact, captured, elapsed = open_artifact(
        document,
        original,
        capture=True,
        capture_source_selections=capture_source_definitions,
    )
    definitions = {k: captured[k] for k in document["definitions"]}
    definitions["output_ownership"]=captured["output_ownership"]
    document = seal({**document, "definitions": definitions})
    if capture_source_definitions:
        from amiga_reversing.tools.source_definition_records import (
            capture_source_definitions as capture,
        )

        try:
            document = capture(document, artifact, captured)
        except BaseException:
            artifact.close()
            raise
    return document, artifact, elapsed


class DefinitionView:
    """Read-only current definitions; not a native catalog or inferred listing.

    Rebuilds cheap indexes, decodes at most the queried accepted instruction,
    and never constructs a listing artifact or invokes semantic analysis.
    """

    @classmethod
    def open(cls, checkpoint, original):
        opened = time.perf_counter()
        checkpoint = Path(checkpoint)
        raw_document = checkpoint.read_bytes()
        read_at = time.perf_counter()
        document = json.loads(raw_document)
        parsed_at = time.perf_counter()
        raw = validate(document, original)
        validated_at = time.perf_counter()
        self = cls()
        self._checkpoint = checkpoint
        self._checkpoint_hash = sha(raw_document)
        self._original = Path(original)
        self._raw = raw
        self._document = document
        self.revision = document["revision"]
        self._spans = sorted(
            document["definitions"]["spans"], key=lambda r: r["offset"]
        )
        self._starts = [r["offset"] for r in self._spans]
        self._facts = defaultdict(list)
        self._incoming = defaultdict(list)
        for fact in document["definitions"]["facts"]:
            self._facts[fact["offset"]].append(fact)
            if fact["kind"] in (3, 4, 7) and fact["target_section_index"] == 0:
                self._incoming[fact["target_offset"]].append(fact)
        self._labels = defaultdict(list)
        self._label_requests = defaultdict(list)
        self._seeds = defaultdict(list)
        for label in document["definitions"]["labels"]:
            self._labels[label["offset"]].append(label)
        for label in document["definitions"]["label_requests"]:
            self._label_requests[label["offset"]].append(label)
        for key in ("seeded_entities", "seeded_code_labels", "seeded_code_entrypoints"):
            for seed in document["policy"].get(key, []):
                if seed.get("hunk", 0) in (None, 0) and type(seed.get("addr")) is int:
                    self._seeds[seed["addr"]].append({"policy_collection": key, **seed})
        self.profile = {
            "checkpoint_read_seconds": read_at - opened,
            "json_parse_seconds": parsed_at - read_at,
            "validation_seconds": validated_at - parsed_at,
            "index_seconds": time.perf_counter() - validated_at,
            "view_open_seconds": time.perf_counter() - opened,
            "native_artifact_constructions": 0,
            "render_rows_built": 0,
            "semantic_analysis_runs": 0,
        }
        return self

    def _fresh(self, expected_revision):
        if expected_revision is not None and expected_revision != self.revision:
            raise ValueError("stale definition view revision")
        if sha(self._checkpoint.read_bytes()) != self._checkpoint_hash:
            raise ValueError("checkpoint changed after view open")
        if sha(self._original.read_bytes()) != self._document["input"]["sha256"]:
            raise ValueError("original input changed after view open")
        if (
            cb.native_backend_identity(ROOT)["sha256"]
            != self._document["backend_sha256"]
        ):
            raise ValueError("incompatible native backend")
        if hashlib.sha256(Path(__file__).read_bytes()).hexdigest() != _CODEC_SHA256:
            raise ValueError("checkpoint tooling changed; restart the process")
        if any(k.startswith(("AMIGA_REVERSING_", "M68K_")) for k in os.environ):
            raise ValueError("prototype requires default source-analysis settings")

    def _decode_instruction(self, span):
        from amiga_reversing.disasm.app_access_audit import decode_retained_instructions

        return decode_retained_instructions(
            [self._raw[span["offset"] : span["offset"] + span["size"]]],
            project_root=ROOT,
        )[0]

    def query(self, offset, *, expected_revision=None):
        if type(offset) is not int or not 0 <= offset < len(self._raw):
            raise ValueError("source offset outside authenticated member")
        start = time.perf_counter()
        self._fresh(expected_revision)
        fresh_at = time.perf_counter()
        i = bisect_right(self._starts, offset) - 1
        span = self._spans[i] if i >= 0 else None
        if span and offset >= span["offset"] + span["size"]:
            span = None
        evidence = None
        if span:
            from amiga_reversing.disasm.app_access_audit import AuditIncomplete

            try:
                evidence = self._decode_instruction(span)
            except AuditIncomplete as exc:
                self._fresh(expected_revision)
                raise ValueError(
                    "accepted instruction width disagrees with original decoder"
                ) from exc
        second_fresh_at = time.perf_counter()
        self._fresh(expected_revision)
        freshness_seconds = fresh_at - start + time.perf_counter() - second_fresh_at
        if span and evidence.get("size") != span["size"]:
            raise ValueError(
                "accepted instruction width disagrees with original decoder"
            )
        result = {
            "schema": SCHEMA,
            "scope": "accepted_definition_view",
            "revision": self.revision,
            "member": self._document["member"],
            "source_offset": offset,
            "accepted_instruction_span": span,
            "exact_instruction_boundary": bool(span and span["offset"] == offset),
            "instruction_evidence": evidence,
            "instruction_evidence_coordinates": "instruction_local"
            if evidence
            else None,
            "source_facts": self._facts.get(offset, []),
            "incoming_source_facts": self._incoming.get(offset, []),
            "label_requirements": self._label_requests.get(offset, []),
            "materialized_labels": self._labels.get(offset, []),
            "explicit_policy_seeds": self._seeds.get(offset, []),
            "native_catalog_available": False,
            "unavailable": [
                "inferred typed operand bindings",
                "native edit catalog contexts",
                "rendered rows and generated label spellings",
            ],
            "freshness_seconds": freshness_seconds,
            "query_seconds": time.perf_counter() - start,
        }
        # The caller receives no mutable references into the pinned view.
        return copy.deepcopy(result)


def main():
    cli_started = time.perf_counter()
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    migration = sub.add_parser("migrate")
    migration.add_argument("--policy", type=Path, required=True)
    migration.add_argument("--member", required=True)
    migration.add_argument("--source-revision", required=True)
    migration.add_argument("--load-address", type=lambda x: int(x, 0), required=True)
    migration.add_argument("--entry-address", type=lambda x: int(x, 0), default=0)
    source = sub.add_parser("export")
    inspect = sub.add_parser("inspect")
    inspect.add_argument("--offset", type=lambda x: int(x, 0), required=True)
    for cmd in (migration, source, inspect):
        cmd.add_argument("--checkpoint", type=Path, required=True)
        cmd.add_argument("--original", type=Path, required=True)
        cmd.add_argument("--output", type=Path, required=True)
    for cmd in (migration, source):
        cmd.add_argument(
            "--analysis-json",
            action="store_true",
            help="Optionally serialize full analysis; not required by source export",
        )
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    if args.operation == "inspect":
        view = DefinitionView.open(args.checkpoint, args.original)
        query = view.query(args.offset, expected_revision=view.revision)
        (args.output / "query.json").write_bytes(canonical(query))
        receipt = {
            "schema": SCHEMA,
            "revision": view.revision,
            "operation": "inspect",
            "scope": "accepted_definition_view",
            "view_profile": view.profile,
            "query_seconds": query["query_seconds"],
            "freshness_seconds": query["freshness_seconds"],
            "cli_entry_wall_seconds": time.perf_counter() - cli_started,
            "interpreter_and_import_startup_included": False,
            "disk_verified": False,
            "native_artifact_constructions": 0,
            "semantic_analysis_runs": 0,
            "render_rows_built": 0,
        }
        (args.output / "receipt.json").write_bytes(canonical(receipt))
        print(json.dumps(receipt, sort_keys=True), flush=True)
        return
    load_started = time.perf_counter()
    if args.operation == "migrate":
        policy = json.loads(args.policy.read_bytes())
        loaded_at = time.perf_counter()
        doc, artifact, elapsed = migrate(
            args.original,
            policy,
            member=args.member,
            source_revision=args.source_revision,
            load_address=args.load_address,
            entry_address=args.entry_address,
        )
        args.checkpoint.write_bytes(canonical(doc) + b"\n")
    else:
        doc = json.loads(args.checkpoint.read_bytes())
        loaded_at = time.perf_counter()
        artifact, _, elapsed = open_artifact(doc, args.original)
    try:
        package_started = time.perf_counter()
        package = artifact.source_package_payload()
        package_at = time.perf_counter()
        (args.output / "package.json").write_bytes(canonical(package))
        written_at = time.perf_counter()
        analysis_seconds = 0.0
        if args.analysis_json:
            optional_at = time.perf_counter()
            analysis, profile = artifact.analysis_payload()
            (args.output / "analysis.json").write_bytes(canonical(analysis))
            analysis_seconds = time.perf_counter() - optional_at
        else:
            # Existing native summary/profile; never full analysis serialization.
            _, profile = artifact.inline_source_text_with_profile()
        receipt = {
            "schema": SCHEMA,
            "revision": doc["revision"],
            "operation": args.operation,
            "native_open_seconds": elapsed,
            "reopen_profile": artifact._definition_profile,
            "checkpoint_or_policy_load_seconds": loaded_at - load_started,
            "native_package_seconds": package_at - package_started,
            "package_write_seconds": written_at - package_at,
            "full_analysis_json_requested": args.analysis_json,
            "analysis_json_seconds": analysis_seconds,
            "cli_entry_wall_seconds": time.perf_counter() - cli_started,
            "interpreter_and_import_startup_included": False,
            "profile": profile,
            "scope": "experimental_source_reconstruction_only",
            "disk_verified": False,
            "materialization": "broad_typed_source_analysis_explicit_export_fallback",
        }
        (args.output / "receipt.json").write_bytes(canonical(receipt))
        print(
            json.dumps(
                {
                    "revision": doc["revision"],
                    "output": str(args.output),
                    "cli_entry_wall_seconds": receipt["cli_entry_wall_seconds"],
                },
                sort_keys=True,
            ),
            flush=True,
        )
    finally:
        artifact.close()


if __name__ == "__main__":
    main()
