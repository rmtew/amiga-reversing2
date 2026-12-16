"""Review-only portable call/effect definitions, not saved solver packets.

Admission derives selected callable definitions from accepted code once. Cold
reads validate original bytes, immutable subject and engine, then consume only
those definitions. This representative slice does not admit a wider type edit.
"""

import copy
import ctypes as C
import json
import tempfile
import time
from pathlib import Path

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import source_definition_records as sr
from amiga_reversing.tools.definition_record_dependencies import semantic_policy_sha256

SCHEMA = "accepted-call-boundary-definitions-review-v2"
_IMPORT_SOURCE_SHA256=dc.sha(Path(__file__).read_bytes())


def subject(document):
    return {
        # The native admission reads acceptance shapes and labels, not lexical
        # instruction text. Keep comments outside semantic invalidation.
        "acceptance_shape_sha256": dc.sha(
            dc.canonical(
                [
                    {
                        k: row[k]
                        for k in (
                            "kind",
                            "source_offset",
                            "source_size",
                            "source_section_index",
                            "section_index",
                        )
                        if k in row
                    }
                    | (
                        {
                            "owner": row.get(
                                "selected_owner", row.get("fragment_context_owner")
                            )
                        }
                        if "selected_owner" in row or "fragment_context_owner" in row
                        else {}
                    )
                    | (
                        {"target_cpu": row["instruction_definition"]["target_cpu"]}
                        if "instruction_definition" in row
                        else {}
                    )
                    for row in document["source_selections"]
                ]
            )
        ),
        "source_labels_sha256": dc.sha(
            dc.canonical(document["source_globals"]["labels"])
        ),
        "accepted_backend": document["backend_sha256"],
        "input": document["input"],
        "context": document["context"],
        "semantic_policy_sha256": semantic_policy_sha256(document["policy"]),
        "accepted_facts_sha256": dc.sha(dc.canonical(document["definitions"])),
    }


def _invoke(dll, function, args):
    output, error = C.c_void_p(), C.c_void_p()
    try:
        if function(*args, C.byref(output), C.byref(error)):
            raise ValueError(
                C.string_at(error.value).decode() if error.value else "boundary refused"
            )
        return json.loads(C.string_at(output.value))
    finally:
        if output.value:
            dll.platform_file_free_text(output)
        if error.value:
            dll.platform_file_free_text(error)


def admit(document, original, sites, *, expected_revision):
    """One-time source admission. Old accepted revision identity stays explicit."""
    began = time.perf_counter()
    if document != dc.seal(document) or document["revision"] != expected_revision:
        raise ValueError("stale accepted definitions")
    raw = Path(original).read_bytes()
    if {"size": len(raw), "sha256": dc.sha(raw)} != document["input"]:
        raise ValueError("incorrect original member")
    dc.validate_definition_rows(document, raw)
    if (
        not sites
        or len(sites) > 256
        or sites != sorted(set(sites))
        or any(type(n) is not int or not 0 <= n < len(raw) for n in sites)
    ):
        raise ValueError("sites must be bounded unique increasing offsets")
    binding = subject(document)
    checked = time.perf_counter()
    dll = dc.cb._platform_file_dll(dc.ROOT)
    program, keep = sr.prepare_program(dll, document)
    arrays = {
        n: dc._array(cls, document["definitions"][n])
        for n, cls in (
            ("facts", dc.Fact),
            ("label_requests", dc.Label),
            ("relative_dispatches", dc.Dispatch),
        )
    }
    facts = dc.Facts(
        facts=arrays["facts"],
        fact_count=len(arrays["facts"]),
        label_requests=arrays["label_requests"],
        label_request_count=len(arrays["label_requests"]),
        relative_dispatches=arrays["relative_dispatches"],
        relative_dispatch_count=len(arrays["relative_dispatches"]),
    )
    io = dc.IO(facts=C.pointer(facts))
    selected = (C.c_uint32 * len(sites))(*sites)
    hydrated = time.perf_counter()
    fn = dll.platform_file_call_boundaries_raw_path
    fn.argtypes = [
        C.c_char_p,
        C.c_char_p,
        C.c_uint32,
        C.c_uint32,
        C.c_uint32,
        C.c_char_p,
        C.POINTER(dc.IO),
        C.POINTER(sr.Program),
        C.POINTER(C.c_uint32),
        C.c_size_t,
        C.POINTER(C.c_void_p),
        C.POINTER(C.c_void_p),
    ]
    fn.restype = C.c_int
    with tempfile.TemporaryDirectory(prefix="call-definition-admission-") as tmp:
        path = Path(tmp) / "original.bin"
        path.write_bytes(raw)
        policy = Path(tmp) / "policy.json"
        policy.write_bytes(dc.canonical(document["policy"]))
        ctx = document["context"]
        captured = _invoke(
            dll,
            fn,
            [
                ctx["platform"].encode(),
                str(path).encode(),
                ctx["entry_address"],
                1,
                ctx["load_address"],
                str(policy).encode(),
                C.byref(io),
                C.byref(program),
                selected,
                len(sites),
            ],
        )
    native_done = time.perf_counter()
    summaries = captured["analysis"]["sections"][0]["function_summaries"]
    wanted = {
        p["struct_name"]
        for summary in summaries
        for p in summary.get("inputs", [])
        if p.get("struct_name")
    }
    all_types = {t["name"]: t for t in document["policy"].get("custom_structs", [])}
    types = []
    pending = sorted(wanted)
    visited = set()
    while pending:
        name = pending.pop(0)
        if name in visited:
            continue
        visited.add(name)
        if name not in all_types:
            continue  # Native builtin identity; importer verifies it.
        row = all_types[name]
        types.append(row)
        pending.extend(
            n
            for n in [row.get("base_struct")]
            + [f.get("struct") for f in row.get("fields", [])]
            if n
        )
    types.sort(key=lambda row: row["name"])
    definitions = dc.seal(
        {
            "schema": SCHEMA,
            "subject": binding,
            "producer_backend": dc.cb.native_backend_identity(dc.ROOT)["sha256"],
            "producer_python_sha256": dc.sha(Path(__file__).read_bytes()),
            "admitted_revision": document["revision"],
            "types": types,
            "sites": captured["sites"],
            "summaries": summaries,
        }
    )
    return definitions, {
        "subject_checks_seconds": checked - began,
        "hydration_seconds": hydrated - checked,
        "native_admission_seconds": native_done - hydrated,
        "total_seconds": time.perf_counter() - began,
        "typed_flow_runs": 0,
        "journal_replays": 0,
    }


def _effect_policy(summary):
    # Identity input/result interfaces use the existing metadata grammar and
    # ordinary transfer. Unsupported generated/stack forms stay explicit.
    if summary.get("result_contract_invalid"):
        raise ValueError("invalid result contract")
    inputs = []
    for row in summary.get("inputs", []):
        if row.get("platform_input_identity") or row["location"]["kind"] == "stack":
            raise ValueError(
                "platform/stack input requires wider source boundary import"
            )
        if row["seed_kind"] == 2 and row.get("struct_name"):
            inputs.append(
                {
                    "location": row["location"],
                    "value_kind": "struct_ptr",
                    "struct_name": row["struct_name"],
                }
            )
        elif row["seed_kind"] == 3 and not row.get("struct_name"):
            inputs.append({"location": row["location"], "value_kind": "abi_pointer"})
        else:
            raise ValueError("unrecognized input identity")
    results = []
    for row in summary.get("results", []):
        if row.get("kind") != "identity_input" or row["location"]["kind"] == "stack":
            raise ValueError(
                "generated/stack result requires wider source boundary import"
            )
        results.append(copy.deepcopy(row))
    if summary.get("terminal_reason") != "none":
        raise ValueError("invalid or incomplete callable boundary")
    effects = summary["effects"]
    if any(
        effects[k]["state"] not in ("explicit", "unknown")
        for k in ("registers", "memory", "escapes")
    ):
        raise ValueError("invalid effect component")
    return {
        "hunk": summary["callable_section_index"],
        "function_summary_id": summary["function_summary_id"],
        "callable_kind": "direct",
        "entry_offset": summary["entry_offset"],
        "effects": copy.deepcopy(effects),
        "inputs": inputs,
        "results": results,
        "note": "Accepted typed identity and effect definition.",
    }


def _validate_selected(d):
    sites, summaries = d.get("sites"), d.get("summaries")
    if (
        not isinstance(sites, list)
        or not 0 < len(sites) <= 256
        or not isinstance(summaries, list)
    ):
        raise ValueError("invalid boundary selection")
    ids = [s.get("function_summary_id") for s in summaries]
    if any(not isinstance(n, str) or not n for n in ids) or len(set(ids)) != len(ids):
        raise ValueError("ambiguous callable definitions")
    previous = -1
    used = set()
    for row in sites:
        offset = row.get("offset")
        size = row.get("size")
        if (
            type(offset) is not int
            or type(size) is not int
            or not previous < offset < d["subject"]["input"]["size"]
            or size <= 0
            or offset + size > d["subject"]["input"]["size"]
            or row.get("section") != 0
            or type(row.get("target_known")) is not bool
        ):
            raise ValueError("invalid call source span")
        previous = offset
        if row["target_known"]:
            matching = [
                s
                for s in summaries
                if s["function_summary_id"] == row.get("summary_id")
            ]
            if (
                len(matching) != 1
                or matching[0].get("callable_kind") != "direct"
                or matching[0].get("callable_section_index")
                != row.get("target_section")
                or matching[0].get("entry_offset") != row.get("target_offset")
            ):
                raise ValueError("mismatched call target definition")
            used.add(row["summary_id"])
        elif row.get("summary_id"):
            raise ValueError("opaque call cannot name a complete target")
    if used != set(ids):
        raise ValueError("unowned callable definition")


class Boundaries:
    def __init__(self, path, original, *, expected_revision, expected_subject):
        began = time.perf_counter()
        self.path, self.original = Path(path), Path(original)
        data = self.path.read_bytes()
        self.file_sha = dc.sha(data)
        self.document = json.loads(data)
        d = self.document
        if (
            d.get("schema") != SCHEMA
            or d != dc.seal(d)
            or d["revision"] != expected_revision
        ):
            raise ValueError("incompatible or stale boundary definitions")
        if d.get("subject") != expected_subject:
            raise ValueError("stale boundary subject")
        _validate_selected(d)
        if d.get("producer_python_sha256") != dc.sha(Path(__file__).read_bytes()):
            raise ValueError("incompatible boundary codec")
        self.backend = dc.cb.native_backend_identity(dc.ROOT)["sha256"]
        if d["producer_backend"] != self.backend:
            raise ValueError("incompatible boundary engine")
        raw = self.original.read_bytes()
        if {"size": len(raw), "sha256": dc.sha(raw)} != d["subject"]["input"]:
            raise ValueError("incorrect original member")
        self.input_sha = dc.sha(raw)
        self.open_seconds = time.perf_counter() - began

    def _fresh(self):
        if (
            dc.sha(self.path.read_bytes()) != self.file_sha
            or dc.sha(Path(__file__).read_bytes())
            != self.document["producer_python_sha256"]
            or dc.sha(self.original.read_bytes()) != self.input_sha
            or dc.cb.native_backend_identity(dc.ROOT)["sha256"] != self.backend
        ):
            raise ValueError("boundary input/definitions/engine changed")

    def query(self, offset):
        self._fresh()
        rows = [r for r in self.document["sites"] if r["offset"] == offset]
        if len(rows) != 1:
            raise ValueError("call site outside admitted scope")
        row = copy.deepcopy(rows[0])
        row["summary"] = next(
            (
                copy.deepcopy(s)
                for s in self.document["summaries"]
                if s["function_summary_id"] == row["summary_id"]
            ),
            None,
        )
        self._fresh()
        return row

    def require_closed(self, offset):
        row = self.query(offset)
        if not row["target_known"] or row["summary"] is None:
            raise ValueError(
                "opaque call has no complete target/effect contract; wider analysis required"
            )
        _effect_policy(row["summary"])
        if any(
            row["summary"]["effects"][k]["state"] != "explicit"
            for k in ("registers", "memory", "escapes")
        ):
            raise ValueError("unknown call effect component; wider analysis required")
        return row

    def probe_effects(self, offset):
        row = self.query(offset)
        if row["target_known"]:
            definition = _effect_policy(row["summary"])
        else:
            definition = {
                "hunk": 0,
                "function_summary_id": "opaque_call_effect",
                "inputs": [],
                "results": [],
                "note": "Explicit unknown call effect.",
                "callable_kind": "direct",
                "entry_offset": 0,
                "effects": {
                    "schema_version": 1,
                    **{
                        name: {"state": "unknown"}
                        for name in ("registers", "memory", "escapes")
                    },
                },
            }
        dll = dc.cb._platform_file_dll(dc.ROOT)
        fn = dll.platform_file_call_effect_probe
        fn.argtypes = [C.c_char_p, C.POINTER(C.c_void_p), C.POINTER(C.c_void_p)]
        fn.restype = C.c_int
        with tempfile.TemporaryDirectory(prefix="call-effect-definition-") as tmp:
            path = Path(tmp) / "policy.json"
            path.write_bytes(
                dc.canonical(
                    {
                        "function_summaries": [definition],
                        "custom_structs": self.document["types"],
                    }
                )
            )
            result = _invoke(dll, fn, [str(path).encode()])
        self._fresh()
        if result != row["effect_probe"]:
            raise ValueError("portable call effect differs from admitted transfer")
        return result


class AcceptedCallImport:
    """Operation-owned input from native cold definitions, never authored purity.

    The same reader serves full admission and selected operations. Current
    operations consume exact source-site/callable claims at the existing roots;
    no full document, native arena or separate summary database is constructed.
    """
    def __init__(self, subject, entry):
        from .definition_resources import read
        read(Path(__file__),sha256=_IMPORT_SOURCE_SHA256,category='tool-source')
        from .definition_region_storage import binding, selected_units
        current=subject if hasattr(subject,'manifest') else None
        header=current.manifest['header'] if current else subject
        self.binding=binding(header);self.entry=entry;self.records={};self.units={};self.contracts={}
        if self.binding['context']['platform']!='amiga-raw' or type(entry) is not int:
            raise ValueError('accepted callee needs one canonical raw owner')
        def ambient(name):
            key='policy/'+name
            return (current._borrow_value(key) if key in current.manifest['groups'] else []) if current else subject['policy'].get(name,[])
        size=self.binding['input']['size'];context=self.binding['context']
        if (context.get('code_start_offset',0)!=0 or any(ambient(k) for k in (
                'runtime_observation_views','runtime_data_ranges','memory_regions','rsset_layout_regions',
                'rsset_use_site_bindings','manual_runtime_address_refs','manual_data_references'))):
            raise ValueError('callee ambient alias/storage inputs require wider admission')
        views=ambient('execution_views')
        if len(views)>1 or any((v['source_start'],v['source_end'],v['base_addr'])!=(0,size,context['load_address'])
                or v.get('runtime_view_provenance') not in (None,'configured') for v in views):
            raise ValueError('callee ambient runtime mapping changed')
        def rows(offset):
            if current is None:
                return [r for r in subject.get('source_dependencies',{}).get('rows',[])
                        if r['section']==0 and r['consumer']==offset]
            from .source_definition_records import dependency_rows_at
            return dependency_rows_at(current,0,offset)
        def declared(offset):
            if current is None:
                return [r for r in subject['policy'].get('function_summaries',[])
                        if r.get('callable_kind')=='direct' and (r.get('hunk') or 0)==0 and r['entry_offset']==offset]
            from . import definition_policy_records as policies
            group=current.manifest['groups']['policy/function_summaries']
            if policies.present(group):
                return policies.selected(current,'function_summaries',f'direct:00000000:{offset:08x}:')
            # An authenticated complete-empty legacy value is a valid negative
            # input. Nonempty legacy families need explicit keyed admission.
            if group.get('count')!=0:raise ValueError('callee callable inputs require keyed admission')
            if list(current._borrow_value('policy/function_summaries')):
                raise ValueError('callee complete-empty callable claim differs')
            return []
        by_site=None if current else {(u['section_index'],u['source_offset']):u for u in subject['source_selections']}
        active=set()
        def consume(offset):
            if offset in active:raise ValueError('recursive callee imports require SCC admission')
            if offset in self.records:return
            found=[r for r in rows(offset) if r['kind']==16]
            if len(found)!=1:raise ValueError('missing or ambiguous native callee contribution')
            wrapper=json.loads(found[0]['semantic_inputs_json']);native=wrapper.get('native',{})
            if (set(wrapper)!={'schema','binding','native','native_sha256'} or
                    wrapper.get('schema')!='accepted-call-definition-v1' or wrapper.get('binding')!=self.binding or
                    wrapper.get('native_sha256')!=dc.sha(dc.canonical(native))):
                raise ValueError('stale or wrong-owner native callee definition')
            if (set(native)!={'schema','configured_summary_id','complete','contract','code','calls','work'} or
                    native.get('schema')!='native-accepted-call-input-v1' or native.get('complete') is not True or
                    native.get('configured_summary_id') is not None or declared(offset)):
                raise ValueError('callee definition or negative callable input changed/unknown')
            contract=native['contract']
            if contract.get('callable_section_index')!=0 or contract.get('entry_offset')!=offset:
                raise ValueError('callee source identity differs')
            code=native.get('code',[]);locations=[r['offset'] for r in code]
            if not code or locations!=sorted(set(locations)) or offset not in locations:
                raise ValueError('callee code claims incomplete or ambiguous')
            active.add(offset)
            for claim in code:
                if (set(claim)!={'section','offset','size','accepted','target_cpu'} or claim['section']!=0 or
                        claim['accepted'] is not True or type(claim['size']) is not int or claim['size']<=0):
                    raise ValueError('callee has unknown code presence')
                actual=(selected_units(current,claim['offset'],claim['offset']+claim['size']) if current else
                        [by_site.get((0,claim['offset']))])
                if (len(actual)!=1 or actual[0] is None or actual[0]['kind']!='instruction' or
                        actual[0]['source_size']!=claim['size'] or
                        actual[0]['instruction_definition'].get('target_cpu',0)!=claim['target_cpu']):
                    raise ValueError('callee accepted code changed')
                self.units[claim['offset']]=actual[0]
                # Unrelated absolute-slot declarations do not change a closed
                # nominal callee. Actual source-root reads/writes still widen.
                if any(r['kind'] in (2,10) or r['kind']==12 and
                        json.loads(r['semantic_inputs_json']).get('access')=='write' for r in rows(claim['offset'])):
                    raise ValueError('callee physical storage needs its own participant import')
            for call in native['calls']:
                if not call['target_known'] or call['section']!=0 or call['configured_summary_id'] is not None:
                    raise ValueError('callee has unresolved or unsupported configured input')
                consume(call['target'])
            self.records[offset]=wrapper
            self.contracts[offset]=_effect_policy(contract)
            active.remove(offset)
        consume(entry)
        self.identity=dc.sha(dc.canonical({'binding':self.binding,'entry':entry,
            'definitions':{str(k):v['native_sha256'] for k,v in sorted(self.records.items())}}))

    def require_current(self, subject):
        current=type(self)(subject,self.entry)
        if current.identity!=self.identity:
            raise ValueError('accepted callee dependency changed')
        return current

    def policy(self, policy):
        declared=policy.get('function_summaries',[])
        if any(r.get('entry_offset') in self.contracts for r in declared):
            raise ValueError('accepted callee conflicts with a declared effect')
        return {**policy,'function_summaries':[*declared,*self.contracts.values()]}


def accepted_call_uses(subject, units):
    """Read a complete selected source-site output, including a missing use.

    The paired native producer must agree with this preimage after solving.
    Thus deleting a call's cold use cannot silently turn it into a no-call
    region, even when an authored summary would let transfer run successfully.
    """
    points={u['source_offset'] for u in units}
    if hasattr(subject,'manifest'):
        from .source_definition_records import dependency_rows_at
        rows=[r for offset in points for r in dependency_rows_at(subject,0,offset)]
    else:rows=subject.get('source_dependencies',{}).get('rows',[])
    return [r for r in rows if r['kind']==17 and r['section']==0 and r['consumer'] in points]


def accepted_region_policy(subject, units, policy, *, uses=None):
    """Exact full/selected call uses import the same native callee definitions.

    Returns transient ordinary-transfer inputs and their operation-owned guards.
    Nothing is written to authored function_summaries or re-admitted here.
    """
    points={u['source_offset']:u for u in units}
    if uses is None:uses=accepted_call_uses(subject,units)
    imports={};seen=set()
    for use in uses:
        if use['consumer'] in seen or use['width']!=points[use['consumer']]['source_size']:
            raise ValueError('ambiguous or changed accepted call use')
        seen.add(use['consumer'])
        if not use['has_source_root'] or use['target_section']!=0 or use['resolved_type'] not in (1,2):
            raise ValueError('region call input is unknown or guarded')
        if use['resolved_type']==2:
            actual=[r for r in policy.get('function_summaries',[]) if r.get('function_summary_id')==use['name'] and r.get('entry_offset')==use['target']]
            if len(actual)!=1:raise ValueError('declared region call input changed')
            continue
        entry=use['target']
        if entry not in imports:imports[entry]=AcceptedCallImport(subject,entry)
        if imports[entry].contracts[entry]['function_summary_id']!=use['name']:
            raise ValueError('accepted call use differs from callee definition')
    result=policy
    merged={}
    for imported in imports.values():
        for entry,contract in imported.contracts.items():
            if entry in merged and merged[entry]!=contract:raise ValueError('ambiguous accepted callee input')
            merged[entry]=contract
    if merged:
        if any(r.get('entry_offset') in merged for r in policy.get('function_summaries',[])):
            raise ValueError('accepted and authored call inputs overlap')
        result={**policy,'function_summaries':[*policy.get('function_summaries',[]),*merged.values()]}
    return result,tuple(imports.values())


class PreparedRegionCalls:
    """One operation's actual call-use claims and owned imported contracts.

    Full and selected callers use the same resolver. A prepared value is only
    reusable for its exact subject, source units and policy, never by digest or
    across current snapshots. Publication still checks each imported identity.
    """
    def __init__(self,subject,units,policy):
        from . import definition_resources as resources
        self.subject=subject;self.frame=resources.current()
        self.units=resources.freeze(units);self.before=resources.freeze(policy)
        self.uses=resources.freeze(accepted_call_uses(subject,units))
        value,self.imports=accepted_region_policy(subject,units,policy,uses=self.uses)
        self.policy=resources.freeze(value)
    def require_input(self,subject,units,policy):
        from . import definition_resources as resources
        if (subject is not self.subject or resources.current() is not self.frame or
                units!=self.units or policy!=self.before):
            raise ValueError('affected generation call input subject differs')
        return self.policy,self.imports,self.uses
