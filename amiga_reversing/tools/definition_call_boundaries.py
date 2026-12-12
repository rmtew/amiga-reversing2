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
