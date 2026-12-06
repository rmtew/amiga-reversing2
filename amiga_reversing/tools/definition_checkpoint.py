"""Opt-in review prototype. Flat current definitions, never a production Restore mode.

The v1 seam persists code/fact admission, not text, bytes or a native cache.
Reopen still runs the broad typed/source analysis and the existing renderer.
Git supplies durable edit history; checkpoint files are complete current values.
"""

from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
import os
import tempfile
import time
from bisect import bisect_right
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


class IO(C.Structure):
    _fields_ = [
        ("facts", C.POINTER(Facts)),
        ("spans", C.POINTER(Span)),
        ("span_count", SIZE),
        ("labels", C.POINTER(Label)),
        ("label_count", SIZE),
        ("capture", Sink),
        ("user", C.c_void_p),
    ]


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def records(pointer, count, cls):
    return [
        {name: int(getattr(pointer[i], name)) for name, _ in cls._fields_}
        for i in range(count)
    ]


def _array(cls, rows):
    names = {k for k, _ in cls._fields_}
    if any(set(r) != names for r in rows):
        raise ValueError("definition record schema mismatch")
    for row in rows:
        for name, field in cls._fields_:
            value = row[name]
            if type(value) is not int or field(value).value != value:
                raise ValueError("definition integer out of range")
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
    defs = document["definitions"]
    for name, cls in [
        ("facts", Fact),
        ("label_requests", Label),
        ("relative_dispatches", Dispatch),
        ("spans", Span),
        ("labels", Label),
    ]:
        _array(cls, defs[name])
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
    return raw


def open_artifact(document, original, *, capture=False):
    """Only direct native policy parsing; no target, history, server or package input."""
    opened_at = time.perf_counter()
    authenticated = validate(document, original)
    authenticated_at = time.perf_counter()
    dll = cb._platform_file_dll(ROOT)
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
    function.restype = C.c_int
    captured = {}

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

    arrays = {}
    io = IO()
    if capture:
        io.capture = save
    else:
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
        metadata.write_bytes(canonical(document["policy"]))
        context = document["context"]
        status = function(
            context["platform"].encode(),
            str(snapshot).encode(),
            context["entry_address"],
            1,
            context["load_address"],
            str(metadata).encode(),
            str(ROOT / "knowledge").encode(),
            C.byref(handle),
            C.byref(error),
            C.byref(io),
        )
    if error.value:
        message = C.string_at(error).decode()
        dll.platform_file_free_text(error)
    else:
        message = ""
    if status or not handle.value:
        raise ValueError("native definition constructor refused: " + message)
    artifact = cb.CListingArtifact(dll, handle)
    # Fresh source identity is mandatory both before and after native construction.
    try:
        validate(document, original)
    except Exception:
        artifact.close()
        raise
    finished_at = time.perf_counter()
    artifact._definition_profile = {
        "authentication_seconds": authenticated_at - opened_at,
        "hydration_seconds": before - authenticated_at,
        "construction_and_freshness_seconds": finished_at - before,
        "reopen_after_authentication_seconds": finished_at - authenticated_at,
        "total_open_seconds": finished_at - opened_at,
    }
    return artifact, captured, finished_at - before


def migrate(
    original, policy, *, member, source_revision, load_address, entry_address=0
):
    raw = Path(original).read_bytes()
    document = seal(
        {
            "schema": SCHEMA,
            "member": member,
            "source_revision": source_revision,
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
    artifact, defs, elapsed = open_artifact(document, original, capture=True)
    return seal({**document, "definitions": defs}), artifact, elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    migrate_parser = sub.add_parser("migrate")
    migrate_parser.add_argument("--policy", type=Path, required=True)
    migrate_parser.add_argument("--member", required=True)
    migrate_parser.add_argument("--source-revision", required=True)
    migrate_parser.add_argument(
        "--load-address", type=lambda x: int(x, 0), required=True
    )
    migrate_parser.add_argument("--entry-address", type=lambda x: int(x, 0), default=0)
    migrate_parser.add_argument("--checkpoint", type=Path, required=True)
    run = sub.add_parser("export")
    run.add_argument("--checkpoint", type=Path, required=True)
    for cmd in [migrate_parser, run]:
        cmd.add_argument("--original", type=Path, required=True)
        cmd.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    if args.operation == "migrate":
        doc, artifact, elapsed = migrate(
            args.original,
            json.loads(args.policy.read_bytes()),
            member=args.member,
            source_revision=args.source_revision,
            load_address=args.load_address,
            entry_address=args.entry_address,
        )
        args.checkpoint.write_bytes(canonical(doc) + b"\n")
    else:
        doc = json.loads(args.checkpoint.read_bytes())
        artifact, _, elapsed = open_artifact(doc, args.original)
    try:
        query_started = time.perf_counter()
        query = artifact.row_for_source_offset(section_index=0, offset=0)
        query_seconds = time.perf_counter() - query_started
        start = time.perf_counter()
        package = artifact.source_package_payload()
        analysis, profile = artifact.analysis_payload()
        (args.output / "package.json").write_bytes(canonical(package))
        (args.output / "analysis.json").write_bytes(canonical(analysis))
        (args.output / "receipt.json").write_bytes(
            canonical(
                {
                    "schema": SCHEMA,
                    "revision": doc["revision"],
                    "operation": args.operation,
                    "native_open_seconds": elapsed,
                    "export_seconds": time.perf_counter() - start,
                    "warm_query_seconds": query_seconds,
                    "warm_query_found": query is not None,
                    "reopen_profile": artifact._definition_profile,
                    "profile": profile,
                    "scope": "experimental_source_reconstruction_only",
                    "disk_verified": False,
                }
            )
        )
        print(
            json.dumps(
                {
                    "revision": doc["revision"],
                    "native_open_seconds": elapsed,
                    "output": str(args.output),
                },
                sort_keys=True,
            ),
            flush=True,
        )
    finally:
        artifact.close()


if __name__ == "__main__":
    main()
