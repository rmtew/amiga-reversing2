"""Review-only resident semantic editing over portable current definitions.

Open is lazy. The first semantic query explicitly constructs disposable solver
inputs; timings include that cost. Nothing native is written to the checkpoint.
Refusal discards the session, and a durable save still uses the component
writer's exact-parent publication. This does not change Restore defaults.
"""

import copy
import ctypes as C
import json
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_record_dependencies as rd
from amiga_reversing.tools import source_definition_records as sr
from amiga_reversing.tools.definition_revisions import _pin_decoder


def _affinity(current):
    # Capture a value, never borrowed mutable manifest dictionaries.
    return dc.sha(
        dc.canonical(
            {
                "header": current.manifest["header"],
                "groups": {
                    key: group
                    for key, group in current.manifest["groups"].items()
                    if key not in ("policy/entry_comments", "record_projection_inputs")
                },
            }
        )
    )


def _owner_preflight(current, start, end, name, enabled):
    # Read only the existing leaf's page and type definition. Do this before
    # hydrating all accepted instructions or allocating any solver packets.
    from amiga_reversing.tools.definition_components import PAGE

    key = "policy/seeded_entities"
    group = current.manifest["groups"].get(key)
    if group is None:
        raise ValueError("requires one named existing typed leaf")
    if group["kind"] == "paged-list":
        descriptor = group["chunks"].get(f"00000000:{start // PAGE:08x}")
        rows = [r for _, r in current._chunk(key, descriptor)] if descriptor else []
    elif group["kind"] == "value":
        rows = current._chunk(key, group["object"])
    else:
        raise ValueError("unknown owner representation")
    leaves = [
        r
        for r in rows
        if r.get("addr") == start and r.get("struct_name") == name and r.get("name")
    ]
    types = [r for r in current.value("policy/custom_structs") if r.get("name") == name]
    if (
        len(leaves) != 1
        or len(types) != 1
        or not types[0]["size"]
        or (end - start) % types[0]["size"]
    ):
        raise ValueError("requires one named existing typed leaf and integral owner")
    record = types[0]
    if (end - start) // record["size"] > 0xFFFF:
        raise ValueError("record count exceeds the native scalar domain")
    if (
        record.get("base_struct")
        or record.get("has_tag_guard")
        or record.get("tag_guard")
    ):
        raise ValueError("inherited or guarded layout needs wider analysis")
    fields = record.get("fields", [])
    if not fields or any(
        f.get("struct") or f.get("size") not in (1, 2, 4) for f in fields
    ):
        raise ValueError("requires retained primitive field views")

    def page_rows(key):
        group = current.manifest["groups"][key]
        if group["kind"] == "value":
            return current._chunk(key, group["object"])
        if group["kind"] != "paged-list":
            raise ValueError("unknown retained field representation")
        return [
            r
            for page in range(start // group.get("page_size", PAGE), (end - 1) // group.get("page_size", PAGE) + 1)
            if f"00000000:{page:08x}" in group["chunks"]
            for _, r in current._chunk(key, group["chunks"][f"00000000:{page:08x}"])
        ]

    # A span edit may bind an already represented array; it cannot introduce
    # new field declarations or silently reinterpret an overlapping layout.
    # In particular, literal-address pointer/type reads keep their prior
    # declarations. Only address-carried row transport needs recomputation.
    all_rows = page_rows("policy/seeded_entities")
    units = page_rows("source_selections")
    for row_start in range(start, end, record["size"]):
        for field in fields:
            address, width = row_start + field["offset"], field["size"]
            matching = [
                r
                for r in all_rows
                if r.get("addr") == address
                and r.get("end") == address + width
                and r.get("struct_name") == name
                and r.get("field_name") == field["name"]
                and str(r.get("field_type", "")).lower()
                == str(field.get("type", "")).lower()
                and (r.get("value_kind") or "scalar")
                == (field.get("value_kind") or "scalar")
                and (r.get("pointer_struct") or "")
                == (field.get("pointer_struct") or "")
            ]
            represented = [
                u
                for u in units
                if u.get("section_index") == 0
                and u.get("source_offset") == address
                and u.get("source_size") == width
                and u.get("kind") == "structured_data"
                and u.get("selected_owner", {}).get("struct_name") == name
                and u.get("selected_owner", {}).get("field_name") == field["name"]
            ]
            if len(matching) != 1 or len(represented) != 1:
                raise ValueError(
                    "unrepresented or ambiguous row field requires wider analysis"
                )
            if any(
                r.get("struct_name") != name
                and r.get("type") == "data"
                # A name-only alias (no extent/unit/layout) is not a competing
                # byte interpretation. Preserve it through the reconciler.
                and (r.get("end") is not None or r.get("unit") or r.get("struct_name"))
                and r.get("addr", end) < address + width
                and (r.get("end") or r.get("addr", start) + 1) > address
                for r in all_rows
            ):
                raise ValueError(
                    "overlapping field interpretation requires wider analysis"
                )
    if enabled is None:  # Source-local view: validate layout, not owner mutation.
        return
    leaf = leaves[0]
    if bool(leaf.get("source_owner_size")) == enabled:
        raise ValueError("owner span already has requested state")
    if not enabled and (
        leaf.get("source_owner_start"),
        leaf.get("source_owner_size"),
    ) != (start, end - start):
        raise ValueError("different existing owner extent")


class RecordEditSession:
    """One worker owns one immutable subject and its disposable native inputs.

    `save_owner` only adds/removes the array span of an existing typed leaf.
    Unknown shared effects/aliases refuse in the native incremental solver.
    Full analysis JSON is a diagnostic subset, never a parity certificate.
    """

    def __init__(self, current):
        self._lock = threading.RLock()
        self.current = current
        self._affinity = _affinity(current)
        self._handle = C.c_void_p()
        self._baseline = None
        self._closed = False
        self.timings = []
        self.stage_sink = None

    def _check(self, current):
        if self._closed:
            raise ValueError("closed semantic session")
        if (
            current.store.root != self.current.store.root
            or _affinity(current) != self._affinity
        ):
            raise ValueError(
                "semantic session requires unchanged owner/input/backend definitions"
            )
        current._fresh_export_subject(current.original)
        current.authenticate_objects()
        with current.store._lock(exclusive=False):
            if current.store._head_unlocked() != current.revision:
                raise ValueError("stale semantic session writer base")

    def _prepare(self):
        if self._handle.value:
            return
        began = time.perf_counter()
        self._document = self.current.document()
        self._dll, self._decoder_fd = _pin_decoder(self._document["backend_sha256"])
        program, keep = sr.prepare_program(self._dll, self._document)
        arrays = {
            name: dc._array(cls, self._document["definitions"][name])
            for name, cls in (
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
        self._keep = (program, keep, arrays, facts, io)
        f = self._dll.platform_file_record_session_raw_path_create
        f.argtypes = [
            C.c_char_p,
            C.c_char_p,
            C.c_uint32,
            C.c_uint32,
            C.c_uint32,
            C.c_char_p,
            C.POINTER(dc.IO),
            C.POINTER(sr.Program),
            C.POINTER(C.c_void_p),
            C.POINTER(C.c_void_p),
        ]
        f.restype = C.c_int
        error = C.c_void_p()
        ctx = self._document["context"]
        try:
            with tempfile.TemporaryDirectory(prefix="record-editor-") as folder:
                metadata = Path(folder) / "policy.json"
                source = Path(folder) / "original.bin"
                raw = self.current.raw
                if {"size": len(raw), "sha256": dc.sha(raw)} != self._document["input"]:
                    raise ValueError("resident original bytes disagree with checkpoint")
                source.write_bytes(raw)
                metadata.write_bytes(dc.canonical(self._document["policy"]))
                rc = f(
                    ctx["platform"].encode(),
                    str(source).encode(),
                    ctx["entry_address"],
                    1,
                    ctx["load_address"],
                    str(metadata).encode(),
                    C.byref(io),
                    C.byref(program),
                    C.byref(self._handle),
                    C.byref(error),
                )
            if rc:
                raise ValueError(
                    C.string_at(error.value).decode()
                    if error.value
                    else "session refused"
                )
        finally:
            if error.value:
                self._dll.platform_file_free_text(error)
        self.timings.append(
            {
                "operation": "accepted_decode_and_index",
                "wall_seconds": time.perf_counter() - began,
            }
        )

    def _project(self, start, end, name, enabled):
        f = self._dll.platform_file_record_session_project
        f.argtypes = [
            C.c_void_p,
            C.c_uint32,
            C.c_uint32,
            C.c_char_p,
            C.c_int,
            C.POINTER(C.c_void_p),
            C.POINTER(C.c_void_p),
        ]
        f.restype = C.c_int
        output, error = C.c_void_p(), C.c_void_p()
        began = time.perf_counter()
        try:
            if self.stage_sink:
                self.stage_sink(
                    {
                        "stage": "broad_preparation_started"
                        if enabled == -1
                        else "dependent_update_started",
                        "revision": self.current.revision,
                    }
                )
            rc = f(
                self._handle,
                start,
                end,
                name.encode(),
                enabled,
                C.byref(output),
                C.byref(error),
            )
            if rc:
                reason = (
                    C.string_at(error.value).decode()
                    if error.value
                    else "wider analysis required"
                )
                self.last_refusal = {
                    "operation": "semantic_update_refused",
                    "wall_seconds": time.perf_counter() - began,
                    "revision": self.current.revision,
                    "native": json.loads(C.string_at(output.value))
                    if output.value
                    else None,
                }
                self.timings.append(self.last_refusal)
                self.close()
                raise ValueError(reason)
            result, timing = json.loads(C.string_at(output.value))
            self.timings.append(
                {
                    "operation": "first_semantic_use"
                    if enabled == -1
                    else "owner_update_and_projection",
                    "wall_seconds": time.perf_counter() - began,
                    **timing,
                    **{k: v for k, v in result.items() if k.endswith("_seconds")},
                }
            )
            return result
        finally:
            if output.value:
                self._dll.platform_file_free_text(output)
            if error.value:
                self._dll.platform_file_free_text(error)

    def save_owner(self, *, start, end, struct_name, enabled, current=None):
        """Atomic durable span edit; explicitly lazy first-use initialization.

        Clean comparisons qualify the implementation in tests, not each save.
        Callers can supply a newer annotation-only revision from the same owner.
        Any other external movement requires a new session.
        """
        with self._lock:
            return self._save_owner(
                start=start,
                end=end,
                struct_name=struct_name,
                enabled=enabled,
                current=current,
            )

    def _save_owner(self, *, start, end, struct_name, enabled, current):
        current = current or self.current
        self._check(current)
        if (
            type(start) is not int
            or type(end) is not int
            or type(enabled) is not bool
            or not isinstance(struct_name, str)
            or not struct_name
            or "\0" in struct_name
        ):
            raise ValueError("invalid bounded record edit")
        if not 0 <= start < end <= current.manifest["header"]["input"]["size"]:
            raise ValueError("record owner outside authenticated member")
        _owner_preflight(current, start, end, struct_name, enabled)
        self._prepare()
        document = self._document
        # Lexical edits do not invalidate solver inputs. Their exact current
        # policy is carried through the existing source-definition reconciler.
        if current.revision != self.current.revision:
            document = copy.deepcopy(document)
            document["policy"]["entry_comments"] = current.value(
                "policy/entry_comments"
            )
            document["admission_policy_sha256"] = dc.sha(
                dc.canonical(document["policy"])
            )
            document = dc.seal(document)
        policy = copy.deepcopy(document["policy"])
        leaves = [
            r
            for r in policy.get("seeded_entities", [])
            if r.get("addr") == start
            and r.get("struct_name") == struct_name
            and r.get("name")
        ]
        types = [
            r for r in policy.get("custom_structs", []) if r.get("name") == struct_name
        ]
        if (
            len(leaves) != 1
            or len(types) != 1
            or not types[0]["size"]
            or (end - start) % types[0]["size"]
        ):
            raise ValueError(
                "requires one named existing typed leaf and integral owner"
            )
        leaf = leaves[0]
        if bool(leaf.get("source_owner_size")) == enabled:
            raise ValueError("owner span already has requested state")
        if not enabled and (
            leaf.get("source_owner_start"),
            leaf.get("source_owner_size"),
        ) != (start, end - start):
            raise ValueError("different existing owner extent")
        if self._baseline is None:
            self._baseline = self._project(start, end, struct_name, -1)
        if enabled:
            leaf.update(source_owner_start=start, source_owner_size=end - start)
        else:
            leaf.pop("source_owner_start", None)
            leaf.pop("source_owner_size", None)
        try:
            after = self._project(start, end, struct_name, int(enabled))
            result = rd.reconcile_owner_trial(
                document,
                self._baseline,
                after,
                policy,
                expected_revision=document["revision"],
            )
            self._check(current)
            began = time.perf_counter()
            saved = current.store.import_current(
                result, current.original, expected_parent=current.revision
            )
        except BaseException:
            self.close()
            raise
        self.timings.append(
            {
                "operation": "durable_component_commit",
                "wall_seconds": time.perf_counter() - began,
            }
        )
        self.current, self._document, self._baseline = saved, result, after
        self._affinity = _affinity(saved)
        return saved

    def close(self):
        with self._lock:
            self._close()

    def _close(self):
        if self._handle.value:
            self._dll.platform_file_record_session_destroy.argtypes = [C.c_void_p]
            self._dll.platform_file_record_session_destroy(self._handle)
            self._handle = C.c_void_p()
        # _pin_decoder's sealed image is process-owned, not session-owned.
        # Closing its fd here could alias a later dlopen and break another view.
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class OwnerJobs:
    """A split route to the same worker, not another service or analysis cache.

    One independent process owns slow native work. The foreground keeps its
    explicit immutable revision and can read/write it without that process's
    queue or lock. A result never refreshes/rebases the foreground implicitly.
    EOF stops unfinished children; atomic revision publication still applies.
    """

    def __init__(self):
        self._folder = tempfile.TemporaryDirectory(prefix="restore-owner-jobs-")
        self._jobs = {}

    def start(self, current, values):
        if any(j["process"].poll() is None for j in self._jobs.values()):
            raise ValueError("one broad job may run per client")
        if set(values) != {"start", "end", "struct_name", "enabled"}:
            raise ValueError("invalid owner job fields")
        if (
            type(values["start"]) is not int
            or type(values["end"]) is not int
            or type(values["enabled"]) is not bool
            or not isinstance(values["struct_name"], str)
        ):
            raise ValueError("invalid owner job values")
        current._fresh_export_subject(current.original)
        if current.store.resolve_head() != current.revision:
            raise ValueError("stale owner job base; refresh first")
        key = str(len(self._jobs) + 1)
        path = Path(self._folder.name) / key
        output, error = (
            path.with_suffix(".jsonl").open("wb"),
            path.with_suffix(".err").open("wb"),
        )
        try:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "amiga_reversing.tools.definition_edit_session",
                    "--store",
                    str(current.store.root.resolve()),
                    "--original",
                    str(current.original.resolve()),
                    "--revision",
                    current.revision,
                    "--job-events",
                ],
                stdin=subprocess.PIPE,
                stdout=output,
                stderr=error,
                cwd=dc.ROOT,
            )
            process.stdin.write(
                (
                    json.dumps(
                        {
                            "operation": "owner",
                            "expected_revision": current.revision,
                            **values,
                        }
                    )
                    + "\n"
                ).encode()
            )
            process.stdin.close()
        finally:
            output.close()
            error.close()
        self._jobs[key] = {
            "process": process,
            "path": path,
            "base": current.revision,
            "started": time.perf_counter(),
        }
        return {"job_id": key, "subject_revision": current.revision}

    def status(self, current, key):
        if key not in self._jobs:
            raise ValueError("unknown owner job")
        j = self._jobs[key]
        status = j["process"].poll()
        raw = j["path"].with_suffix(".jsonl").read_bytes()
        if len(raw) > 1048576:
            raise ValueError("owner job reply exceeds bounded protocol")
        lines = raw.split(b"\n")[:-1]  # Ignore a partial final write.
        replies = [json.loads(line) for line in lines if line]
        head = current.store.resolve_head()
        return {
            "job_id": key,
            "running": status is None,
            "exit_code": status,
            "subject_revision": j["base"],
            "current_head": head,
            "subject_is_current": head == j["base"],
            "refresh_required": head != current.revision,
            "elapsed_seconds": time.perf_counter() - j["started"],
            "replies": replies,
            "error_tail": j["path"]
            .with_suffix(".err")
            .read_bytes()[-4096:]
            .decode(errors="replace")
            if status
            else "",
        }

    def close(self):
        for j in self._jobs.values():
            p = j["process"]
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        self._folder.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def main(argv=None):
    """Small JSON-lines worker entry; EOF closes the resident session.

    python -m amiga_reversing.tools.definition_edit_session \
        --store CURRENT --original ORIGINAL --revision REVISION

    Every command names `expected_revision`. `owner` additionally names start,
    end, struct_name and enabled. `bind_record_view` names producer, end,
    struct_name and count; `remove_record_view` names producer. Those are local
    source typing, never global value-flow seeds, and do not prepare the solver.
    `set_routine_source_inputs` names start/end and either enabled_registers or
    from_call={start, site}. The latter derives nominal callee roles from an
    accepted producer ending at one direct PC-relative call; it does not admit
    return effects. `reset_routine_source_inputs` names start. Both use the same
    atomic current-definition writer, not `owner` preparation.
    `view` names offset; comment operations use
    the existing add/replace/remove writers. No export, journal or disk gate
    is a precondition to an ordinary command.

    `start_owner` runs that same wider operation in a separate process and
    returns a job_id immediately. `job_status` polls without waiting. Fast
    commands keep using this foreground route. `refresh` resolves and opens
    the writer HEAD explicitly; no job result silently rebases current facts.
    Keep the stream open while jobs run; EOF stops unfinished jobs.
    """
    import argparse
    from contextlib import ExitStack

    from amiga_reversing.tools.definition_revisions import RevisionStore

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", required=True)
    parser.add_argument("--original", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--job-events", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    began = time.perf_counter()
    current = RevisionStore(args.store).open_current(
        args.original, revision=args.revision
    )
    with ExitStack() as scope:
        session = scope.enter_context(current.edit_session())
        jobs = scope.enter_context(OwnerJobs())
        if args.job_events:
            session.stage_sink = lambda event: print(json.dumps(event), flush=True)
        print(
            json.dumps(
                {
                    "revision": current.revision,
                    "semantic_prepared": False,
                    "open_seconds": time.perf_counter() - began,
                }
            ),
            flush=True,
        )
        for line in sys.stdin:
            operation = None
            try:
                command = json.loads(line)
                if not isinstance(command, dict):
                    raise ValueError("commands must be JSON objects")
                if command.pop("expected_revision") != current.revision:
                    raise ValueError("stale command revision")
                operation = command.pop("operation")
                result = {}
                if operation == "start_owner":
                    result["job"] = jobs.start(current, command)
                elif operation == "job_status":
                    if set(command) != {"job_id"}:
                        raise ValueError("invalid job status fields")
                    result["job"] = jobs.status(current, command["job_id"])
                elif operation == "refresh":
                    if command:
                        raise ValueError("refresh takes no guessed revision")
                    session.close()
                    head = current.store.resolve_head()
                    current = current.store.open_current(
                        current.original, revision=head
                    )
                    session = scope.enter_context(current.edit_session())
                    result["refreshed"] = True
                elif operation == "owner":
                    if set(command) != {"start", "end", "struct_name", "enabled"}:
                        raise ValueError("invalid owner command fields")
                    current = session.save_owner(**command, current=current)
                    result["timings"] = session.timings
                elif operation == "view":
                    if (
                        set(command) not in ({"offset"}, {"offset", "rendered"})
                        or type(command.get("rendered", True)) is not bool
                    ):
                        raise ValueError("invalid view command fields")
                    result["view"] = current.view().query(
                        command["offset"],
                        expected_revision=current.revision,
                        rendered=command.get("rendered", True),
                    )
                elif operation in ("bind_record_view", "remove_record_view"):
                    required = (
                        {"producer"}
                        if operation == "remove_record_view"
                        else {"producer", "end", "struct_name", "count"}
                    )
                    if set(command) != required:
                        raise ValueError("invalid source record-view fields")
                    current = getattr(current, operation)(
                        **command, expected_revision=current.revision
                    )
                    result["timings"] = current.commit_profile
                elif operation in (
                    "set_routine_source_inputs",
                    "reset_routine_source_inputs",
                ):
                    required = (
                        {"start"}
                        if operation == "reset_routine_source_inputs"
                        else {"start", "end", "enabled_registers"}
                    )
                    if set(command) != required and not (
                        operation == "set_routine_source_inputs"
                        and set(command)
                        in (
                            {"start", "end", "from_call"},
                            {"start", "end", "from_call", "entry_context"},
                        )
                    ):
                        raise ValueError("invalid routine source-input fields")
                    current = getattr(current, operation)(
                        **command, expected_revision=current.revision
                    )
                    result["timings"] = current.commit_profile
                elif operation in ("add_comment", "replace_comment", "remove_comment"):
                    required = (
                        {"offset"}
                        if operation == "remove_comment"
                        else {"offset", "text"}
                    )
                    if set(command) != required:
                        raise ValueError("invalid annotation command fields")
                    current = getattr(current, operation)(
                        **command, expected_revision=current.revision
                    )
                else:
                    raise ValueError("unsupported session operation")
                print(json.dumps({"revision": current.revision, **result}), flush=True)
            except (ValueError, KeyError, TypeError) as error:
                print(
                    json.dumps(
                        {
                            "revision": current.revision,
                            "error": str(error),
                            **(
                                {"timings": session.timings}
                                if operation == "owner"
                                else {}
                            ),
                        }
                    ),
                    flush=True,
                )


if __name__ == "__main__":
    main()
