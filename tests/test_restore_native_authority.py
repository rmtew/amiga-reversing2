"""Explicit native/media authority through normal Restore, never default credit."""

import shutil
import tempfile
from pathlib import Path
import pytest

from tests.restore_workflow.fixture import ROOT, real_server
from tests.restore_workflow.run import Session
from tests.test_disk_set import fixture
from tests.test_definition_call_inputs import call_routine


def test_combined_authority_is_explicit_and_revision_bound(tmp_path):
    root = Path(tempfile.mkdtemp(prefix="restore_tool_pin_", dir=ROOT / "targets"))
    root.rmdir()
    try:
        _, root, paths, _ = fixture(tmp_path, project_root=ROOT, target_name=root.name)
        with real_server() as origin:
            c = Session(origin, {"root": root, "target": root.name})
            base = c.call("state", migrate_current_definitions=True, media_paths=paths)[
                "revision"
            ]
            media = c.call(
                "state", input_authority="sealed_media_v1", expected_revision=base
            )
            pin = c.call(
                "state",
                input_authority="sealed_media_tool_v1",
                expected_revision=media["revision"],
            )
            assert pin["revision"] != base
            assert pin["tool_authority"]["kind"] == "sealed_native_v1"
            import pytest

            from tests.restore_workflow.cases import OperationRefusal

            with pytest.raises(OperationRefusal, match="authority changed"):
                c.call(
                    "query",
                    member_id="main",
                    kind="source_diff",
                    base_revision=base,
                    revision=pin["revision"],
                )
            import errno
            import os

            from amiga_reversing.disasm import c_backend

            dll = c_backend._cached_platform_file_dll(ROOT)
            fd = dll._amiga_image_fd
            at = pin["tool_authority"]["size"] - 1
            with pytest.raises(OSError, match="Operation not permitted") as blocked:
                os.pwrite(fd, os.pread(fd, 1, at), at)
            assert blocked.value.errno == errno.EPERM
            media_only = c.call(
                "state",
                input_authority="sealed_media_v1",
                expected_revision=pin["revision"],
            )
            assert media_only["revision"] == media["revision"] and media_only[
                "tool_authority"
            ] == {"kind": "mutable"}
            assert (
                c.call(
                    "state",
                    input_authority="mutable",
                    expected_revision=media_only["revision"],
                )["revision"]
                == base
            )
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_paired_mutable_and_combined_fixed_touch_work_gate(tmp_path):
    """Same project/edit in both explicit modes; mutable failure stays a failure."""
    import json
    import os

    from tests.restore_workflow.scaling import disk_scale_samples, evaluate

    samples = []
    with real_server() as origin:
        parent = Session(origin, {"root": tmp_path, "target": "unused"})
        for sample, _ in disk_scale_samples(
            parent, authorities=(None, "sealed_media_tool_v1")
        ):
            samples.append(sample)
    mutable, sealed = samples[::2], samples[1::2]
    result = {"mutable_work_failures": evaluate(mutable, disk=True),
              "sealed_work_failures": evaluate(sealed, disk=True), "samples": samples}
    # Preserve observations even if a final assertion exposes an observer defect.
    if output := os.environ.get("RESTORE_AUTHORITY_PAIR_RECEIPT"):
        Path(output).write_text(json.dumps(result, sort_keys=True))
    assert len(mutable) == len(sealed) == 5
    assert evaluate(mutable, disk=True) == ["whole_image_hash_under_writer_lock"]
    assert evaluate(sealed, disk=True) == []
    for old, new in zip(mutable, sealed):
        assert old["media_identities"] == new["media_identities"]
        assert old["source_sha256"] == new["source_sha256"]
        assert old["export_tree"] == new["export_tree"]
        assert old["authority"]["backend_sha256"] == new["authority"]["backend_sha256"]
        assert old["authority"]["tool"] == {"kind": "mutable"}
        assert new["authority"]["tool"]["kind"] == "sealed_native_v1"
        assert not new["admission_detail"]["initial_migration"]
        assert not any(new["admission_detail"]["work"].values())
        for metric in ("decoded_instruction_visits", "dependency_nodes_visited", "copied_definition_bytes"):
            assert old["reconciliation"]["ordinary_work"][metric] == new["reconciliation"]["ordinary_work"][metric]
        scope = new["actual_scope"]
        assert scope["__coverage__"]["sealed_native_guard_checks"] is True
        assert scope["__coverage__"]["sealed_media_guard_checks"] is True
        assert scope["cold_open:state"]["sealed_native_auth_read_bytes"] > 0
        assert scope["cold_open:state"]["native_image_admission_read_bytes"] > 0
        assert scope["browse:inspect"]["sealed_native_guard_checks"] > 0
        for phase, row in scope.items():
            if phase.startswith(("browse:", "save:")):
                for metric in ("native_tool_auth_read_bytes", "sealed_native_auth_read_bytes",
                               "native_image_admission_read_bytes"):
                    assert row[metric] == 0, metric
        locked = [row for phase, row in scope.items()
                  if phase.startswith("save:") and row.get("exclusive_lock_held_seconds", 0)]
        assert locked, "completed save must exercise publication lock instrumentation"
        for row in locked:
            assert row["sealed_native_guard_checks_under_lock"] > 0
            assert row["sealed_media_guard_checks_under_lock"] > 0
            for metric in ("image_read_bytes_under_lock", "image_hash_bytes_under_lock", "sealed_media_read_bytes_under_lock",
                           "native_tool_auth_read_bytes_under_lock", "sealed_native_auth_read_bytes_under_lock",
                           "native_image_admission_read_bytes_under_lock"):
                assert row[metric] == 0, metric
    print(json.dumps({"mutable_work_failures": result["mutable_work_failures"],
                      "sealed_work_failures": result["sealed_work_failures"],
                      "rows": [{k: sample[k] for k in ("mode", "unrelated_owners", "media_bytes", "authority",
                                 "admission_seconds", "cold_reopen_seconds", "foreground_seconds", "durable_seconds",
                                 "browse_seconds", "export_seconds")} for sample in samples]}, sort_keys=True))


def _tool_root(tmp_path):
    from amiga_reversing.disasm import c_backend

    root = tmp_path / "native"
    build = root / "src" / "build"
    build.mkdir(parents=True)
    source = Path(c_backend.native_backend_identity(ROOT)["path"])
    tool = build / "libamiga_backend.so"
    shutil.copyfile(source, tool)
    for name in (
        "platform_file_lib.dll",
        "m68k_assembler_lib.dll",
        "m68k_disassembler_lib.dll",
        "platform_disk_lib.dll",
    ):
        (build / name).symlink_to(tool.name)
    return root, tool


def test_executed_tool_pin_mutation_switch_restart_and_exact_build(
    tmp_path, monkeypatch
):
    import mmap
    from concurrent.futures import ThreadPoolExecutor

    import pytest

    from amiga_reversing.disasm.source_package import validate_source_package
    from tests.restore_workflow.cases import OperationRefusal
    from tests.restore_workflow.fixture import fresh_server

    root = Path(
        tempfile.mkdtemp(prefix="restore_tool_lifecycle_", dir=ROOT / "targets")
    )
    root.rmdir()
    try:
        _, root, paths, _ = fixture(tmp_path, project_root=ROOT, target_name=root.name)
        originals = {k: Path(p).read_bytes() for k, p in paths.items()}
        with real_server() as origin:
            c = Session(origin, {"root": root, "target": root.name})
            base = c.call("state", migrate_current_definitions=True, media_paths=paths)[
                "revision"
            ]
        native, tool = _tool_root(tmp_path)
        original_tool = tool.read_bytes()
        other = tmp_path / "other"
        shutil.copytree(native, other, symlinks=True)
        monkeypatch.setenv("AMIGA_C_BACKEND_DLL_ROOT", str(native))
        with tool.open("r+b") as writable, mmap.mmap(writable.fileno(), 0) as mapped:
            control = {}
            with fresh_server(profile_scope=True, scope_control=control) as (
                origin,
                stats,
            ):
                c = Session(origin, {"root": root, "target": root.name})
                pinned = c.call(
                    "state",
                    input_authority="sealed_media_tool_v1",
                    expected_revision=base,
                )
                row = c.call("inspect", member_id="main", source_offset=0)
                control["mark"]("pinned_save")
                resource = control["resource"]
                resource("publication_arm", directory=str(root), stage="at_replace")
                try:
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        pending = pool.submit(
                            c.call,
                            "interpret",
                            member_id="main",
                            expected_revision=row["revision"],
                            command_id="comment.edit",
                            context=row["commands"]["context"],
                            parameters={"text": "Actual sealed execution image."},
                            evidence={
                                "reason": "Explicit execution-image authority.",
                                "evidence_refs": [row["locator"]["row_key"]],
                            },
                        )
                        reached = resource("publication_wait")
                        assert reached["checks_completed"] == 1
                        mapped[-1] ^= 1
                        changed = bytearray(originals["custom"])
                        changed[-1] ^= 1
                        Path(paths["custom"]).write_bytes(changed)
                        resource("publication_release")
                        saved = pending.result(timeout=30)
                    assert c.ready()["revision"] == saved["revision"]
                    assert (
                        c.call("inspect", member_id="main", source_offset=0)[
                            "tool_authority"
                        ]
                        == pinned["tool_authority"]
                    )
                    package = validate_source_package(
                        c.call("export", revision=saved["revision"])["package"]
                    )
                    build = tmp_path / "rebuilt"
                    proof = c.call(
                        "build", expected_revision=saved["revision"], output=str(build)
                    )
                    assert proof["tool_authority"] == pinned["tool_authority"]
                    reviewed = c.call(
                        "review",
                        member_id="main",
                        expected_revision=saved["revision"],
                        action_id=saved["action"]["action_id"],
                        decision="accept",
                        reason="Pinned exact rebuild.",
                        verification_id=proof["receipt_id"],
                    )
                    assert (
                        reviewed["decision"]["verification_id"] == proof["receipt_id"]
                    )
                    assert all(
                        (build / (k + ".img")).read_bytes() == v
                        for k, v in originals.items()
                    )
                    with pytest.raises(OperationRefusal):
                        c.call(
                            "state",
                            input_authority="mutable",
                            expected_revision=saved["revision"],
                        )
                    resource("publication_rebind", root=str(other))
                    with pytest.raises(OperationRefusal, match="binding changed"):
                        c.call("inspect", member_id="main", source_offset=0)
                    resource("publication_rebind", root=str(native))
                finally:
                    resource("publication_disarm")
                work = stats  # populated on server shutdown
            scope = work["definition_scope"]
            phase = scope["pinned_save:interpret"]
            assert scope["__coverage__"]["sealed_native_guard_checks"] is True
            assert phase["sealed_native_guard_checks_under_lock"] > 0
            assert (
                phase["native_tool_auth_read_bytes_under_lock"]
                == phase["image_read_bytes_under_lock"]
                == phase["sealed_native_auth_read_bytes_under_lock"]
                == 0
            )
            Path(paths["custom"]).write_bytes(originals["custom"])
            with fresh_server() as (origin, _):
                c = Session(origin, {"root": root, "target": root.name})
                with pytest.raises(OperationRefusal):
                    c.call("inspect", member_id="main", source_offset=0)
            mapped[-1] ^= 1
            # With the tool restored, isolate the original-media restart boundary.
            # A live sealed lease accepts approved bytes; a fresh process must
            # re-authenticate aliases rather than silently re-admit replacements.
            changed = bytearray(originals["custom"])
            changed[-1] ^= 1
            Path(paths["custom"]).write_bytes(changed)
            try:
                with fresh_server() as (origin, _):
                    c = Session(origin, {"root": root, "target": root.name})
                    with pytest.raises(OperationRefusal):
                        c.call("state")
                Path(paths["custom"]).unlink()
                with fresh_server() as (origin, _):
                    c = Session(origin, {"root": root, "target": root.name})
                    with pytest.raises(OperationRefusal):
                        c.call("state")
            finally:
                Path(paths["custom"]).write_bytes(originals["custom"])
        assert tool.read_bytes() == original_tool
        monkeypatch.setenv("AMIGA_C_BACKEND_DLL_ROOT", str(other))
        with fresh_server() as (origin, _):
            c = Session(origin, {"root": root, "target": root.name})
            assert c.ready()["revision"] == saved["revision"]
            assert (
                validate_source_package(
                    c.call("export", revision=saved["revision"])["package"]
                )
                == package
            )
            unpinned = c.call(
                "state", input_authority="mutable", expected_revision=saved["revision"]
            )
            assert unpinned["tool_authority"] == {"kind": "mutable"}
            with pytest.raises(OperationRefusal, match="stale_verification"):
                c.call(
                    "review",
                    member_id="main",
                    expected_revision=unpinned["revision"],
                    action_id=saved["action"]["action_id"],
                    decision="accept",
                    reason="Old tool authority.",
                    verification_id=proof["receipt_id"],
                )
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_tool_pin_unavailable_and_interrupted_preserves_parent(tmp_path, monkeypatch):
    import pytest

    from amiga_reversing.disasm import c_backend
    from amiga_reversing.disasm import restoration_current_disk as disk
    from tests.restore_workflow.cases import OperationRefusal

    root = Path(tempfile.mkdtemp(prefix="restore_tool_fault_", dir=ROOT / "targets"))
    root.rmdir()
    try:
        _, root, paths, _ = fixture(tmp_path, project_root=ROOT, target_name=root.name)
        with real_server() as origin:
            c = Session(origin, {"root": root, "target": root.name})
            base = c.call("state", migrate_current_definitions=True, media_paths=paths)[
                "revision"
            ]
            args = {
                "input_authority": "sealed_media_tool_v1",
                "expected_revision": base,
            }
            dll = c_backend._cached_platform_file_dll(ROOT)
            with monkeypatch.context() as patch:
                patch.setattr(dll, "_amiga_immutable_image", False)
                with pytest.raises(OperationRefusal, match="unavailable"):
                    c.call("state", **args)
                assert (
                    c.call("inspect", member_id="main", source_offset=0)[
                        "instructions"
                    ]["items"][0]["bytes"]
                    == "7007"
                )
            assert c.ready()["revision"] == base
            with monkeypatch.context() as patch:
                patch.setattr(
                    disk,
                    "_publish",
                    lambda *a, **kw: (_ for _ in ()).throw(
                        OSError("interrupted tool pin")
                    ),
                )
                with pytest.raises(OperationRefusal, match="interrupted tool pin"):
                    c.call("state", **args)
            assert c.ready()["revision"] == base
            pinned = c.call("state", **args)
            # An explicit full-authentication downgrade remains available on
            # a loader without an immutable-image capability; no silent mode flip.
            with monkeypatch.context() as patch:
                patch.setattr(dll, "_amiga_immutable_image", False)
                patch.setattr(dll, "_amiga_image_fd", None)
                restored = c.call(
                    "state",
                    input_authority="mutable",
                    expected_revision=pinned["revision"],
                )
                assert restored["revision"] == base and restored["tool_authority"] == {
                    "kind": "mutable"
                }
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_actual_sealed_bytes_not_claimed_native_identity():
    import hashlib
    from types import SimpleNamespace

    import pytest

    from amiga_reversing.disasm import c_backend
    from amiga_reversing.disasm.sealed_media import SealedImage
    from amiga_reversing.disasm.sealed_native import SealedNative

    actual = b"wrong"
    expected = b"right"
    assert len(actual) == len(expected)
    image = SealedImage(
        actual, size=len(actual), sha256=hashlib.sha256(actual).hexdigest()
    )
    original = c_backend._cached_platform_file_dll(ROOT)._amiga_loaded_identity
    identity = (original[0], hashlib.sha256(expected).hexdigest(), *original[2:])
    dll = SimpleNamespace(
        _amiga_image_fd=image.fd,
        _amiga_immutable_image=True,
        _amiga_loaded_identity=identity,
    )
    try:
        with pytest.raises(
            ValueError, match="executed sealed native image identity differs"
        ):
            SealedNative(
                dll,
                {
                    "kind": "sealed_native_v1",
                    "sha256": identity[1],
                    "size": len(actual),
                },
            )
    finally:
        image.close()


def test_paired_field_save_foreground_conflict_and_inverse(tmp_path):
    """Same nominal removal under both authorities, with real off-lock overlap."""
    import json
    import os
    import threading
    import time
    from unittest.mock import patch

    import pytest

    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    from amiga_reversing.tools import definition_checkpoint as dc, definition_routine_inputs as routines, definition_type_scopes as scopes
    from tests.restore_workflow.cases import OperationRefusal, source
    from tests.restore_workflow.fixture import fresh_server, nominal_pair_metadata

    root = Path(tempfile.mkdtemp(prefix="restore_authority_session_", dir=ROOT / "targets"))
    root.rmdir()
    text = " SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n rts\n"
    raw, _ = assemble_platform_source_text_with_c_backend("amiga-raw", text, project_root=ROOT)
    samples = []
    try:
        _, root, paths, _ = fixture(tmp_path, project_root=ROOT, target_name=root.name,
            main_data=raw, main_text=text, return_offset=4, main_metadata=nominal_pair_metadata())
        project = {"root": root, "target": root.name}
        with real_server() as origin:
            c = Session(origin, project)
            c.call("state", migrate_current_definitions=True, media_paths=paths)
            for authority in (None, "sealed_media_tool_v1"):
                base = c.ready()["revision"]
                if authority:
                    base = c.call("state", input_authority=authority, expected_revision=base)["revision"]
                baseline = source(c)
                for overlap in (False, True):
                    def act(command, parameters):
                        row = c.call("inspect", member_id="main", source_offset=0)
                        return c.call("interpret", member_id="main", expected_revision=row["revision"],
                            command_id=command,
                            context=row["commands"]["context"] if command == "comment.edit" else row["target_context"],
                            parameters=parameters, evidence={"reason": "Paired authority live-session control.",
                                "evidence_refs": [row["locator"]["row_key"]]})

                    prior = None
                    if overlap:
                        prior = c.complete(act("target.custom_struct_field.rename",
                            {"struct_name": "Pair", "offset": 2, "name": "intermediate"}), member_id="main")
                    entered, release = threading.Event(), threading.Event()
                    invocations = []
                    clocks = {}
                    original, local, regional = dc.reconcile_artifact, routines._native, scopes.region_bundle
                    def gate(*args, _real=original, **kwargs):
                        invocations.append(1)
                        if len(invocations) == 1:
                            clocks["entered"] = time.perf_counter()
                            entered.set()
                            assert release.wait(45), "real propagation watchdog expired"
                        return _real(*args, **kwargs)
                    def local_gate(*args, **kwargs):
                        return gate(*args, _real=local, **kwargs)
                    def regional_gate(*args, **kwargs):
                        return gate(*args, _real=regional, **kwargs)
                    with patch.object(dc, "reconcile_artifact", gate), patch.object(routines, "_native", local_gate), patch.object(scopes, "region_bundle", regional_gate):
                        started = time.perf_counter()
                        pending = act("target.custom_struct_field.remove", {"struct_name": "Pair", "offset": 2})
                        dispatch = time.perf_counter() - started
                        try:
                            assert entered.wait(30), "field save never entered real native propagation"
                            foreground_started = time.perf_counter()
                            seen = c.call("inspect", member_id="main", source_offset=0)
                            browse = time.perf_counter() - foreground_started
                            if overlap:
                                foreground = c.call("rollback", member_id="main", expected_revision=seen["revision"],
                                    action_id=prior["action"]["action_id"])
                            else:
                                foreground = act("comment.edit", {"text": "Independent foreground note."})
                            foreground_seconds = time.perf_counter() - foreground_started
                            assert not release.is_set(), "foreground completed only after releasing propagation"
                        finally:
                            clocks["released"] = time.perf_counter()
                            release.set()
                        if overlap:
                            with pytest.raises(OperationRefusal) as refused:
                                c.complete(pending, member_id="main")
                            job = refused.value.payload
                            assert job["outcome"] == "conflict", job
                            completed_seconds = time.perf_counter() - started
                            assert c.ready()["revision"] == base
                        else:
                            saved = c.complete(pending, member_id="main")
                            completed_seconds = time.perf_counter() - started
                            job = saved["job"]
                            assert job["discarded_work"] == job["retried_work"] == 0
                            restart_started = time.perf_counter()
                            with fresh_server() as (fresh, _):
                                restart_ready = time.perf_counter()
                                reopened = Session(fresh, project)
                                row = reopened.call("inspect", member_id="main", source_offset=0)
                                restart_read = time.perf_counter()
                                assert "2(a0)" in row["instructions"]["items"][0]["text"]
                                assert "Independent foreground note." in str(row)
                            inverse = c.call("rollback", member_id="main", expected_revision=saved["revision"],
                                action_id=saved["action"]["action_id"])
                            restored = c.call("rollback", member_id="main", expected_revision=inverse["revision"],
                                action_id=foreground["action"]["action_id"])
                            assert restored["revision"] == base
                    assert source(c) == baseline
                    with fresh_server() as (fresh, _):
                        reopened = Session(fresh, project)
                        assert reopened.ready()["revision"] == base
                        assert source(reopened) == baseline
                    samples.append({"authority": authority or "mutable", "overlap": overlap,
                        "dispatch_seconds": dispatch, "foreground_browse_seconds": browse,
                        "foreground_durable_seconds": foreground_seconds,
                        "foreground_completed_before_release": True,
                        "completed_seconds_including_gate": completed_seconds,
                        "deterministic_gate_seconds": clocks["released"] - clocks["entered"],
                        "fresh_server_startup_seconds": None if overlap else restart_ready - restart_started,
                        "fresh_process_through_semantic_read_seconds": None if overlap else restart_read - restart_started,
                        "outcome": job["outcome"], "discarded_work": job["discarded_work"],
                        "retried_work": job["retried_work"], "native_invocations": len(invocations),
                        "fresh_semantics_and_exact_inverse": True})
        if output := os.environ.get("RESTORE_AUTHORITY_SESSION_RECEIPT"):
            Path(output).write_text(json.dumps(samples, sort_keys=True))
        print(json.dumps(samples, sort_keys=True))
    finally:
        shutil.rmtree(root, ignore_errors=True)


@pytest.mark.parametrize('disk',[False,True])
def test_raw_saved_tool_custody_serves_complete_semantic_operation(tmp_path,call_routine,record_property,disk):
    """Same complete public operation under explicit and unchanged fallback."""
    import copy,time
    from tests.test_accepted_call_boundary import normal_active_call,normal_edit,replace_call_effect,instruction_text,clean_context_agreement
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.cases import undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    samples=[]
    for extra in (0,64):
        folder=tmp_path/str(extra);folder.mkdir()
        with normal_active_call(folder,call_routine.document()['policy'],disk,extra) as (c,f,_):
            normal_edit(c,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
            packages=[]
            for mode in ('mutable','sealed_media_tool_v1' if disk else 'sealed_native_v1'):
                prior=c.ready()['revision']
                if mode!='mutable':
                    set_phase('raw_tool_admission');started=time.perf_counter()
                    with measured() as admission:
                        pin=(Session(c.origin,f).call('state',input_authority=mode,expected_revision=prior) if disk
                             else c.call('state',tool_authority=mode,expected_revision=prior))
                    admission_seconds=time.perf_counter()-started
                    assert pin['revision']!=prior,'raw tool authority request was ignored'
                    assert pin['tool_authority']['kind']=='sealed_native_v1'
                else:pin={'revision':prior,'tool_authority':{'kind':'mutable'}};admission={};admission_seconds=0
                contract=copy.deepcopy(f['call_contract']);contract['results']=[]
                for row in contract['effects']['registers']['locations']:
                    if row['location']['register']=='A2':row['effect']='clobbered'
                set_phase('raw_tool_custody');began=time.perf_counter()
                with measured(read_sets=True,allocation_counts=True) as work:
                    changed=replace_call_effect(c,f,disk,contract,known_summary_id=f['call_contract']['function_summary_id'])
                    durable=time.perf_counter()-began
                    assert 'Cell_admitted_value' not in instruction_text(c,12)
                    assert 'Cell_admitted_value' in instruction_text(c,18)
                    usable=time.perf_counter()-began
                packages.append(c.call('export',binary_assets=True)['package'])
                assert changed['job']['binding']['tool_authority']==pin['tool_authority']
                if mode!='mutable':
                    clean_context_agreement(f,disk)
                    control={}
                    with fresh_server(profile_scope=True,scope_control=control) as (fresh,cold):
                        reopened=MemberSession(fresh,f);control['mark']('raw_cold_reopen')
                        assert 'Cell_admitted_value' not in instruction_text(reopened,12)
                        control['mark']('raw_repeat_reopen')
                        assert 'Cell_admitted_value' not in instruction_text(reopened,12)
                        undo(reopened,changed['action']);assert reopened.ready()['revision']==pin['revision']
                    cold_work=cold['definition_scope']
                else:undo(c,changed['action']);cold_work={}
                assert c.ready()['revision']==pin['revision']
                samples.append({'disk':disk,'mode':mode,'unrelated_routines':extra,'durable_seconds':durable,'usable_seconds':usable,
                    'admission_seconds':admission_seconds,'admission_work':admission,'cold_work':cold_work,
                    'implementation_sources':{phase:row.get('implementation_auth_sources',{}) for phase,row in work.items()},
                    'work':{phase:{k:v for k,v in row.items() if isinstance(v,(int,float,bool))} for phase,row in work.items()}})
            assert packages[0]==packages[1],'tool authority changed emitted source/asset tree'
    record_property('raw_native_custody',samples)
    for sample in samples:
        phases=[v for k,v in sample['work'].items() if k!='__coverage__']
        reads=sum(v.get('native_tool_auth_read_bytes',0) for v in phases)
        locked=sum(v.get('native_tool_auth_read_bytes_under_lock',0) for v in phases)
        if not sample['disk']:assert sum(v.get('original_input_auth_bytes',0) for v in phases)>0,'raw original currency was silently pinned'
        if sample['disk'] and sample['mode']!='mutable':
            assert sum(v.get('image_read_bytes_under_lock',0) for v in phases)==0, 'sealed disk reauthenticated bulk media under the writer lock'
        if sample['mode']=='mutable':assert reads>0 and locked>0
        else:
            assert reads==locked==0,'completed operation still authenticates mutable native paths'
            assert sum(v.get('sealed_native_guard_checks',0) for v in phases)>0


def test_raw_tool_pin_lifecycle_keeps_original_currency_and_actual_image(tmp_path,monkeypatch,record_property):
    import mmap,os
    import pytest
    from tests.restore_workflow.fixture import project_fixture,fresh_server
    from tests.restore_workflow.cases import OperationRefusal,source
    from tests.restore_workflow.cases import undo
    from amiga_reversing.disasm import c_backend
    with project_fixture() as f:
        with real_server() as origin:
            c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
            from amiga_reversing.tools import definition_components as cc
            dll=c_backend._cached_platform_file_dll(ROOT)
            with monkeypatch.context() as patch:
                patch.setattr(dll,'_amiga_immutable_image',False)
                with pytest.raises(OperationRefusal,match='unavailable'):
                    c.call('state',tool_authority='sealed_native_v1',expected_revision=base)
            assert c.ready()['revision']==base
            with monkeypatch.context() as patch:
                def interrupted(*args,**kwargs):raise OSError('interrupted raw native admission')
                patch.setattr(cc,'_publish',interrupted)
                with pytest.raises(OperationRefusal,match='interrupted raw native admission'):
                    c.call('state',tool_authority='sealed_native_v1',expected_revision=base)
            assert c.ready()['revision']==base
        native,tool=_tool_root(tmp_path);original_tool=tool.read_bytes()
        alternative=tmp_path/'alternative.so';alternative.write_bytes(original_tool)
        monkeypatch.setenv('AMIGA_C_BACKEND_DLL_ROOT',str(native))
        original=f['original'].read_bytes()
        with fresh_server() as (origin,_):
            c=Session(origin,f);before=source(c)
            pin=c.call('state',tool_authority='sealed_native_v1',expected_revision=base)
            assert source(c)==before
            row=c.call('inspect',source_offset=0)
            with tool.open('r+b') as stream,mmap.mmap(stream.fileno(),0) as mapped:
                mapped[-1]^=1
                assert c.call('inspect',source_offset=0)['tool_authority']==pin['tool_authority']
                saved=c.call('interpret',command_id='comment.edit',expected_revision=pin['revision'],context=row['commands']['context'],
                    parameters={'text':'Saved against actual immutable native image.'},evidence={'reason':'Explicit tool custody.',
                    'evidence_refs':[row['locator']['row_key']]})
                with pytest.raises(OperationRefusal):c.call('state',tool_authority='mutable',expected_revision=saved['revision'])
                with fresh_server() as (other,_):
                    with pytest.raises(OperationRefusal):Session(other,f).call('inspect',source_offset=0)
                # The raw original is still mutable authority, even though the
                # executed native image is sealed. No alias-currency shortcut.
                with f['original'].open('r+b') as rawstream,mmap.mmap(rawstream.fileno(),0) as rawmap:
                    rawmap[-1]^=1
                    with pytest.raises(OperationRefusal,match='original|input'):c.call('inspect',source_offset=0)
                    rawmap[-1]^=1
                mapped[-1]^=1
            missing=tool.with_suffix('.missing');tool.rename(missing)
            try:
                with fresh_server() as (other,_):
                    with pytest.raises(OperationRefusal):Session(other,f).call('inspect',source_offset=0)
            finally:missing.rename(tool)
            tool.unlink();tool.symlink_to(alternative)
            with pytest.raises(OperationRefusal,match='binding changed'):c.call('inspect',source_offset=0)
            tool.unlink();tool.write_bytes(original_tool)
            undo(c,saved['action']);assert c.ready()['revision']==pin['revision']
            unpin=c.call('state',tool_authority='mutable',expected_revision=pin['revision'])
            assert unpin['revision']==base and unpin['tool_authority']=={'kind':'mutable'}
        with fresh_server() as (origin,_):
            c=Session(origin,f);assert c.ready()['revision']==base
            repin=c.call('state',tool_authority='sealed_native_v1',expected_revision=base)
            assert repin['revision']==pin['revision']
            assert source(c)==before
        assert f['original'].read_bytes()==original and tool.read_bytes()==original_tool
        record_property('raw_tool_lifecycle',{'restart_authenticated':True,'native_mmap_snapshot_preserved':True,
            'raw_original_mmap_refused':True,'symlink_substitution_refused':True,'explicit_unpin_inverse':True})
