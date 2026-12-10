"""Explicit native/media authority through normal Restore, never default credit."""

import shutil
import tempfile
from pathlib import Path

from tests.restore_workflow.fixture import ROOT, real_server
from tests.restore_workflow.run import Session
from tests.test_disk_set import fixture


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


def test_combined_fixed_touch_normal_work_gate(tmp_path):
    import json

    from tests.restore_workflow.scaling import disk_scale

    with real_server() as origin:
        parent = Session(origin, {"root": tmp_path, "target": "unused"})
        result = disk_scale(parent, authority="sealed_media_tool_v1")
    for sample in result["samples"]:
        scope = sample["actual_scope"]
        assert scope["__coverage__"]["sealed_native_guard_checks"] is True
        assert scope["cold_open:state"]["sealed_native_auth_read_bytes"] > 0
        assert scope["cold_open:state"]["native_image_admission_read_bytes"] > 0
        assert scope["browse:inspect"]["sealed_native_guard_checks"] > 0
        for phase, row in scope.items():
            if phase.startswith("browse:"):
                assert (
                    row["native_tool_auth_read_bytes"]
                    == row["sealed_native_auth_read_bytes"]
                    == row["native_image_admission_read_bytes"]
                    == 0
                )
        assert any(
            v.get("sealed_native_auth_read_bytes", 0) > 0
            for v in scope.values()
            if isinstance(v, dict)
        ), "cold reopen must independently authenticate the executed image"
        for phase, row in scope.items():
            if phase.startswith("save:"):
                assert (
                    row["native_tool_auth_read_bytes"]
                    == row["native_image_admission_read_bytes"]
                    == row["sealed_native_auth_read_bytes"]
                    == 0
                )
                if row.get("exclusive_lock_held_seconds", 0):
                    assert row["sealed_native_guard_checks_under_lock"] > 0
                    assert (
                        row["image_read_bytes_under_lock"]
                        == row["sealed_native_auth_read_bytes_under_lock"]
                        == row["native_tool_auth_read_bytes_under_lock"]
                        == row["native_image_admission_read_bytes_under_lock"]
                        == 0
                    )
    print(json.dumps(result, sort_keys=True))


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
