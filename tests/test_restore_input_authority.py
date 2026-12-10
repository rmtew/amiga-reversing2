"""Explicit normal-route sealed-media authority; mutable tools stay checked."""

import hashlib
import json
import shutil
import tempfile
from pathlib import Path

import pytest

from amiga_reversing.disasm.source_package import validate_source_package
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.fixture import ROOT, fresh_server, real_server
from tests.restore_workflow.run import Session
from tests.test_disk_set import fixture


def test_revision_bound_media_pin_mutation_restart_and_unpin(tmp_path):
    root = Path(tempfile.mkdtemp(prefix="restore_authority_", dir=ROOT / "targets"))
    root.rmdir()
    try:
        _, root, paths, _ = fixture(tmp_path, project_root=ROOT, target_name=root.name)
        originals = {k: Path(p).read_bytes() for k, p in paths.items()}
        with real_server() as origin:
            c = Session(origin, {"root": root, "target": root.name})
            base = c.call("state", migrate_current_definitions=True, media_paths=paths)[
                "revision"
            ]
        control = {}
        with fresh_server(profile_scope=True, scope_control=control) as (origin, stats):
            c = Session(origin, {"root": root, "target": root.name})
            before = validate_source_package(c.call("export", revision=base)["package"])
            pinned = c.call(
                "state", input_authority="sealed_media_v1", expected_revision=base
            )
            assert pinned["revision"] != base, (
                "pin request was ignored instead of changing the authoritative revision"
            )
            assert pinned["input_authority"]["kind"] == "sealed_media_v1"
            # Source aliases can change after explicit pinning. The immutable
            # original revision remains the subject, and mutable rebind refuses.
            altered = bytearray(originals["custom"])
            altered[-1] ^= 1
            control["mark"]("pinned_warm")
            row = c.call("inspect", member_id="main", source_offset=0)
            assert row["input_authority"] == pinned["input_authority"]
            from concurrent.futures import ThreadPoolExecutor

            resource = control["resource"]
            resource("publication_arm", directory=str(root), stage="before_check")
            with ThreadPoolExecutor(max_workers=1) as worker:
                future = worker.submit(
                    c.call,
                    "interpret",
                    member_id="main",
                    command_id="comment.edit",
                    expected_revision=row["revision"],
                    context=row["commands"]["context"],
                    parameters={"text": "Saved against explicit sealed media."},
                    evidence={
                        "reason": "Immutable authority lifecycle.",
                        "evidence_refs": [row["locator"]["row_key"]],
                    },
                )
                resource("publication_wait")
                Path(paths["custom"]).write_bytes(altered)
                resource("publication_release")
                saved = future.result(timeout=30)
            resource("publication_disarm")
            assert saved["revision"] != pinned["revision"]
            with pytest.raises(OperationRefusal):
                c.call(
                    "state",
                    input_authority="mutable",
                    expected_revision=saved["revision"],
                )
            assert c.ready()["revision"] == saved["revision"]
            new = validate_source_package(
                c.call("export", revision=saved["revision"])["package"]
            )
            assert set(before) == set(new) and [
                p for p in before if before[p] != new[p]
            ] == ["main.s"]
            output = tmp_path / "sealed_frozen_build"
            proof = c.call(
                "build", expected_revision=saved["revision"], output=str(output)
            )
            assert proof["input_authority"] == pinned["input_authority"]
            for key, raw in originals.items():
                assert (output / (key + ".img")).read_bytes() == raw
            accepted = c.call(
                "review",
                member_id="main",
                expected_revision=saved["revision"],
                action_id=saved["action"]["action_id"],
                decision="accept",
                reason="Exact pinned original media.",
                verification_id=proof["receipt_id"],
            )
            assert accepted["decision"]["verification_id"] == proof["receipt_id"]
        scope = stats["definition_scope"]
        assert scope["__coverage__"]["sealed_media_guard_checks"] is True
        write = scope["pinned_warm:interpret"]
        assert write["sealed_media_guard_checks_under_lock"] > 0
        assert (
            write["sealed_media_read_bytes_under_lock"]
            == write["image_read_bytes_under_lock"]
            == 0
        )
        assert write["native_tool_auth_read_bytes_under_lock"] > 0
        assert scope["pinned_warm:build"]["sealed_media_read_bytes"] > 0
        print(
            json.dumps(
                {
                    "pinned_save": {
                        k: v
                        for k, v in write.items()
                        if not k.startswith("object_hashes")
                    },
                    "independent_media_exact": True,
                    "authority": pinned["input_authority"],
                },
                sort_keys=True,
            )
        )
        with fresh_server() as (origin, _):
            c = Session(origin, {"root": root, "target": root.name})
            with pytest.raises(OperationRefusal):
                c.call("state")
        Path(paths["custom"]).write_bytes(originals["custom"])
        with fresh_server() as (origin, stats):
            c = Session(origin, {"root": root, "target": root.name})
            reopened = c.call("state")
            assert (
                reopened["revision"] == saved["revision"]
                and reopened["input_authority"] == pinned["input_authority"]
            )
            assert (
                validate_source_package(
                    c.call("export", revision=saved["revision"])["package"]
                )
                == new
            )
            unpinned = c.call(
                "state", input_authority="mutable", expected_revision=saved["revision"]
            )
            assert unpinned["input_authority"]["kind"] == "mutable"
            with pytest.raises(OperationRefusal, match="stale_verification"):
                c.call(
                    "review",
                    member_id="main",
                    expected_revision=unpinned["revision"],
                    action_id=saved["action"]["action_id"],
                    decision="accept",
                    reason="Old authority must refuse.",
                    verification_id=proof["receipt_id"],
                )
            assert (
                validate_source_package(
                    c.call("export", revision=unpinned["revision"])["package"]
                )
                == new
            )
        assert not any(stats.values())
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_sealed_image_independent_auth_and_kernel_write_refusal():
    import errno
    import mmap
    import os

    from amiga_reversing.disasm.sealed_media import SealedImage

    raw = b"original public synthetic image"
    digest = hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError, match="original media bytes"):
        SealedImage(raw, size=len(raw), sha256="0" * 64)
    image = SealedImage(raw, size=len(raw), sha256=digest)
    try:
        assert image.read_bytes() == raw
        with pytest.raises(OSError, match="Operation not permitted") as error:
            os.pwrite(image.fd, b"X", 0)
        assert error.value.errno == errno.EPERM
        with pytest.raises((PermissionError, OSError)):
            mmap.mmap(image.fd, 0, access=mmap.ACCESS_WRITE)
        image.check()
    finally:
        image.close()
    with pytest.raises(ValueError, match="closed"):
        image.check()


def test_pin_transition_is_atomic_unavailable_or_interrupted(tmp_path, monkeypatch):
    import os

    from amiga_reversing.disasm import restoration_current_disk as disk

    root = Path(tempfile.mkdtemp(prefix="restore_pin_fault_", dir=ROOT / "targets"))
    root.rmdir()
    try:
        _, root, paths, _ = fixture(tmp_path, project_root=ROOT, target_name=root.name)
        with real_server() as origin:
            c = Session(origin, {"root": root, "target": root.name})
            base = c.call("state", migrate_current_definitions=True, media_paths=paths)[
                "revision"
            ]
            args = {"input_authority": "sealed_media_v1", "expected_revision": base}
            with pytest.raises(OperationRefusal, match="unsupported"):
                c.call("state", **args, job_id="invalid")
            assert c.ready()["revision"] == base
            with monkeypatch.context() as patch:
                patch.setattr(
                    os,
                    "memfd_create",
                    lambda *a, **k: (_ for _ in ()).throw(OSError("unavailable")),
                )
                with pytest.raises(OperationRefusal, match="unavailable"):
                    c.call("state", **args)
            assert c.ready()["revision"] == base
            with monkeypatch.context() as patch:
                patch.setattr(
                    disk,
                    "_publish",
                    lambda *a, **k: (_ for _ in ()).throw(OSError("interrupted pin")),
                )
                with pytest.raises(OperationRefusal, match="interrupted pin"):
                    c.call("state", **args)
            assert c.ready()["revision"] == base
            with pytest.raises(OperationRefusal, match="stale"):
                c.call("state", **{**args, "expected_revision": "f" * 64})
            pinned = c.call("state", **args)
            assert pinned["revision"] != base
            with pytest.raises(OperationRefusal, match="media input mode"):
                c.call(
                    "inspect",
                    member_id="main",
                    source_offset=0,
                    input_mode="member",
                    member_paths={},
                )
            assert (
                c.call(
                    "state",
                    input_authority="mutable",
                    expected_revision=pinned["revision"],
                )["revision"]
                == base
            )
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_sealed_media_cache_eviction_keeps_held_proof_and_reclaims(
    tmp_path, monkeypatch
):
    import gc
    import os
    import weakref

    from amiga_reversing.disasm import authenticated_media as auth
    from amiga_reversing.disasm.disk_set import DiskSet
    from amiga_reversing.tools.definition_components import _read
    from amiga_reversing.tools.definition_input_index import IndexedInputPlan

    project, target, paths, _ = fixture(tmp_path)
    plan = DiskSet.load(target, project_root=project)
    store = tmp_path / "portable"
    store.mkdir()
    binding = IndexedInputPlan.encode(store, plan.input_definitions())
    indexed = IndexedInputPlan(store, target, project, _read(store, binding))
    authority = {
        "kind": "sealed_media_v1",
        "input_revision": indexed.revision,
        "input_binding_sha256": binding["sha256"],
    }
    from amiga_reversing.disasm.sealed_media import SealedMediaProof

    for field in ("input_revision", "input_binding_sha256"):
        with pytest.raises(ValueError, match="exact input definitions"):
            SealedMediaProof(indexed, paths, {**authority, field: "0" * 64})
    auth.close()
    monkeypatch.setattr(auth, "PINNED_RETAINED_BYTES", 4 * 1024 * 1024)
    held = auth.recover(indexed, paths, authority=authority)
    reference = weakref.ref(held)
    fds = [image.fd for image in held.images.values()]
    for n in range(4):
        aliases = {}
        for key, path in paths.items():
            alias = tmp_path / (key + str(n))
            alias.write_bytes(Path(path).read_bytes())
            aliases[key] = str(alias)
        proof = auth.recover(indexed, aliases, authority=authority)
        proof.check()
    assert len(auth._proofs) < 8
    assert (
        sum(getattr(p, "retained_capacity", 0) for p in auth._proofs.values())
        <= auth.PINNED_RETAINED_BYTES
    )
    assert held.check()["main"] == bytes.fromhex("70074e75")
    del held
    gc.collect()
    assert reference() is None
    for fd in fds:
        with pytest.raises(OSError, match=".+"):
            os.fstat(fd)
    auth.close()


@pytest.mark.parametrize(
    ("authority", "changed_authority"),
    [("sealed_media_v1", "mutable"), ("sealed_media_tool_v1", "sealed_media_v1")],
)
def test_pinned_semantic_save_and_concurrent_authority_change(
    tmp_path, authority, changed_authority
):
    """A real native field save keeps its lease; a changed authority conflicts."""
    import threading
    from unittest.mock import patch

    from amiga_reversing.disasm.c_backend import (
        assemble_platform_source_text_with_c_backend,
    )
    from amiga_reversing.tools import (
        definition_checkpoint as dc,
    )
    from amiga_reversing.tools import (
        definition_routine_inputs as routines,
    )
    from tests.restore_workflow.working_session import _fixture_source

    text, metadata = _fixture_source(0, 0)
    raw, _ = assemble_platform_source_text_with_c_backend(
        "amiga-raw", text, project_root=ROOT
    )
    root = Path(tempfile.mkdtemp(prefix="restore_pin_semantic_", dir=ROOT / "targets"))
    root.rmdir()
    try:
        _, root, paths, _ = fixture(
            tmp_path,
            project_root=ROOT,
            target_name=root.name,
            main_text=text,
            main_data=raw,
            return_offset=4,
            main_metadata=metadata,
        )
        with real_server() as origin:
            c = Session(origin, {"root": root, "target": root.name})
            base = c.call("state", migrate_current_definitions=True, media_paths=paths)[
                "revision"
            ]
            pinned = c.call("state", input_authority=authority, expected_revision=base)
            for name, transition in [("renamed", False), ("must_not_land", True)]:
                row = c.call("inspect", member_id="main", source_offset=6)
                entered, release = threading.Event(), threading.Event()
                real = dc.reconcile_artifact
                local_native = routines._native

                def gated(
                    *args, _real=real, _entered=entered, _release=release, **kwargs
                ):
                    _entered.set()
                    assert _release.wait(30), "semantic gate watchdog expired"
                    return _real(*args, **kwargs)

                def local_gated(*args, _real=local_native, _gate=gated, **kwargs):
                    return _gate(*args, _real=_real, **kwargs)

                with (
                    patch.object(dc, "reconcile_artifact", gated),
                    patch.object(routines, "_native", local_gated),
                ):
                    pending = c.call(
                        "interpret",
                        member_id="main",
                        expected_revision=row["revision"],
                        command_id="target.custom_struct_field.rename",
                        context=row["target_context"],
                        parameters={"struct_name": "Pair", "offset": 2, "name": name},
                        evidence={
                            "reason": "Pinned semantic lease control.",
                            "evidence_refs": [row["locator"]["row_key"]],
                        },
                    )
                    try:
                        assert entered.wait(30)
                        if transition:
                            changed = c.call(
                                "state",
                                input_authority=changed_authority,
                                expected_revision=row["revision"],
                            )
                    finally:
                        release.set()
                    if transition:
                        with pytest.raises(OperationRefusal):
                            c.complete(pending, member_id="main")
                        assert c.ready()["revision"] == changed["revision"]
                    else:
                        saved = c.complete(pending, member_id="main")
                        assert saved["revision"] != pinned["revision"]
                rendered = c.call("inspect", member_id="main", source_offset=6)
                assert "Pair_renamed" in rendered["instructions"]["items"][0]["text"]
                assert (
                    "must_not_land" not in rendered["instructions"]["items"][0]["text"]
                )
        with fresh_server() as (origin, _):
            c = Session(origin, {"root": root, "target": root.name})
            assert (
                "Pair_renamed"
                in c.call("inspect", member_id="main", source_offset=6)["instructions"][
                    "items"
                ][0]["text"]
            )
    finally:
        shutil.rmtree(root, ignore_errors=True)
