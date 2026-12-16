"""Public payload, real normal raw/disk Copperline route, invocation ownership."""

import contextlib
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

import pytest

from amiga_reversing.disasm import restoration_verification as rv
from tests.restore_workflow.fixture import ROOT, project_fixture, real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.machine_probe import ASM, scenario, contract


@contextlib.contextmanager
def machine_owner(folder, disk, origin):
    asm = folder / "machine.s"
    asm.write_text(ASM)
    if not disk:
        with project_fixture(source_path=asm, load_address=0x20000) as f:
            c = Session(origin, f)
            head = c.call("state", migrate_current_definitions=True)["revision"]
            yield (
                c,
                {},
                head,
                c.call("verify", expected_revision=head),
                f["original"].read_bytes(),
            )
        return
    from tests.test_disk_set import fixture
    from amiga_reversing.disasm.c_backend import (
        assemble_platform_source_text_with_c_backend,
    )

    data, _ = assemble_platform_source_text_with_c_backend(
        "amiga-raw", ASM, project_root=ROOT
    )
    root = Path(tempfile.mkdtemp(prefix="probe_lifetime_", dir=ROOT / "targets"))
    root.rmdir()
    _, root, paths, _ = fixture(
        folder,
        project_root=ROOT,
        target_name=root.name,
        main_data=data,
        main_text=ASM,
        return_offset=4,
        context_overrides={
            "main": {"load_address": 0x20000, "entrypoint": 0x20000},
            "return_view": {"load_address": 0x20004, "entrypoint": 0x20004},
            "overlay": {"load_address": 0x20000, "entrypoint": 0x20000},
        },
    )
    try:
        c = Session(origin, {"target": root.name, "root": root})
        route = {"member_id": "main", "media_paths": paths}
        head = c.call("state", migrate_current_definitions=True, **route)["revision"]
        member = folder / "main.bin"
        member.write_bytes(data)
        proof = c.call(
            "verify_member",
            expected_revision=head,
            member_id="main",
            input_mode="member",
            member_paths={"main": str(member)},
        )
        yield c, route, head, proof, data
    finally:
        shutil.rmtree(root)


def read_back(target, result):
    receipt = rv.load_receipt(target, result["receipt_id"])
    assert receipt == {k: result[k] for k in receipt}
    encoded = json.dumps(
        {k: v for k, v in receipt.items() if k != "receipt_id"},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    assert hashlib.sha256(encoded).hexdigest() == receipt["receipt_id"]
    program = "import json,sys;from amiga_reversing.disasm.restoration_verification import load_receipt;print(json.dumps(load_receipt(sys.argv[1],sys.argv[2]),sort_keys=True))"
    fresh = subprocess.run(
        [sys.executable, "-c", program, target, result["receipt_id"]],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(fresh.stdout) == receipt


@pytest.mark.parametrize("disk", [False, True])
@pytest.mark.parametrize(
    "mode", ["repeat", "simultaneous", "failed", "compile_failure", "persist_failure"]
)
def test_normal_probe_releases_only_its_invocation(tmp_path, disk, mode):
    if not os.environ.get("COPPERLINE_ROM"):
        pytest.skip("legal owner-supplied ROM required; not live qualification")
    from amiga_reversing.tools.copperline_control import CopperlineProcess

    with (
        real_server() as origin,
        machine_owner(tmp_path, disk, origin) as (c, route, head, proof, data),
    ):
        identifier = "lifetime-" + c.fixture["target"]
        target = c.fixture["target"]
        sp = ROOT / "runtime/scenarios" / (identifier + ".json")
        cp = ROOT / "runtime/direct_payload_contracts" / (identifier + ".json")
        definition = scenario(
            target, identifier, owner="main" if disk else None, revision=head
        )
        if mode == "failed":
            definition["phases"][1]["capture"]["memory_reads"] = [
                {"address": 0x20000, "size": 2, "expect_hex": "ffff"}
            ]
        if mode == "compile_failure":
            definition["phases"][1]["breakpoint_stable_key"] = "s0:00000012:instruction"
        sp.write_text(json.dumps(definition))
        cp.write_text(json.dumps(contract(target, identifier, data)))
        question = "Invocation lifetime and exact canonical source?"
        base = rv._directory(target) / rv._hash((head + question + sp.name).encode())
        base.mkdir(exist_ok=True)
        legacy = base / "legacy"
        legacy.mkdir()
        (legacy / "keep.bin").write_bytes(b"caller-owned legacy data")
        external = tmp_path / "external.clstate"
        external.write_bytes(b"caller-owned state")
        external_sha = hashlib.sha256(external.read_bytes()).hexdigest()
        calls = []
        processes = []
        both = threading.Event()
        release = threading.Event()
        lock = threading.Lock()
        run = rv.run_session
        persist = rv._persist
        persisted_failure = []

        def publish(target_id, receipt, **kwargs):
            if mode == "persist_failure":
                assert calls and not list(base.glob("machine-probe-*"))
                persisted_failure.append(True)
                raise OSError("injected receipt publication failure after cleanup")
            return persist(target_id, receipt, **kwargs)

        enter = CopperlineProcess.__enter__

        def observed(session):
            directory = session.state_directory
            assert (
                directory.is_dir()
                and session.floppy0.is_file()
                and session.scenario_path.is_file()
            )
            assert session.checkpoint_save is None and session.checkpoint_load is None
            assert (
                session.floppy0.parent == directory
                and session.scenario_path.parent == directory
            )
            (directory / "external-state-link").symlink_to(external)
            with lock:
                calls.append(directory)
            return run(session)

        def owned(process):
            result = enter(process)
            with lock:
                processes.append(process)
                if len(processes) == 2:
                    both.set()
            if mode == "simultaneous":
                if not release.wait(20):
                    process.close()
                    raise AssertionError("simultaneous session release watchdog")
            return result

        args = dict(
            expected_revision=head,
            verification_id=proof["receipt_id"],
            question=question,
            scenario=sp.name,
            **route,
        )
        try:
            with (
                patch.object(rv, "_persist", publish),
                patch.object(rv, "run_session", observed),
                patch.object(CopperlineProcess, "__enter__", owned),
            ):
                if mode == "simultaneous":
                    with concurrent.futures.ThreadPoolExecutor() as pool:
                        futures = [
                            pool.submit(c.call, "probe", **args) for _ in range(2)
                        ]
                        try:
                            assert both.wait(20), (
                                "two genuine owned processes did not overlap"
                            )
                            assert len(set(calls)) == 2 and all(
                                p.exists() for p in calls
                            )
                        finally:
                            release.set()
                        results = [f.result(timeout=40) for f in futures]
                elif mode == "compile_failure":
                    from tests.restore_workflow.cases import OperationRefusal

                    with pytest.raises(
                        OperationRefusal, match="accepted|instruction|canonical"
                    ):
                        c.call("probe", **args)
                    results = []
                    assert not calls and not processes
                elif mode == "persist_failure":
                    from tests.restore_workflow.cases import OperationRefusal

                    with pytest.raises(
                        OperationRefusal, match="injected receipt publication failure"
                    ):
                        c.call("probe", **args)
                    results = []
                    assert persisted_failure
                else:
                    results = [
                        c.call("probe", **args)
                        for _ in range(2 if mode == "repeat" else 1)
                    ]
            assert len(processes) == (
                2
                if mode in {"repeat", "simultaneous"}
                else 0
                if mode == "compile_failure"
                else 1
            )
            for p in processes:
                assert p.process.poll() is not None and p._temporary is None
            for result in results:
                assert result["invocation_artifacts"]["retained"] is False
                assert result["invocation_artifacts"]["exported"] is False
                assert result["status"] == (
                    "failed" if mode == "failed" else "observed"
                )
                assert result["runtime_identity"]["version"] == "1.3.0"
                assert result["handoff"]["status"] == "verified"
                assert (
                    result["handoff"]["payload_sha256"]
                    == hashlib.sha256(data).hexdigest()
                )
                assert result["handoff"]["size"] == len(data)
                if mode == "failed":
                    assert (
                        result["outcomes"][0]["termination"]
                        == "capture_expectation_mismatch"
                    )
                    assert (
                        result["outcomes"][0]["capture"]["memory_reads"][0][
                            "expectation"
                        ]["matched"]
                        is False
                    )
                assert result["source_binding"]["subject_revision"] == head
                assert result["source_binding"]["canonical_owner"] == (
                    "main" if disk else None
                )
                if mode != "failed":
                    assert [
                        int(x["capture"]["registers"]["d0"], 0)
                        for x in result["outcomes"]
                    ] == [7, 8]
                read_back(target, result)
            assert not list(base.glob("machine-probe-*")), (
                "invocation scratch retained after normal probe"
            )
            assert (legacy / "keep.bin").read_bytes() == b"caller-owned legacy data"
            assert (
                external.is_file()
                and hashlib.sha256(external.read_bytes()).hexdigest() == external_sha
            )
            assert sp.is_file() and cp.is_file()
            assert c.call("state", **route)["revision"] == head
        finally:
            sp.unlink(missing_ok=True)
            cp.unlink(missing_ok=True)
