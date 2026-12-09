"""Normal-route final-binding semantics, including the check-to-HEAD race.

An external source-file writer does not participate in the project lock. A
successful save identifies the admitted sealed image, not atomic source-path
currency at HEAD replacement. The last boundary still authenticates content.
"""

import hashlib
import json
import mmap
import shutil
from concurrent.futures import ThreadPoolExecutor

import pytest

from amiga_reversing.disasm import c_backend
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.fixture import (
    ROOT,
    fresh_server,
    project_fixture,
    real_server,
)
from tests.restore_workflow.run import Session

CASES = [
    ("before_check", False, "none", None),
    ("before_check", True, "none", None),
    ("before_check", False, "write", None),
    ("before_check", False, "mmap", None),
    ("before_check", True, "write", None),
    ("before_check", False, "replace_same", None),
    ("before_check", True, "replace_same", None),
    ("at_replace", False, "write", None),
    ("at_replace", True, "write", None),
    ("before_check", False, "none", "overflow"),
    ("before_check", False, "write", "overflow"),
    ("before_check", False, "none", "close"),
    ("before_check", False, "rebind", None),
]


@pytest.mark.parametrize(("stage", "portable", "mutation", "loss"), CASES)
def test_tool_binding_at_final_check_and_head_replace(
    tmp_path, monkeypatch, stage, portable, mutation, loss
):
    text = "Saved using the admitted sealed decoder."
    accepted = stage == "at_replace" or mutation not in ("write", "mmap", "rebind")
    with project_fixture() as fixture:
        with real_server() as origin:
            Session(origin, fixture).call("state", migrate_current_definitions=True)
        image = c_backend.native_backend_identity(ROOT)
        tool_root = tmp_path / "tools"
        build = tool_root / "src" / "build"
        build.mkdir(parents=True)
        tool = build / "libamiga_backend.so"
        shutil.copyfile(image["path"], tool)
        for name in (
            "platform_file_lib.dll",
            "m68k_assembler_lib.dll",
            "m68k_disassembler_lib.dll",
            "platform_disk_lib.dll",
        ):
            (build / name).symlink_to(tool.name)
        original = tool.read_bytes()
        mapped_file = tool.open('r+b')
        mapped = mmap.mmap(mapped_file.fileno(), 0)
        mapped[-1] = mapped[-1]  # Dirty before the authentication boundary.
        monkeypatch.setenv("AMIGA_C_BACKEND_DLL_ROOT", str(tool_root))
        control = {}
        with fresh_server(profile_scope=True, scope_control=control) as (origin, stats):
            session = Session(origin, fixture)
            resource = control["resource"]
            resource(
                "publication_arm",
                directory=str(fixture["root"]),
                stage=stage,
                portable=portable,
            )
            control["mark"]("guard_cold")
            row = session.call("inspect", source_offset=0)
            head_path = fixture["root"] / ".restore-current" / "HEAD"
            before = head_path.read_text().strip()
            resource = control["resource"]
            control["mark"]("guard_save")
            try:
                with ThreadPoolExecutor(max_workers=1) as worker:
                    pending = worker.submit(
                        session.call,
                        "interpret",
                        expected_revision=row["revision"],
                        command_id="comment.edit",
                        context=row["commands"]["context"],
                        parameters={"text": text},
                        evidence={
                            "reason": "Publication binding control.",
                            "evidence_refs": [row["locator"]["row_key"]],
                        },
                    )
                    reached = resource("publication_wait")
                    assert reached["head"] == before
                    assert reached["checks_completed"] == int(stage == "at_replace")
                    if mutation == "write":
                        tool.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
                    elif mutation == "mmap":
                        mapped[-1] ^= 1
                    elif mutation == "replace_same":
                        replacement = build / "replacement"
                        replacement.write_bytes(original)
                        replacement.replace(tool)
                    if mutation == "rebind":
                        other = tmp_path / "other_tools" / "src" / "build"
                        other.mkdir(parents=True)
                        (other / "libamiga_backend.so").write_bytes(original)
                        for name in (
                            "platform_file_lib.dll",
                            "m68k_assembler_lib.dll",
                            "m68k_disassembler_lib.dll",
                            "platform_disk_lib.dll",
                        ):
                            (other / name).symlink_to("libamiga_backend.so")
                        resource("publication_rebind", root=str(other.parent.parent))
                    if loss:
                        assert (
                            resource("publication_invalidate", mode=loss)["invalidated"]
                            > 0
                        )
                    resource("publication_release")
                    if not accepted:
                        with pytest.raises(OperationRefusal):
                            pending.result(timeout=30)
                        assert head_path.read_text().strip() == before
                    else:
                        saved = pending.result(timeout=30)
                        after = head_path.read_text().strip()
                        assert after != before and after == saved["revision"]
                        manifest = json.loads(
                            (head_path.parent / (after + ".json")).read_bytes()
                        )
                        assert (
                            manifest["header"]["backend_sha256"]
                            == hashlib.sha256(original).hexdigest()
                        )
                        if stage == "at_replace":
                            assert (
                                hashlib.sha256(tool.read_bytes()).hexdigest()
                                != manifest["header"]["backend_sha256"]
                            )
                            control["mark"]("guard_after")
                            with pytest.raises(OperationRefusal):
                                session.call("inspect", source_offset=0)
            finally:
                resource("publication_release")
                resource("publication_disarm")
                mapped.close()
                mapped_file.close()
                tool.write_bytes(original)
            control["mark"]("guard_after")
            after = head_path.read_text().strip()
            assert session.call("inspect", source_offset=0)["revision"] == after
            diff = session.call(
                "query", kind="source_diff", base_revision=before, revision=after
            )
            assert [r["after"] for r in diff["comments"]] == (
                [text] if accepted else []
            )
        assert not any(v for k, v in stats.items() if k != "definition_scope")
        scope = stats["definition_scope"]
        assert scope["__coverage__"]["native_tool_auth_read_bytes"] is True
        assert scope["__coverage__"]["tool_binding_checks"] is True
        save = scope["guard_save:interpret"]
        assert (
            save["phase_entries"] == 1 and save["tool_binding_checks_under_lock"] >= 1
        )
        fallback = (
            portable
            or mutation == "replace_same"
            or loss
            or mutation == "write"
            and stage == "before_check"
        )
        if mutation == "rebind":
            assert save.get("native_tool_auth_read_bytes_under_lock", 0) == 0
            assert save["tool_binding_checks_under_lock"] >= 1
        elif fallback:
            assert save["native_tool_auth_read_bytes_under_lock"] == len(original)
            assert (
                save.get("tool_portable_checks_under_lock", 0)
                + save.get("tool_fallback_checks_under_lock", 0)
                >= 1
            )
        else:
            # Positive guarded check and matching full-auth fallback prove that
            # absence of a read event is not just an absent observer.
            assert save["tool_guarded_checks_under_lock"] >= 1
            assert save.get("native_tool_auth_read_bytes_under_lock", 0) == 0
        print(
            json.dumps(
                {
                    "stage": stage,
                    "portable": portable,
                    "mutation": mutation,
                    "loss": loss,
                    "accepted": accepted,
                    "save_work": {
                        k: v for k, v in save.items() if k != "object_hashes"
                    },
                },
                sort_keys=True,
            )
        )
