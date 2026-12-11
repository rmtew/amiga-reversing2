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
from pathlib import Path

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


@pytest.mark.parametrize('extra_bytes',[0,4*1024*1024])
def test_mutable_tool_lock_work_gate(tmp_path,monkeypatch,extra_bytes,record_property):
    """Fixed normal save, independently larger *authenticated* native image.

    The appended ELF payload is part of the admitted tool identity, not fake
    observer work. Keep this gate red until publication has an equivalent final
    guard: the prepared digest alone cannot reject the mapped-write control.
    """
    from tests.restore_workflow.cases import undo
    identity=c_backend.native_backend_identity(ROOT)
    build=tmp_path/'tools'/'src'/'build';build.mkdir(parents=True)
    tool=build/'libamiga_backend.so'
    with tool.open('wb') as output:
        output.write(Path(identity['path']).read_bytes())
        output.write(bytes(extra_bytes))
    for name in ('platform_file_lib.dll','m68k_assembler_lib.dll','m68k_disassembler_lib.dll','platform_disk_lib.dll'):
        (build/name).symlink_to(tool.name)
    original=tool.read_bytes()
    with project_fixture() as fixture:
        # Tool identity is admitted in a real new process; changing the native
        # binding of the already-loaded pytest process must itself refuse.
        monkeypatch.setenv('AMIGA_C_BACKEND_DLL_ROOT',str(build.parent.parent))
        control={}
        with fresh_server(profile_scope=True,scope_control=control) as (origin,stats):
            session=Session(origin,fixture)
            base=session.call('state',migrate_current_definitions=True)['revision']
            row=session.call('inspect',source_offset=0)
            def edit(note):
                return session.call('interpret',expected_revision=row['revision'],command_id='comment.edit',
                    context=row['commands']['context'],parameters={'text':note},
                    evidence={'reason':'Mutable tool publication control.','evidence_refs':[row['locator']['row_key']]})
            control['mark']('tool_fixed_save')
            saved=edit('Fixed local annotation; admitted native bytes unchanged.')
            assert not saved.get('pending')
            save_request=session.requests[-1]
            control['mark']('tool_ready')
            row=session.call('inspect',source_offset=0)
            assert row['revision']==saved['revision']
            # A pre-existing mapping can change the exact consumed image after
            # preparation. No source-path/root/size change is needed.
            resource=control['resource']
            resource('publication_arm',directory=str(fixture['root']),stage='before_check')
            with tool.open('r+b') as stream,mmap.mmap(stream.fileno(),0) as mapping:
                mapping[-1]=mapping[-1]
                control['mark']('tool_changed_after_prepare')
                with ThreadPoolExecutor(max_workers=2) as workers:
                    future=workers.submit(edit,'Must refuse changed prepared tool.')
                    try:
                        reached=resource('publication_wait')
                        assert reached['head']==saved['revision'] and reached['checks_completed']==0
                        reader=workers.submit(session.call,'inspect',source_offset=0)
                        visible=reader.result(timeout=10)
                        assert visible['revision']==saved['revision']
                        browse_seconds=session.requests[-1]['seconds']
                        prior_stat=tool.stat()
                        mapping[-1]^=1
                        after_stat=tool.stat()
                        unchanged_metadata=all(getattr(prior_stat,key)==getattr(after_stat,key)
                            for key in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns'))
                        assert hashlib.sha256(tool.read_bytes()).hexdigest()!=hashlib.sha256(original).hexdigest()
                    finally:resource('publication_release')
                    try:
                        with pytest.raises(OperationRefusal,match='Native backend changed|consumed input changed'):
                            future.result(timeout=20)
                    finally:mapping[-1]=original[-1]
            resource('publication_disarm')
            control['mark']('tool_restored')
            assert session.call('inspect',source_offset=0)['revision']==saved['revision']
        with fresh_server() as (fresh_origin,_):
            fresh=Session(fresh_origin,fixture)
            reopened=fresh.call('inspect',source_offset=0)
            assert reopened['revision']==saved['revision']
            undo(fresh,saved['action']);assert fresh.ready()['revision']==base
        work=stats['definition_scope']
        completed=work['tool_fixed_save:interpret']
        changed=work['tool_changed_after_prepare:interpret']
        assert completed['tool_full_auth_checks_under_lock']>=1
        assert changed['native_tool_auth_read_bytes_under_lock']==len(original)
        record_property('mutable_tool_lock_gate',{'extra_authenticated_tool_bytes':extra_bytes,
            'authenticated_tool_size':len(original),'authenticated_tool_sha256':hashlib.sha256(original).hexdigest(),
            'normal_cli_foreground_and_durable_seconds':save_request['seconds'],
            'normal_cli_durable_seconds':save_request['durable_seconds'],
            'route_timing':save_request['route_timing'],
            'save_work':{k:v for k,v in completed.items() if isinstance(v,(int,float))},
            'negative_work':{k:v for k,v in changed.items() if isinstance(v,(int,float))},
            'mapped_change_after_preparation_refused':True,'browse_before_release':True,
            'browse_while_publication_gated_seconds':browse_seconds,
            'mapped_mutation_preserved_device_inode_size_mtime_ctime':unchanged_metadata,
            'fresh_reopen_and_exact_inverse':True,
            'authority':'Unchanged mutable tool/source paths; no explicit pin or substitute transport.',
            'limit':'Synchronous annotation: foreground response is its durable result. Gated negative elapsed time is not a performance sample.'})
        assert completed.get('native_tool_auth_read_bytes_under_lock',0)==0, 'mutable_tool_bulk_authentication_under_write_lock'

CASES = [
    ("before_check", "none"),
    ("before_check", "write"),
    ("before_check", "mmap"),
    ("before_check", "replace_same"),
    ("before_check", "rebind"),
    ("at_replace", "write"),
    ("at_replace", "mmap"),
]


@pytest.mark.parametrize(("stage", "mutation"), CASES)
def test_tool_binding_at_final_check_and_head_replace(
    tmp_path, monkeypatch, stage, mutation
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
        if mutation == "rebind":
            assert save.get("native_tool_auth_read_bytes_under_lock", 0) == 0
        else:
            # Even a clean supported watch is not a substitute for these bytes:
            # an existing writable mapping is the discriminating negative.
            assert save["native_tool_auth_read_bytes_under_lock"] == len(original)
        assert save["tool_full_auth_checks_under_lock"] >= 1
        print(
            json.dumps(
                {
                    "stage": stage,
                    "mutation": mutation,
                    "accepted": accepted,
                    "save_work": {
                        k: v for k, v in save.items() if k != "object_hashes"
                    },
                },
                sort_keys=True,
            )
        )
