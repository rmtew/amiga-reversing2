"""Atomicity/authority controls for the normal current-definition disk route."""
import json
from pathlib import Path

import pytest

from amiga_reversing.disasm import restoration_current_disk as current_disk
from amiga_reversing.tools.definition_projects import ProjectDefinitions
from tests.test_disk_set import fixture


def interruption_control(directory, paths, project_root):
    """Existing canonical writer: no intermediate owner HEAD is exposed."""
    project,values,_=current_disk._open(directory,{'media_paths':paths},project_root)
    source=project.plan._member_source('main',values)
    before=project.revision
    for stage in ('objects_durable','manifest_durable','head_pending_durable'):
        current=project.open_owner('main',source.path)
        def fail(event, stage=stage):
            if event==stage:raise InterruptedError(event)
        with pytest.raises(InterruptedError):
            current.add_comment(offset=0,text='Must not partially publish.',expected_revision=current.revision,fault=fail)
        reopened=ProjectDefinitions.open(project.store.root,directory,project_root)
        assert reopened.revision==before
        assert reopened.manifest['owners']==project.manifest['owners']
        assert not (project.store.root/'main'/'HEAD').exists()
    # Interruption after atomic replace may report failure, but the complete
    # new revision is durable and its other owner identities stay unchanged.
    current=project.open_owner('main',source.path)
    def after(event):
        if event=='head_published':raise InterruptedError(event)
    with pytest.raises(InterruptedError):
        current.add_comment(offset=0,text='Complete committed revision.',expected_revision=current.revision,fault=after)
    published=ProjectDefinitions.open(project.store.root,directory,project_root)
    assert published.revision!=before
    assert published.manifest['owners']['overlay']==project.manifest['owners']['overlay']
    assert published.manifest['owners']['palette']==project.manifest['owners']['palette']
    published,_,_=current_disk._open(directory,{'media_paths':paths},project_root)
    saved=published.open_owner('main',source.path)
    restored=saved.remove_comment(offset=0,expected_revision=saved.revision)
    assert restored.revision==current.revision
    assert ProjectDefinitions.open(project.store.root,directory,project_root).revision==before


def test_admission_interruption_never_exposes_partial_project(tmp_path):
    project,target,paths,_=fixture(tmp_path)
    count=0
    def fail(event):
        nonlocal count
        if event=='owner_staged':
            count+=1
            if count==2:raise InterruptedError('after second canonical owner')
    with pytest.raises(InterruptedError):
        current_disk.admit(target,{'media_paths':paths},project_root=project,fault=fail)
    assert not (target/'.restore-current/HEAD').exists()
    # Existing staged objects do not become admission history or a source of
    # facts: retry authenticates originals and produces one complete revision.
    current_disk.admit(target,{'media_paths':paths},project_root=project)
    admitted=ProjectDefinitions.open(target/'.restore-current',target,project)
    assert set(admitted.manifest['owners'])=={'main','overlay','palette'}
    values,_,_=admitted.plan.recover(paths)
    source=admitted.plan._member_source('palette',values)
    data=admitted.open_owner('palette',source.path)
    assert data.manifest['header']['context']['entry_address'] is None
    assert not data.value('definitions/spans')
    interruption_control(target,paths,project)


def test_compound_owner_inventory_and_binding_refuse(tmp_path):
    from amiga_reversing.tools import definition_checkpoint as dc
    project,target,paths,_=fixture(tmp_path)
    current_disk.admit(target,{'media_paths':paths},project_root=project)
    admitted,values,_=current_disk._open(target,{'media_paths':paths},project)
    bad=json.loads(json.dumps({**admitted.manifest,'schema':'restore-current-project-review-v1','inputs':admitted.plan.input_definitions(),'owners':dict(admitted.manifest['owners'])}))
    bad['owners'].pop('palette')
    with pytest.raises(ValueError,match='incomplete canonical'):
        ProjectDefinitions(admitted.store.root,target,project,dc.seal(bad))
    bad=json.loads(json.dumps({**admitted.manifest,'schema':'restore-current-project-review-v1','inputs':admitted.plan.input_definitions(),'owners':dict(admitted.manifest['owners'])}));bad['owners']['main']=bad['owners']['overlay']
    wrong=ProjectDefinitions(admitted.store.root,target,project,dc.seal(bad))
    source=admitted.plan._member_source('main',values)
    with pytest.raises(ValueError,match='input bytes|binding'):
        wrong.open_owner('main',source.path)


def test_original_changed_after_view_refuses_writer_without_moving_head(tmp_path):
    project,target,paths,_=fixture(tmp_path)
    current_disk.admit(target,{'media_paths':paths},project_root=project)
    admitted,values,_=current_disk._open(target,{'media_paths':paths},project)
    source=admitted.plan._member_source('main',values)
    current=admitted.open_owner('main',source.path)
    raw=Path(paths['custom']).read_bytes()
    Path(paths['custom']).write_bytes(raw[:-1]+bytes([raw[-1]^1]))
    with pytest.raises(ValueError,match='media identity'):
        current.add_comment(offset=0,text='Must refuse stale original.',expected_revision=current.revision)
    assert ProjectDefinitions.open(admitted.store.root,target,project).revision==admitted.revision


def test_independent_owner_commits_compose_and_selective_inverse_is_exact(tmp_path):
    project,target,paths,_=fixture(tmp_path)
    current_disk.admit(target,{'media_paths':paths},project_root=project)
    admitted,values,_=current_disk._open(target,{'media_paths':paths},project)
    main_path=admitted.plan._member_source('main',values).path
    overlay_path=admitted.plan._member_source('overlay',values).path
    first=admitted.open_owner('main',main_path)
    stale=admitted.open_owner('main',main_path)
    independent=admitted.open_owner('overlay',overlay_path)
    main=first.add_comment(offset=0,text='Main independent work.',expected_revision=first.revision)
    with pytest.raises(ValueError,match='stale'):
        stale.add_comment(offset=0,text='Must not lose main.',expected_revision=stale.revision)
    overlay=independent.add_comment(offset=0,text='Overlay independent work.',expected_revision=independent.revision)
    composed,_,_=current_disk._open(target,{'media_paths':paths},project)
    assert composed.manifest['owners']['main']==main.revision
    assert composed.manifest['owners']['overlay']==overlay.revision
    main=composed.open_owner('main',main_path)
    main.remove_comment(offset=0,expected_revision=main.revision)
    only_overlay,_,_=current_disk._open(target,{'media_paths':paths},project)
    assert only_overlay.manifest['owners']['main']==admitted.manifest['owners']['main']
    assert only_overlay.manifest['owners']['overlay']==overlay.revision
    overlay=only_overlay.open_owner('overlay',overlay_path)
    overlay.remove_comment(offset=0,expected_revision=overlay.revision)
    assert ProjectDefinitions.open(admitted.store.root,target,project).revision==admitted.revision


def test_changed_input_plan_cannot_reuse_old_owner_semantics(tmp_path):
    from amiga_reversing.tools import definition_checkpoint as dc
    project,target,paths,_=fixture(tmp_path)
    current_disk.admit(target,{'media_paths':paths},project_root=project)
    admitted,values,_=current_disk._open(target,{'media_paths':paths},project)
    manifest=json.loads(json.dumps({**admitted.manifest,'schema':'restore-current-project-review-v1','inputs':admitted.plan.input_definitions(),'owners':dict(admitted.manifest['owners'])}))
    manifest['inputs']['manifest']['members'][0]['context']['phase']='decoded_snapshot'
    manifest['inputs']=dc.seal(manifest['inputs'])
    changed=ProjectDefinitions(admitted.store.root,target,project,dc.seal(manifest))
    source=admitted.plan._member_source('main',values)
    with pytest.raises(ValueError,match='owner binding'):
        changed.open_owner('main',source.path)


def test_normal_disk_references_page_selected_owner_and_refuse_stale_cursor(tmp_path):
    import shutil
    import tempfile
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    from tests.restore_workflow.fixture import ROOT, real_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.cases import OperationRefusal
    target=Path(tempfile.mkdtemp(prefix='restore_disk_refs_',dir=ROOT/'targets'));target.rmdir()
    text=' SECTION code,code\n ORG $1000\n lea value(pc),a0\n move.w value(pc),d0\n rts\nvalue:\n dc.w 1\n'
    raw,_=assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
    try:
        _,_,paths,_=fixture(tmp_path,project_root=ROOT,target_name=target.name,main_data=raw,main_text=text,return_offset=8)
        with real_server() as origin:
            session=Session(origin,{'root':target,'target':target.name})
            base=session.call('state',migrate_current_definitions=True,media_paths=paths)
            query={'member_id':'main','media_paths':paths,'kind':'references','source_offset':10,'direction':'incoming','limit':1}
            first=session.call('query',**query)
            second=session.call('query',**query,cursor=first['next_cursor'])
            assert first['canonical_owner']==second['canonical_owner']=='main'
            assert first['revision']==second['revision']==base['revision']
            assert first['total']>=2 and len(first['items'])==len(second['items'])==1
            assert first['items'][0]['source_offset']!=second['items'][0]['source_offset']
            assert all(row['target_offset']==10 for row in first['items']+second['items'])
            other=session.call('query',member_id='overlay',kind='references',source_offset=0,direction='incoming')
            assert other['canonical_owner']=='overlay' and not other['items']
            with pytest.raises(OperationRefusal,match='unsupported current-definition reference filter'):
                session.call('query',**query,unexpected_filter=True)
            with pytest.raises(OperationRefusal,match='outside selected disk view'):
                session.call('query',member_id='return_view',kind='references',source_offset=2)
            row=session.call('inspect',member_id='main',source_offset=0)
            saved=session.call('interpret',member_id='main',expected_revision=base['revision'],
                command_id='comment.edit',context=row['commands']['context'],parameters={'text':'Invalidate the old page.'},
                evidence={'reason':'Real selected-owner cursor control.','evidence_refs':[row['locator']['row_key']]})
            assert saved['revision']!=base['revision']
            with pytest.raises(OperationRefusal,match='stale_cursor'):
                session.call('query',**query,cursor=first['next_cursor'])
    finally:shutil.rmtree(target,ignore_errors=True)


@pytest.mark.parametrize('context', [
    {'address_model':'local_offset'}, {'code_start_offset':2,'entrypoint':0x1002}])
def test_unsupported_canonical_context_refuses_before_discovery(tmp_path,context):
    from tests.restore_workflow.fixture import watch_ordinary_work
    overrides={'main':context}
    if context.get('address_model')=='local_offset':
        overrides['return_view']={'address_model':'local_offset'}
    project,target,paths,_=fixture(tmp_path,context_overrides=overrides)
    with watch_ordinary_work() as calls, pytest.raises(ValueError,match='unprefixed runtime-absolute'):
        current_disk.admit(target,{'media_paths':paths},project_root=project)
    assert not any(calls.values())
    assert not (target/'.restore-current/HEAD').exists()


def test_flat_project_migration_through_normal_entry_is_one_time_and_exact(tmp_path):
    """Only the root/index representation changes; existing owners stay exact."""
    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.tools.definition_components import _publish
    from amiga_reversing.tools.definition_projects import LEGACY_SCHEMA, SCHEMA
    project, target, paths, _ = fixture(tmp_path)
    current_disk.admit(target, {'media_paths': paths}, project_root=project)
    admitted, _, _ = current_disk._open(target, {'media_paths': paths}, project)
    owners = dict(admitted.manifest['owners'])
    flat = dc.seal({'schema': LEGACY_SCHEMA, 'inputs': admitted.plan.input_definitions(), 'owners': owners})
    with admitted.store._lock(exclusive=True):
        _publish(admitted.store, flat)
    request = {'operation': 'state', 'migrate_current_definitions': True,
               'expected_revision': flat['revision'], 'media_paths': paths}
    result = current_disk.execute(target, target.name, request, project_root=project)
    reopened = ProjectDefinitions.open(admitted.store.root, target, project)
    assert reopened.record['schema'] == SCHEMA
    assert dict(reopened.manifest['owners']) == owners
    assert reopened.plan.input_definitions() == flat['inputs']
    assert result['revision'] == reopened.revision
    assert reopened.revision == admitted.revision, 'deterministic root migration changed definitions'
    with pytest.raises(ValueError, match="already has indexed"):
        current_disk.execute(
            target,
            target.name,
            {**request, "expected_revision": reopened.revision},
            project_root=project,
        )


@pytest.mark.parametrize("old_kind", ["bucketed", "binary", "pages"])
def test_bucketed_project_migrates_through_cli_without_replay(tmp_path, old_kind, monkeypatch):
    """One-time v2/v3/v4 -> v5 migration with actual old index layouts."""
    import shutil
    import tempfile
    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.tools.definition_components import _put, _publish
    from amiga_reversing.tools.definition_projects import (
        PREVIOUS_SCHEMA,
        KEY_PATH_SCHEMA,
        PAGE_SCHEMA,
        SCHEMA,
    )
    from tests.restore_workflow.fixture import ROOT, real_server, watch_ordinary_work
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.cases import OperationRefusal

    directory = Path(
        tempfile.mkdtemp(prefix="restore_index_migrate_", dir=ROOT / "targets")
    )
    directory.rmdir()
    try:
        _, target, paths, _ = fixture(
            tmp_path, project_root=ROOT, target_name=directory.name
        )
        with real_server() as origin:
            session = Session(origin, {"root": target, "target": target.name})
            initial = session.call(
                "state", migrate_current_definitions=True, media_paths=paths
            )
            admitted = ProjectDefinitions.open(
                target / ".restore-current", target, ROOT
            )
            flat = admitted.plan.input_definitions()
            owners = dict(admitted.manifest["owners"])

            def bucket(items):
                if old_kind == "pages":
                    from tests.restore_workflow.index_fixtures import page_fixture
                    return page_fixture(admitted.store.root, items)
                assert len(items) <= 16
                if old_kind == "bucketed":
                    return _put(
                        admitted.store.root,
                        {"leaf": sorted(items.items())},
                        category="index",
                    )
                # Frozen v3 fixture construction only. No old production writer.
                tree = {}
                empty = _put(admitted.store.root, {"empty": True}, category="index")
                for key, value in items.items():
                    node = tree
                    bits = [
                        b
                        for byte in key.encode()
                        for b in (
                            1,
                            *((byte >> shift) & 1 for shift in range(7, -1, -1)),
                        )
                    ] + [0]
                    for bit in bits:
                        node = node.setdefault(bit, {})
                    node["leaf"] = (key, value)

                def emit(node):
                    if not node:
                        return empty
                    if "leaf" in node:
                        key, value = node["leaf"]
                        return _put(
                            admitted.store.root,
                            {"key": key, "value": value},
                            category="index",
                        )
                    return _put(
                        admitted.store.root,
                        {
                            "branch": [
                                emit(node.get(bit, {}))["sha256"] for bit in (0, 1)
                            ]
                        },
                        category="index",
                    )

                return {**emit(tree), "format": "definition-key-path-v1"}

            manifest = flat["manifest"]
            old_inputs = {
                "schema": "restore-indexed-inputs-v1",
                "revision": flat["revision"],
                "record_schema": flat["schema"],
                "extras": {
                    k: v
                    for k, v in flat.items()
                    if k not in ("schema", "manifest", "recipes", "revision")
                },
                "header": {
                    k: v
                    for k, v in manifest.items()
                    if k not in ("members", "media", "relationships")
                },
                "members": bucket(
                    {m["id"]: _put(admitted.store.root, m) for m in manifest["members"]}
                ),
                "member_order": _put(
                    admitted.store.root, [m["id"] for m in manifest["members"]]
                ),
                "links": bucket(
                    {
                        r["member"]: r
                        for r in manifest["relationships"]
                        if r["kind"] == "embedded"
                    }
                ),
                "relationships": _put(admitted.store.root, manifest["relationships"]),
                "media": [
                    {
                        "summary": {k: v for k, v in m.items() if k != "outputs"},
                        "record": _put(admitted.store.root, m),
                    }
                    for m in manifest["media"]
                ],
                "recipes": {
                    k: _put(admitted.store.root, v) for k, v in flat["recipes"].items()
                },
            }
            if old_kind in ("binary", "pages"):
                old_inputs = {
                    **admitted.manifest["inputs"],
                    "members": old_inputs["members"],
                    "links": old_inputs["links"],
                }
                from amiga_reversing.tools.definition_binary_index import (
                    BinaryOwnerIndex,
                )

                assert not hasattr(BinaryOwnerIndex, "create") and not hasattr(
                    BinaryOwnerIndex, "with_value"
                )
            legacy = dc.seal(
                {
                    "schema": PREVIOUS_SCHEMA
                    if old_kind == "bucketed"
                    else PAGE_SCHEMA if old_kind == "pages" else KEY_PATH_SCHEMA,
                    "inputs": _put(admitted.store.root, old_inputs),
                    "owners": bucket(owners),
                }
            )
            with admitted.store._lock(exclusive=True):
                _publish(admitted.store, legacy)
            old = ProjectDefinitions.open(admitted.store.root, target, ROOT)
            assert (
                old.plan.authentication_identity
                != admitted.plan.authentication_identity
            )
            assert old.plan.input_definitions() == flat
            with pytest.raises(OperationRefusal, match="stale project migration"):
                session.call(
                    "state",
                    migrate_current_definitions=True,
                    expected_revision="f" * 64,
                    media_paths=paths,
                )
            assert admitted.store.resolve_head() == legacy["revision"]
            if old_kind == "pages":
                from amiga_reversing.tools import definition_components as cc
                flush=cc._fsync_directory
                def interrupted(path):
                    if cc._DIRECTORY_SCOPE.get() is not None:
                        raise OSError("injected migration directory sync failure")
                    return flush(path)
                with monkeypatch.context() as patch:
                    patch.setattr(cc,"_fsync_directory",interrupted)
                    with pytest.raises(OperationRefusal,match="directory sync failure"):
                        session.call("state",migrate_current_definitions=True,
                            expected_revision=legacy["revision"],media_paths=paths)
                assert admitted.store.resolve_head()==legacy["revision"]
            with watch_ordinary_work() as work:
                migrated = session.call(
                    "state",
                    migrate_current_definitions=True,
                    expected_revision=legacy["revision"],
                    media_paths=paths,
                )
            assert not any(work.values())
            assert migrated["admission"]["semantic_analysis_runs"] == 0
            assert migrated["admission"]["one_time_history_read"] is False
            reopened = ProjectDefinitions.open(admitted.store.root, target, ROOT)
            assert reopened.record["schema"] == SCHEMA
            assert dict(reopened.manifest["owners"]) == owners
            assert reopened.plan.input_definitions() == flat
            assert reopened.revision == initial["revision"]
            linked = next(
                k for k, v in migrated["linked_views"].items() if v["owner"] == "main"
            )
            observed = session.call("inspect", member_id=linked, source_offset=0)
            assert observed["canonical_owner"] == "main"
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_changed_input_descriptor_cannot_reuse_a_self_declared_revision(tmp_path):
    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.tools.definition_components import _put, _publish
    from amiga_reversing.tools.definition_input_index import _read, _reference

    project, target, paths, _ = fixture(tmp_path)
    current_disk.admit(target, {"media_paths": paths}, project_root=project)
    accepted, _, _ = current_disk._open(target, {"media_paths": paths}, project)
    # Same claimed semantic input ID and original bytes, different exact input
    # definitions. Neither the plan nor media-proof cache may hide this change.
    root = dict(accepted.manifest["inputs"])
    order = list(_read(accepted.store.root, root["member_order"]))
    root["member_order"] = _reference(accepted.store.root, list(reversed(order)))
    bad = dc.seal({**accepted.record, "inputs": _put(accepted.store.root, root)})
    with accepted.store._lock(exclusive=True):
        _publish(accepted.store, bad)
    try:
        with pytest.raises(ValueError, match="reconstruction identity"):
            current_disk._open(target, {"media_paths": paths}, project)
    finally:
        with accepted.store._lock(exclusive=True):
            _publish(accepted.store, accepted.record)
    assert (
        current_disk._open(target, {"media_paths": paths}, project)[0].revision
        == accepted.revision
    )


def test_grouped_index_flush_failure_never_publishes_partial_project(
    tmp_path, monkeypatch
):
    import shutil
    import tempfile
    from amiga_reversing.tools import definition_components as cc
    from tests.restore_workflow.fixture import ROOT, real_server, fresh_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.cases import OperationRefusal

    root = Path(tempfile.mkdtemp(prefix="restore_page_flush_", dir=ROOT / "targets"))
    root.rmdir()
    try:
        _, root, paths, _ = fixture(tmp_path, project_root=ROOT, target_name=root.name)
        with real_server() as origin:
            c = Session(origin, {"root": root, "target": root.name})
            base = c.call("state", migrate_current_definitions=True, media_paths=paths)[
                "revision"
            ]
            row = c.call("inspect", member_id="main", source_offset=0)
            request = {
                "member_id": "main",
                "expected_revision": row["revision"],
                "command_id": "comment.edit",
                "context": row["commands"]["context"],
                "parameters": {"text": "Atomic durable page retry."},
                "evidence": {
                    "reason": "Interrupted index directory flush.",
                    "evidence_refs": [row["locator"]["row_key"]],
                },
            }
            flush = cc._fsync_directory
            reached = []

            def failed(path):
                if cc._DIRECTORY_SCOPE.get() is not None:
                    reached.append(str(path))
                    raise OSError("injected index directory sync failure")
                return flush(path)

            with monkeypatch.context() as patch:
                patch.setattr(cc, "_fsync_directory", failed)
                with pytest.raises(OperationRefusal, match="directory sync failure"):
                    c.call("interpret", **request)
            assert (
                reached and (root / ".restore-current/HEAD").read_text().strip() == base
            )
            assert "Atomic durable page retry." not in str(
                c.call("inspect", member_id="main", source_offset=0)
            )
            saved = c.call("interpret", **request)
        with fresh_server() as (origin, _):
            c = Session(origin, {"root": root, "target": root.name})
            row = c.call("inspect", member_id="main", source_offset=0)
            assert row["revision"] == saved[
                "revision"
            ] and "Atomic durable page retry." in str(row)
            c.call(
                "rollback",
                member_id="main",
                expected_revision=row["revision"],
                action_id=saved["action"]["action_id"],
            )
            assert c.ready()["revision"] == base
    finally:
        shutil.rmtree(root, ignore_errors=True)
