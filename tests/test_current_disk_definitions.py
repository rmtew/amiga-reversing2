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
    bad=json.loads(json.dumps(admitted.manifest))
    bad['owners'].pop('palette')
    with pytest.raises(ValueError,match='incomplete canonical'):
        ProjectDefinitions(admitted.store.root,target,project,dc.seal(bad))
    bad=json.loads(json.dumps(admitted.manifest));bad['owners']['main']=bad['owners']['overlay']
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
    manifest=json.loads(json.dumps(admitted.manifest))
    manifest['inputs']['manifest']['members'][0]['context']['phase']='decoded_snapshot'
    manifest['inputs']=dc.seal(manifest['inputs'])
    changed=ProjectDefinitions(admitted.store.root,target,project,dc.seal(manifest))
    source=admitted.plan._member_source('main',values)
    with pytest.raises(ValueError,match='owner binding'):
        changed.open_owner('main',source.path)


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
