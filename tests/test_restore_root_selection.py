"""The normal raw/disk reader must never promote a staged root to saved state."""
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_components as cc,definition_projects as projects
from amiga_reversing.tools.definition_root_selection import RootSelection,RootPin
from tests.restore_workflow.fixture import real_server,fresh_server,ROOT
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal
from tests.test_restore_shared_comment_writer import edit


@pytest.mark.parametrize('disk',[False,True])
def test_normal_frozen_export_rejects_abandoned_root_and_mapping_after_restart(tmp_path,disk):
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        original=c.call('export',revision=base,binary_assets=True)['package'];staged=[]
        real=cc._publish
        def abandoned(store,manifest,*,fault=None,**options):
            if not hasattr(store,'_publish_component_head'):
                def fail(phase):
                    if phase=='root_selection_staged':
                        staged.append(manifest['revision']);raise OSError('abandoned root selection before HEAD')
                return real(store,manifest,fault=fail)
            return real(store,manifest,fault=fault,**options)
        with patch.object(cc,'_publish',abandoned),patch.object(projects,'_publish',abandoned):
            with pytest.raises(OperationRefusal,match='abandoned root selection'):edit(c,route,6,'Must remain uncommitted.')
        assert staged and staged[-1]!=base
        assert c.call('state',**route)['revision']==base
        with pytest.raises(OperationRefusal,match='never committed'):c.call('export',revision=staged[-1],binary_assets=True)
        with fresh_server() as (fresh,_):
            r=Session(fresh,f)
            assert r.call('export',revision=base,binary_assets=True)['package']==original
            with pytest.raises(OperationRefusal,match='never committed'):r.call('export',revision=staged[-1],binary_assets=True)
            saved=edit(r,route,6,'Actual committed root.')
            changed=r.call('export',revision=saved['revision'],binary_assets=True)['package']
            assert changed!=original
            reset=r.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)
            assert reset['revision']==base
            assert r.call('export',revision=saved['revision'],binary_assets=True)['package']==changed
            assert r.call('export',revision=base,binary_assets=True)['package']==original


@pytest.mark.parametrize('disk',[False,True])
def test_normal_root_reader_pins_snapshot_without_logical_stage_alias(tmp_path,disk):
    from amiga_reversing.disasm.restoration_current import open_current
    from tests.test_restore_region_disk import selected
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True,**route)
        saved=edit(c,route,6,'Pinned physical root.')
        if disk:
            project,current=selected({**f,'media_paths':route['media_paths']})
            assert project.root_binding is not None
        else:current=open_current(f['root'],project_root=ROOT)
        assert current.root_binding is not None
        bound=current.root_binding
        assert RootSelection(current.store.root).resolve(bound)==bound
        assert current.document()['policy']['entry_comments']
        # Replacing the unused logical staging name cannot redirect a pinned
        # committed reader. Exact snapshot bytes remain the authenticated input.
        from amiga_reversing.tools.definition_root_selection import snapshot_path
        assert current.store.path(current.revision)==snapshot_path(current.store.root,bound)
        path=current.store.root/(current.revision+'.json')
        assert not path.exists(), 'superseded logical staging alias survived'
        path.write_bytes(b'not a committed snapshot')
        try:
            assert current._fresh_export_subject(current.original)==current.raw
            assert c.call('export',revision=saved['revision'],binary_assets=True)['package']
        finally:path.unlink()
        with pytest.raises(ValueError,match='physical root binding'):
            current.store.read_root(RootPin('f'*64,bound.snapshot))
        # The actual selected data, unlike the retired alias, is mandatory.
        actual=current.store.path(bound);raw=actual.read_bytes();mode=actual.stat().st_mode
        actual.chmod(0o600);actual.write_bytes(bytes([raw[0]^1])+raw[1:])
        try:
            with pytest.raises((ValueError,OSError)):current._fresh_export_subject(current.original)
            with pytest.raises(OperationRefusal):c.call('export',revision=saved['revision'],binary_assets=True)
        finally:actual.write_bytes(raw);actual.chmod(mode)


def test_copied_or_unowned_prepared_root_cannot_grant_producer_rights(tmp_path):
    from amiga_reversing.tools import definition_resources as resources
    with resources.operation() as frame:
        fake=cc.GeneratedRoot({'revision':'1'*64},RootPin('1'*64,'2'*64),frame)
        with pytest.raises(ValueError,match='producer ownership'):cc.CurrentDefinitions.from_prepared(type('Store',(),{'root':tmp_path})(),tmp_path/'original',fake)
        assert not getattr(frame,'generated_roots',{})
    with pytest.raises(ValueError,match='producer ownership'):cc.CurrentDefinitions.from_prepared(type('Store',(),{'root':tmp_path})(),tmp_path/'original',fake)
