"""Consumed-object publication is distinct from explicit full-snapshot proof."""
import copy

import pytest

from amiga_reversing.disasm.restoration_current import open_current
from amiga_reversing.tools import definition_components as cc
from tests.test_definition_type_scopes import owner, save


def corrupt(current, descriptor):
    path=current.store.root/'objects'/(descriptor['sha256']+'.json')
    raw=path.read_bytes();path.chmod(0o600)
    path.write_bytes(bytes([raw[0]^1])+raw[1:])


def test_untouched_corruption_is_deferred_to_full_snapshot_verification(tmp_path):
    with owner(tmp_path) as (fixture,current):
        # A fresh owner has no warm authenticated-object cache. The local
        # solver never consumes presentation settings or other source rows.
        from tests.restore_workflow.fixture import ROOT
        cold=open_current(fixture['root'],project_root=ROOT)
        assert not cold._loaded
        corrupt(cold,cold.manifest['groups']['source_presentation']['object'])
        changed=save(fixture,cold,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        assert changed.value('policy/custom_structs')[0]['fields']==[]
        fresh=open_current(fixture['root'],project_root=ROOT)
        assert fresh.revision==changed.revision
        # No release/verification claim may inherit this unchecked corruption.
        with pytest.raises(ValueError,match='component bytes'):
            fresh.document()
        with pytest.raises(ValueError,match='component bytes'):
            fresh._source_snapshot(fresh.original)
        from amiga_reversing.disasm.restoration_current_semantics import undo
        restored=undo(fresh,current.revision,changed.revision)
        assert restored.revision==current.revision
        with pytest.raises(ValueError,match='component bytes'):
            restored.authenticate_objects()


@pytest.mark.parametrize('which',['consumed','written'])
def test_changed_consumed_or_written_object_refuses_before_head_publication(tmp_path,monkeypatch,which):
    with owner(tmp_path) as (fixture,current):
        commit=cc.ScopedComponentUpdate.commit
        def damage(update):
            assert update.objects.consumed and update.objects.written
            group=(update.base.manifest['groups'] if which=='consumed' else update.changes)['policy/custom_structs']
            # The current store indexes each nominal record by name. Damage
            # the actual Pair row consumed/written by this scoped edit.
            corrupt(current,group['chunks']['Pair'])
            return commit(update)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'commit',damage)
        with pytest.raises(ValueError,match='component bytes'):
            save(fixture,current,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        assert current.store.resolve_head()==current.revision


def test_scoped_writer_cannot_publish_an_unregistered_new_object(tmp_path):
    with owner(tmp_path) as (_,current):
        changed=copy.deepcopy(current.value('policy/custom_structs'));changed[0]['fields']=[]
        # Prepared outside this request's scope: even a valid file is not a
        # registered write, so an empty proof cannot bless a new reference.
        group=cc._group(current.store.root,['policy','custom_structs'],changed)
        with cc.object_access(current.store.root) as access:
            update=cc.ScopedComponentUpdate(current,{'policy/custom_structs':group},{},objects=access)
            with pytest.raises(ValueError,match='prepared write authentication'):
                update.commit()
        assert current.store.resolve_head()==current.revision


def test_missing_component_lookup_is_a_real_dependency(tmp_path,monkeypatch):
    with owner(tmp_path) as (fixture,current):
        commit=cc.ScopedComponentUpdate.commit
        def insert(update):
            group=cc._group(current.store.root,['source_record_views'],[])
            commit(cc.ScopedComponentUpdate(current,{'source_record_views':group},{}))
            return commit(update)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'commit',insert)
        with pytest.raises(cc.DefinitionDependencyConflict,match='source_record_views'):
            save(fixture,current,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        from tests.restore_workflow.fixture import ROOT
        fresh=open_current(fixture['root'],project_root=ROOT)
        assert fresh.value('source_record_views')==[]
        assert fresh.value('policy/custom_structs')[0]['fields']


def test_scoped_inverse_never_materializes_the_document(tmp_path,monkeypatch):
    from amiga_reversing.disasm.restoration_current_semantics import undo
    with owner(tmp_path) as (fixture,current):
        changed=save(fixture,current,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        def forbidden(*args,**kwargs):pytest.fail('inverse materialized unrelated definitions')
        monkeypatch.setattr(cc.CurrentDefinitions,'document',forbidden)
        restored=undo(changed,current.revision,changed.revision)
        assert restored.revision==current.revision
        assert restored.commit_profile['authenticated_consumed_objects']>0


def test_normal_disk_selected_owner_save_defers_other_owner_corruption(tmp_path):
    import shutil
    import tempfile
    from pathlib import Path
    from tests.restore_workflow.fixture import ROOT,real_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.cases import OperationRefusal
    from tests.test_disk_set import fixture
    from amiga_reversing.tools.definition_projects import ProjectDefinitions
    target=Path(tempfile.mkdtemp(prefix='restore_scoped_owner_',dir=ROOT/'targets'));target.rmdir()
    try:
        _,_,paths,_=fixture(tmp_path,project_root=ROOT,target_name=target.name)
        with real_server() as origin:
            session=Session(origin,{'root':target,'target':target.name})
            base=session.call('state',migrate_current_definitions=True,media_paths=paths)
            project=ProjectDefinitions.open(target/'.restore-current',target,ROOT)
            # The complete, sealed project still binds this owner. Its file
            # is corrupt; a main-only operation must not consume it, whereas
            # selecting it or verifying the frozen project must refuse.
            other=project.store.path(project.manifest['owners']['overlay'])
            raw=other.read_bytes();other.chmod(0o600);other.write_bytes(b'!'+raw[1:])
            row=session.call('inspect',member_id='main',source_offset=0)
            saved=session.call('interpret',member_id='main',expected_revision=base['revision'],
                command_id='comment.edit',context=row['commands']['context'],parameters={'text':'Selected main only.'},
                evidence={'reason':'Independent immutable owner authentication.','evidence_refs':[row['locator']['row_key']]})
            assert saved['revision']!=base['revision']
            assert 'Selected main only.' in str(session.call('inspect',member_id='main',source_offset=0))
            with pytest.raises(OperationRefusal):session.call('inspect',member_id='overlay',source_offset=0)
            with pytest.raises(OperationRefusal):session.call('verify',expected_revision=saved['revision'])
            # A real process restart, not a cached owner view.
        with real_server() as origin:
            restarted=Session(origin,{'root':target,'target':target.name})
            assert 'Selected main only.' in str(restarted.call('inspect',member_id='main',source_offset=0))
            with pytest.raises(OperationRefusal):restarted.call('verify',expected_revision=saved['revision'])
    finally:shutil.rmtree(target,ignore_errors=True)
