"""Data-only normal browsing and exact component retraction controls."""
from dataclasses import replace
import pytest

from amiga_reversing.disasm import manual_actions as actions
from amiga_reversing.disasm.binary_source import RawBinarySource, BinarySourceKind, RawAddressModel
from amiga_reversing.tools import definition_components as cc
from amiga_reversing.disasm import restoration_owner_definitions as owners
from tests.test_definition_components import current
from tests.restore_workflow.fixture import ROOT, project_fixture, real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal


@pytest.mark.parametrize('model',list(RawAddressModel))
def test_absent_data_entry_is_not_zero_and_zero_still_conflicts(tmp_path,model):
    raw=tmp_path/'data.bin';raw.write_bytes(b'\0'*4)
    source=RawBinarySource(BinarySourceKind.RAW_BINARY,raw,model,0,None,0,str(raw),tmp_path/'analysis')
    seed={'seed_id':'data','kind':actions.ManualSeedKind.DATA,'mode':actions.ManualSeedMode.REQUIRED,'addr':0,'end':4}
    assert source.analysis_entrypoint is None and source.local_entrypoint is None
    assert actions._manual_seed_binary_source_conflict_items({'data':seed},source)==[]
    conflicts=actions._manual_seed_binary_source_conflict_items({'data':seed},replace(source,entrypoint=0))
    assert len(conflicts)==1 and conflicts[0]['stronger_source']=='source_entrypoint:h0:$00000000'


def added_group(base):
    group={'schema':owners.SCHEMA,'input':base.manifest['header']['input'],
           'backend_sha256':base.manifest['header']['backend_sha256'],
           'independent':{name:[] for name in owners.FAMILIES},'projected_sha256':owners.fingerprint({})}
    return cc.ScopedComponentUpdate(base,{owners.GROUP:cc._group(base.store.root,[owners.GROUP],group)},
                                   base.manifest['groups']).commit()


def test_component_inverse_retracts_added_group_and_preserves_comment(current,monkeypatch):
    _,_,before=current;changed=added_group(before)
    saved=changed.replace_comment(offset=0,text='Independent note.',expected_revision=changed.revision)
    expected={name:value for name,value in changed.manifest['groups'].items() if name!='policy/entry_comments'}
    def no_document(*args,**kwargs):raise AssertionError('inverse copied the whole owner')
    monkeypatch.setattr(cc.CurrentDefinitions,'document',no_document)
    restored=cc.ScopedComponentUpdate.restore(saved,before,expected,ignored={'policy/entry_comments'}).commit()
    assert owners.GROUP not in restored.manifest['groups']
    assert restored.value('policy/entry_comments')[0]['comment']=='Independent note.'
    assert all(value==restored.manifest['groups'][name] for name,value in before.manifest['groups'].items() if name!='policy/entry_comments')


def test_group_retraction_refuses_unpinned_and_stale_or_foreign_root(current):
    _,_,before=current;changed=added_group(before)
    with pytest.raises(ValueError,match='exact accepted dependency'):
        cc.ScopedComponentUpdate(changed,{}, {},removed={owners.GROUP}).commit()
    stale=cc.ScopedComponentUpdate.restore(changed,before,changed.manifest['groups'])
    moved=changed.replace_comment(offset=0,text='Changed accepted dependency.',expected_revision=changed.revision)
    with pytest.raises(cc.DefinitionDependencyConflict):stale.commit()
    assert moved.store.resolve_head()==moved.revision
    foreign=cc.CurrentDefinitions(moved.store,cc._seal({**moved.manifest,'record_projection_affinity':'different'}),moved.original)
    with pytest.raises(ValueError,match='root metadata'):
        cc.ScopedComponentUpdate.restore(foreign,before,foreign.manifest['groups'])


def test_normal_raw_data_row_is_exact_and_does_not_render_or_invent_code():
    with project_fixture() as fixture,real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True)
        row=client.call('inspect',source_offset=28,row_kind='data')
        definition=row['source_definition_row']
        assert definition['accepted_source_definition']['source_offset']==28
        assert definition['accepted_source_definition']['kind']!='instruction'
        assert definition['rendered_text_available'] is False and definition['text']==''
        assert row['instructions']['items']==[]
        with pytest.raises(OperationRefusal,match='data boundary'):
            client.call('inspect',source_offset=0,row_kind='data')
        with pytest.raises(OperationRefusal,match='data boundary'):
            client.call('inspect',source_offset=29,row_kind='data')


def test_root_movement_after_inverse_preparation_refuses_under_lock(current):
    _,_,before=current;changed=added_group(before)
    pending=cc.ScopedComponentUpdate.restore(changed,before,changed.manifest['groups'])
    with changed.store._lock(exclusive=True):
        moved=cc._publish(changed.store,{**changed.manifest,'record_projection_affinity':'different'})
    with pytest.raises(cc.DefinitionDependencyConflict,match='root metadata'):pending.commit()
    assert changed.store.resolve_head()==moved['revision']
    assert owners.GROUP in moved['groups']
