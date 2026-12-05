"""An explicit new source identity and reviewed code point compose atomically."""
import json
import pytest
from tests.test_scoped_source_global_declaration import setup, declaration
from tests.test_scoped_code_entry import snapshot
from tests.test_scoped_record_arrays import metadata


def request(selected, name='restoredEntry'):
    r=declaration(selected,name)
    r['command_id']='label.declare_source_code_entry'
    r['evidence']['reason']='Synthetic proven callback entry, not a guessed adjacent span; native discovery chooses instruction ranges.'
    return r


def test_named_entry_one_apply_exact_replay_alias_and_two_action_history(tmp_path,monkeypatch):
    _,target,_,call=setup(tmp_path,monkeypatch)
    original=snapshot(target);selected=call('inspect',source_offset=10,row_kind='label')
    assert 'row.seed.code' not in [c['command_id']for c in selected['commands']]
    assert 'label.declare_source_code_entry'in [c['command_id']for c in selected['commands']]
    saved=call('interpret',**request(selected))
    assert [x['kind']for x in saved['actions']]==['create_manual_label','create_manual_seed']
    assert saved['verification']['media_exact']
    text=(target/'main.s').read_bytes();assert b'restoredEntry:'in text and b'#9'in text
    m=metadata(target);assert m['absolute_code_labels'][0]['name']=='runtimeCandidate'
    assert any(x['addr']==10 and x['name']=='restoredEntry'for x in m['seeded_code_entrypoints'])
    assert call('regenerate',expected_revision=saved['revision'])['verification']['media_exact']
    assert (target/'main.s').read_bytes()==text
    revision=saved['revision']
    for a in reversed(saved['actions']):revision=call('rollback',expected_revision=revision,action_id=a['action_id'])['revision']
    assert (target/'main.s').read_bytes()==original[next(p for p in original if str(p)=='main.s')]
    for a in saved['actions']:revision=call('rollback',expected_revision=revision,action_id=a['action_id'],redo=True)['revision']
    assert (target/'main.s').read_bytes()==text


@pytest.mark.parametrize('contract',[
    dict(type='data',unit='word',end=14),dict(type='data',subtype='string',encoding='ascii',end=14),
    dict(type='data',subtype='opaque_data',unit='byte',end=14),dict(c_type='LONG',end=14),
])
def test_named_entry_keeps_imported_classification_guard(tmp_path,monkeypatch,contract):
    imported=dict(hunk=0,addr=10,seed_origin='manual_analysis',review_status='seeded',citation='Protected prior fact',**contract)
    _,target,_,call=setup(tmp_path,monkeypatch,imports=(imported,));s=call('inspect',source_offset=10,row_kind='label')
    before=snapshot(target)
    assert 'label.declare_source_code_entry'not in[c['command_id']for c in s['commands']]
    with pytest.raises(ValueError):call('interpret',**request(s))
    assert snapshot(target)==before


def test_named_entry_rejects_stale_foreign_extra_params_and_name_collisions(tmp_path,monkeypatch):
    _,target,_,call=setup(tmp_path,monkeypatch);s=call('inspect',source_offset=10,row_kind='label');r=request(s);before=snapshot(target)
    for bad in [
        {**r,'expected_revision':'0'*64},
        {**r,'context':{**r['context'],'locator':{**r['context']['locator'],'start_offset':12}}},
        {**r,'parameters':{'name':'restoredEntry','end':14}},
        {**r,'parameters':{'name':'restoredEntry','force':True}},
        {**r,'parameters':{'name':'runtimeCandidate'}},
        {**r,'parameters':{'name':'existingRoot'}},
    ]:
        with pytest.raises((ValueError,RuntimeError)):call('interpret',**bad)
        assert snapshot(target)==before
    with pytest.raises((ValueError,RuntimeError)):call('interpret',member='overlay',**r)
    assert snapshot(target)==before


def test_named_entry_keeps_structured_owner_and_existing_code_guards(tmp_path,monkeypatch):
    from tests.test_disk_set_state import data_request
    _,target,_,call=setup(tmp_path,monkeypatch)
    d=call('inspect',source_offset=10,end_offset=14,row_kind='data')
    call('interpret',**data_request(d,'range.data_block.layout.create',dict(name='retainedDataOwner',default_unit='word')))
    before=snapshot(target)
    try:s=call('inspect',source_offset=10,row_kind='label')
    except ValueError as error:
        assert 'ambiguous member source identity' in str(error)
    else:
        assert 'label.declare_source_code_entry'not in[c['command_id']for c in s['commands']]
        with pytest.raises(ValueError):call('interpret',**request(s))
    assert snapshot(target)==before
    code=call('inspect',source_offset=4,row_kind='label')
    assert 'label.declare_source_code_entry'not in[c['command_id']for c in code['commands']]


def test_named_entry_refuses_forged_composed_declaration_atomically(tmp_path,monkeypatch):
    from amiga_reversing.disasm import manual_action_catalog as catalog
    _,target,_,call=setup(tmp_path,monkeypatch);s=call('inspect',source_offset=10,row_kind='label');before=snapshot(target)
    factory=catalog.listing_catalog_manual_payload
    def forged(*args,**kwargs):
        kind,payload=factory(*args,**kwargs)
        if args[1]=='label.declare_source_code_entry':payload['label']['addr']=12
        return kind,payload
    monkeypatch.setattr(catalog,'listing_catalog_manual_payload',forged)
    with pytest.raises(ValueError,match='unclassified inspected source point'):call('interpret',**request(s))
    assert snapshot(target)==before


def test_new_declaration_keeps_odd_section_member_and_point_bounds(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from amiga_reversing.disasm.disk_set import DiskSet
    from amiga_reversing.disasm.disk_set_state import _member_source_code_declaration_available
    project,target,_,call=setup(tmp_path,monkeypatch);o=DiskSet.load(target,project_root=project)
    row=call('inspect',source_offset=10,row_kind='label')['row'];a=SimpleNamespace(row_for_source_identity=lambda **unused:None)
    for changes in [dict(start_offset=11,end_offset=11),dict(section_index=1),dict(start_offset=1000,end_offset=1000),dict(end_offset=12),dict(canonical_label_ambiguous=True)]:
        assert not _member_source_code_declaration_available(o,'main',{**row,**changes},a)
    assert not _member_source_code_declaration_available(o,'return_view',row,a)
