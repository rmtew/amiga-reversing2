"""Normal current owner descriptions, exact references and scoped boundaries."""
import copy
import json
import shutil
import tempfile
from pathlib import Path

import pytest

from tests.restore_workflow.fixture import ROOT,project_fixture,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate,source,undo,clean_reopen_agreement,prepare_record,OperationRefusal
from tests.restore_workflow.families import definition
from amiga_reversing.disasm import restoration_owner_definitions as owners


def scoped(c,offset,command,parameters,*,member=None,context=None):
    routing={} if member is None else {'member_id':member}
    row=c.call('inspect',source_offset=offset,row_kind='data',**routing)
    return c.complete(c.call('interpret',expected_revision=row['revision'],command_id=command,
        context=context or row['commands']['context'],parameters=parameters,evidence={
            'reason':'Exact current owner source boundary.', 'evidence_refs':[row['locator']['row_key']]} ,**routing),**routing)


def test_normal_description_name_and_reference_are_visible_retract_and_reopen():
    with project_fixture() as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c)
        actions=[]
        def change(command,args):
            result=mutate(c,command,args);actions.append(result['action']);return result
        change('target.data_block.layout.create',{'layout_id':'receiver','hunk':0,'source_start':40,'source_end':44,'name':'receiver','default_unit':'long'})
        change('target.data_block.element.set',{'layout_id':'receiver','offset':0,'width':4,'kind':'scalar'})
        changed=scoped(c,40,'row.data_block.layout.describe',{'role':'One explicit source pointer.'});actions.append(changed['action'])
        row=c.call('inspect',source_offset=40,row_kind='data')
        assert row['source_definition_row']['active_data_block_layout']['role']=='One explicit source pointer.'
        role_action=next(a for a in row['commands']['commands'] if a['command_id']=='row.data_block.layout.describe')
        assert role_action['parameters']['role']=='One explicit source pointer.'
        change('target.data_block.elements.rename',{'renames':[{'layout_id':'receiver','offset':0,'name':'receiver_pointer'}]})
        assert 'receiver_pointer:' in source(c)
        ref={'layout_id':'receiver','offset':0,'width':4,'reference_kind':'absolute','target_hunk':0,'target_offset':28,
             'source_value':0x101c,'runtime_address':0x101c}
        for bad in ({'source_value':0x101e,'runtime_address':0x101e},{'target_offset':30},{'target_hunk':1},{'width':2,'source_value':0,'runtime_address':0,'target_offset':0}):
            revision=c.ready()['revision']
            with pytest.raises(OperationRefusal):mutate(c,'target.data_block.element.interpret_ref',{**ref,**bad})
            assert c.ready()['revision']==revision
        changed=scoped(c,40,'row.data_block.element.interpret_ref',{k:v for k,v in ref.items() if k not in {'layout_id','offset','width','source_value'}})
        actions.append(changed['action'])
        symbol='abs_0_0000101C'
        assert 'dc.l '+symbol in source(c)
        assert 'One explicit source pointer.' in source(c)
        refs=c.call('query',kind='references',symbol=symbol,direction='incoming',source_offset=28)
        assert [(r['source_offset'],r['target_offset']) for r in refs['items'] if r['source_offset']==40]==[(40,28)]
        clean_reopen_agreement(c)
        proof=c.call('verify',expected_revision=c.ready()['revision'])
        assert proof['exact'] and proof['framework_exact']
        assert proof['original_sha256']==proof['output_sha256']
        for mode in ('source_only', 'none'):
            variant=change('target.data_block.element.interpret_ref',{**ref,'xref_generation_mode':mode})
            incoming=c.call('query',kind='references',source_offset=28,direction='incoming')['items']
            outgoing=c.call('query',kind='references',source_offset=40,direction='outgoing')['items']
            assert not [r for r in incoming if r['source_offset']==40]
            nominal=c.call('query',kind='references',symbol=symbol,direction='incoming')['items']
            assert not [r for r in nominal if r['source_offset']==40]
            assert bool([r for r in outgoing if r['source_offset']==40]) == (mode=='source_only')
            undo(c,actions.pop())
        undo(c,actions.pop())
        assert not [r for r in c.call('query',kind='references',source_offset=28,direction='incoming')['items'] if r['source_offset']==40]
        for action in reversed(actions):undo(c,action)
        assert source(c)==before
        clean_reopen_agreement(c)


def test_scoped_array_rows_and_identity_cannot_escape_selected_owner():
    with project_fixture() as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);setup=prepare_record(c);bound=source(c)
        for start in (28,32):
            row=c.call('inspect',source_offset=start,row_kind='data')['source_definition_row']
            assert row['start_offset']==start and row['end_offset']==start+4
            assert row['accepted_source_definition']['source_offset']==28
            assert row['accepted_source_definition']['source_size']==8
        for start in (29,30,31,33,34,35):
            with pytest.raises(OperationRefusal,match='boundary'):c.call('inspect',source_offset=start,row_kind='data')
        for parameters in ({'kind':'raw','layout_id':'absent'}, {'kind':'raw','offset':4}, {'kind':'raw','width':8}):
            revision=c.ready()['revision']
            with pytest.raises(OperationRefusal):scoped(c,28,'row.data_block.element.set',parameters)
            assert c.ready()['revision']==revision
        row=c.call('inspect',source_offset=28,row_kind='data');bad=copy.deepcopy(row['commands']['context']);bad['locator']['end_offset']=36
        with pytest.raises(OperationRefusal,match='stale_locator'):
            scoped(c,28,'row.data_block.element.set',{'kind':'raw'},context=bad)
        assert source(c)==bound
        for item in reversed(setup):undo(c,item['action'])
        clean_reopen_agreement(c)


def test_scoped_record_binding_and_clear_use_shared_type_retraction():
    with project_fixture() as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);setup=prepare_record(c);before=source(c)
        cleared=scoped(c,28,'row.data_block.element.clear_type',{'kind':'raw'})
        assert 'Pair_second(a0)' not in source(c)
        clean_reopen_agreement(c)
        rebound=scoped(c,28,'row.data_block.element.bind_type',{'kind':'array','array_count':1,'array_stride':4,
            'binding_kind':'custom_struct','type_id':'Pair'})
        assert 'Pair_second(a0)' in source(c)
        clean_reopen_agreement(c)
        undo(c,rebound['action'])
        assert 'Pair_second(a0)' not in source(c)
        undo(c,cleared['action'])
        assert source(c)==before
        for item in reversed(setup):undo(c,item['action'])


def test_owner_codec_cannot_erase_future_columns():
    normalized={'data_block_layouts':[{'layout_id':'owner','elements':[{'offset':0,'kind':'scalar'}]}]}
    for path in ('owner','element'):
        raw=copy.deepcopy(normalized)
        row=raw['data_block_layouts'][0]
        if path=='element':row=row['elements'][0]
        row['future_semantics']='must survive'
        with pytest.raises(ValueError,match='definition columns'):owners._known_owner_columns(raw,normalized)


def test_disk_scoped_description_stays_in_canonical_data_owner(tmp_path):
    from tests.test_disk_set import fixture
    directory=Path(tempfile.mkdtemp(prefix='layout_owner_',dir=ROOT/'targets'));directory.rmdir()
    try:
        _,directory,paths,_=fixture(tmp_path,project_root=ROOT,target_name=directory.name)
        f={'root':directory,'target':directory.name}
        with real_server() as origin:
            c=Session(origin,f);c.call('state',migrate_current_definitions=True,media_paths=paths)
            row=c.call('inspect',member_id='palette',source_offset=0,row_kind='data')
            created=c.complete(c.call('interpret',member_id='palette',expected_revision=row['revision'],
                command_id='target.data_block.layout.create',context=row['target_context'],parameters={
                    'layout_id':'palette_owner','hunk':0,'source_start':0,'source_end':4,'name':'palette_bytes','default_unit':'byte'},
                evidence={'reason':'Exact data-only canonical owner.','evidence_refs':[row['locator']['row_key']]}),member_id='palette')
            changed=scoped(c,0,'row.data_block.layout.describe',{'role':'Four public palette bytes.'},member='palette')
            state=c.ready();accepted=state['revision']
            assert c.call('query',member_id='palette',kind='definitions',path='policy/data_block_layouts')['items'][0]['role']=='Four public palette bytes.'
            assert c.call('query',member_id='overlay',kind='definitions',path='policy/data_block_layouts')['items']==[]
            with fresh_server() as (fresh_origin,_):
                fresh=Session(fresh_origin,f)
                assert fresh.call('inspect',member_id='palette',source_offset=0,row_kind='data')['source_definition_row']['active_data_block_layout']['role']=='Four public palette bytes.'
            # A row locator authenticates the canonical owner, not merely the
            # colliding virtual address in a different member.
            context=c.call('inspect',member_id='palette',source_offset=0,row_kind='data')['commands']['context']
            with pytest.raises(OperationRefusal):scoped(c,0,'row.data_block.layout.describe',{'role':'Wrong owner.'},member='overlay',context=context)
            assert c.ready()['revision']==accepted
            for result in (changed,created):
                c.call('rollback',member_id='palette',expected_revision=c.ready()['revision'],action_id=result['action']['action_id'])
            assert c.call('query',member_id='palette',kind='definitions',path='policy/data_block_layouts')['items']==[]
    finally:shutil.rmtree(directory,ignore_errors=True)
