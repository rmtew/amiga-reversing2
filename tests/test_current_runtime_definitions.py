"""Normal declared runtime scope, native consumers and conservative boundaries."""
import pytest

from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload


def test_remove_view_preflight_requires_exact_snapshot_coordinates():
    for stem in ('execution_view','runtime_observation_view'):
        with pytest.raises(ValueError,match='source_start, source_end, and base_addr'):
            target_catalog_manual_payload('target.'+stem+'.remove',{'execution_view_id':'known'})
        kind,payload=target_catalog_manual_payload('target.'+stem+'.remove',{
            'execution_view_id':'known','source_start':8,'source_end':12,'base_addr':0x5000})
        assert kind=='remove_manual_'+stem
        assert next(iter(payload.values()))=={'execution_view_id':'known','source_start':8,'source_end':12,'base_addr':0x5000}

from pathlib import Path
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate,source,undo,clean_reopen_agreement,OperationRefusal
from tests.restore_workflow.families import definition


def test_normal_view_edit_retracts_absolute_callee_and_observation_never_admits_it(tmp_path):
    path=tmp_path/'control.s';path.write_text(' SECTION code,code\n ORG $1000\n jsr $5000.l\n rts\n moveq #9,d0\n rts\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c)
        actions=[]
        def change(command,args):
            result=mutate(c,command,args);actions.append(result['action']);return result
        def code():return [r['bytes'] for r in c.call('query',kind='instructions',source_offset=8,end_offset=12)['items']]
        args={'execution_view_id':'callee','source_start':8,'source_end':12,'base_addr':0x6000,'name':'callee'}
        change('target.execution_view.add',args)
        assert definition(c,'execution_views',{'execution_view_id':'callee'})['citation'].startswith('current_definition:')
        assert not (f['root']/'manual_actions.jsonl').exists()
        assert code()==[]
        added=change('target.execution_view.edit',{**args,'base_addr':0x5000})
        assert code()==['7009','4e75']
        clean_reopen_agreement(c)
        moved=change('target.execution_view.edit',args)
        assert code()==[]
        clean_reopen_agreement(c)
        observed=change('target.runtime_observation_view.add',{**args,'execution_view_id':'seen','base_addr':0x5000})
        assert code()==[]
        assert definition(c,'runtime_observation_views',{'execution_view_id':'seen'})['base_addr']==0x5000
        clean_reopen_agreement(c)
        change('target.runtime_observation_view.remove',{'execution_view_id':'seen'})
        change('target.execution_view.remove',{'execution_view_id':'callee'})
        assert code()==[]
        for action in reversed(actions):undo(c,action)
        assert source(c)==before
        clean_reopen_agreement(c)


def test_normal_view_rejects_out_of_bounds_ambiguous_and_stale_contexts(tmp_path):
    path=tmp_path/'small.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dc.w 1,2,3,4\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c)
        args={'execution_view_id':'window','source_start':2,'source_end':6,'base_addr':0x3000,'name':'window'}
        first=mutate(c,'target.runtime_observation_view.add',args)
        for command,params in (
            ('target.runtime_observation_view.add',args),
            ('target.runtime_observation_view.add',{**args,'execution_view_id':'outside','source_end':100}),
            ('target.runtime_observation_view.add',{**args,'execution_view_id':'ambiguous','source_start':4,'source_end':8}),
            ('target.runtime_observation_view.remove',{'execution_view_id':'window','base_addr':0x4000}),
            ('target.runtime_observation_view.remove',{'execution_view_id':'missing'})):
            revision=c.ready()['revision']
            with pytest.raises(OperationRefusal):mutate(c,command,params)
            assert c.ready()['revision']==revision
        undo(c,first['action']);assert source(c)==before


def test_runtime_range_consumers_bounds_unknown_contents_rename_and_withdrawal(tmp_path):
    path=tmp_path/'runtime.s';path.write_text(' SECTION code,code\n ORG $1000\n lea $3000.l,a0\n move.w 2(a0),d0\n movea.l (a0),a3\n move.w 2(a3),d3\n lea $3004.l,a1\n move.w 2(a1),d1\n lea $3008.l,a2\n move.w 2(a2),d2\n rts\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c);actions=[]
        def change(command,args):
            result=mutate(c,command,args);actions.append(result['action']);return result
        change('target.custom_struct.add',{'name':'RuntimePair','size':4,'fields':[
            {'name':'first','offset':0,'size':2,'type':'WORD'},{'name':'second','offset':2,'size':2,'type':'WORD'}]})
        args={'runtime_data_range_id':'allocation','runtime_address':0x3000,'size':8,'element_count':2,'element_stride':4,
              'struct_name':'RuntimePair','name':'runtime_pairs','observation_provenance':'Authored synthetic layout, not observed RAM contents.'}
        change('target.runtime_data_range.add',args)
        text=source(c)
        assert 'RuntimePair_second(a0)' in text and 'RuntimePair_second(a1)' in text
        assert 'RuntimePair_second(a2)' not in text and '2(a2)' in text
        assert 'RuntimePair_second(a3)' not in text and '2(a3)' in text
        refs=c.call('query',kind='references',symbol='RuntimePair_second')['items']
        assert len(refs)==2 and all(r['target_offset'] is None for r in refs)
        clean_reopen_agreement(c)
        row=c.call('inspect',source_offset=0)
        entries=[{'command_id':command,'context':{'kind':'target'},'parameters':parameters,
                  'evidence':{'reason':'One atomic declared count change.','evidence_refs':[row['locator']['row_key']]}}
                 for command,parameters in (
                     ('target.runtime_data_range.remove',{'runtime_data_range_id':'allocation','runtime_address':0x3000}),
                     ('target.runtime_data_range.add',{**args,'size':4,'element_count':1}))]
        resized=c.complete(c.call('interpret_batch',expected_revision=row['revision'],entries=entries))
        assert 'RuntimePair_second(a0)' in source(c) and 'RuntimePair_second(a1)' not in source(c)
        clean_reopen_agreement(c)
        undo(c,resized['actions'][0])
        assert 'RuntimePair_second(a0)' in source(c) and 'RuntimePair_second(a1)' in source(c)
        for bad in ({'size':12},{'element_stride':2,'element_count':4},{'struct_name':'Missing'},
                    {'runtime_address':0xffffffff},{'runtime_data_range_id':'overlap','runtime_address':0x3004}):
            revision=c.ready()['revision']
            with pytest.raises(OperationRefusal):mutate(c,'target.runtime_data_range.add',{**args,**bad})
            assert c.ready()['revision']==revision
        for cmd,params in [('target.custom_struct.remove',{'name':'RuntimePair'}),
                           ('target.custom_struct.edit',{'name':'RuntimePair','size':6,'fields':[]})]:
            revision=c.ready()['revision']
            with pytest.raises(OperationRefusal):mutate(c,cmd,params)
            assert c.ready()['revision']==revision
        change('target.custom_struct_field.edit',{'struct_name':'RuntimePair','offset':2,'name':'value','type':'WORD','size':2})
        assert 'RuntimePair_value(a0)' in source(c) and 'RuntimePair_second(a0)' not in source(c)
        clean_reopen_agreement(c)
        change('target.custom_struct.rename',{'previous_name':'RuntimePair','name':'RenamedRuntimePair'})
        assert definition(c,'runtime_data_ranges',{'runtime_data_range_id':'allocation'})['struct_name']=='RenamedRuntimePair'
        assert 'RenamedRuntimePair_value(a1)' in source(c)
        clean_reopen_agreement(c)
        proof=c.call('verify',expected_revision=c.ready()['revision'])
        assert proof['exact'] and proof['framework_exact']
        removed=change('target.runtime_data_range.remove',{'runtime_data_range_id':'allocation','runtime_address':0x3000})
        assert 'RenamedRuntimePair_value(a0)' not in source(c)
        clean_reopen_agreement(c)
        for action in reversed(actions):undo(c,action)
        assert source(c)==before
        with fresh_server() as (fresh_origin,_):assert source(Session(fresh_origin,f))==before


def test_imported_pointer_only_execution_row_is_not_promoted_by_edit(tmp_path):
    path=tmp_path/'control.s';path.write_text(' SECTION code,code\n ORG $1000\n jsr $5000.l\n rts\n moveq #9,d0\n rts\n')
    args={'execution_view_id':'old_observation','source_start':8,'source_end':12,'base_addr':0x5000,'name':'seen',
          'runtime_view_use':'pointer_target','runtime_view_provenance':'observed',
          'seed_origin':'manual_analysis','review_status':'seeded','citation':'Declared synthetic pointer scope, no execution.'}
    with project_fixture(source_path=path,metadata_fields={'execution_views':[args]}) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c)
        assert c.call('query',kind='instructions',source_offset=8,end_offset=12)['items']==[]
        changed=mutate(c,'target.execution_view.edit',{k:v for k,v in {**args,'base_addr':0x6000}.items() if k in {
            'execution_view_id','source_start','source_end','base_addr','name'}})
        row=definition(c,'execution_views',{'execution_view_id':'old_observation'})
        assert row['runtime_view_use']=='pointer_target' and row['runtime_view_provenance']=='observed'
        assert c.call('query',kind='instructions',source_offset=8,end_offset=12)['items']==[]
        clean_reopen_agreement(c)
        undo(c,changed['action']);assert source(c)==before


def test_runtime_projection_and_codec_preserve_independent_declared_scopes():
    from amiga_reversing.disasm.effective_metadata import _merge_runtime_declarations,_manual_execution_view_key
    old={'execution_view_id':'old','source_start':0,'source_end':4,'base_addr':0x3000,'name':'old'}
    new={**old,'execution_view_id':'new','source_start':4,'source_end':8,'base_addr':0x4000,'name':'new'}
    assert _merge_runtime_declarations([old],[new],[],_manual_execution_view_key)==[old,new]
    assert _merge_runtime_declarations([old,new],[],[old],_manual_execution_view_key)==[new]
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload,ExecutionViewMetadata
    import json
    payload=json.loads(json.dumps(target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=()))))
    payload.update(runtime_observation_views=[old],runtime_data_ranges=[{'runtime_data_range_id':'old_debugger_scope',
        'runtime_address':0x8000,'size':4,'element_count':1,'element_stride':4,'struct_name':'Unresolved',
        'name':'debugger_scope','observation_provenance':'Unresolved declared layout.'}])
    assert json.loads(json.dumps(target_metadata_json_payload(TargetMetadata.from_dict(payload))))==payload
    view={**old,'runtime_view_use':'pointer_target','runtime_view_provenance':'observed',
          'seed_origin':'manual_analysis','review_status':'seeded','citation':'Declared pointer-only contract.'}
    assert ExecutionViewMetadata.from_dict(view).runtime_view_use=='pointer_target'


def test_actual_indirect_call_still_refuses_view_reconciliation(tmp_path):
    path=tmp_path/'indirect.s';path.write_text(' SECTION code,code\n ORG $1000\n jsr (a0)\n rts\n dc.w 1,2\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c);revision=c.ready()['revision']
        for stem in ('execution_view','runtime_observation_view'):
            with pytest.raises(OperationRefusal,match='indirect control dependency'):
                mutate(c,'target.'+stem+'.add',{'execution_view_id':'unknown','source_start':4,'source_end':8,'base_addr':0x5000,'name':'unknown'})
            assert c.ready()['revision']==revision and source(c)==before


def test_control_identity_excludes_display_edits_and_pointer_only_scopes():
    from amiga_reversing.disasm.restoration_runtime_definitions import control_views
    row={'execution_view_id':'map','source_start':0,'source_end':4,'base_addr':0x3000,'name':'first'}
    assert control_views({'execution_views':[row]})==control_views({'execution_views':[{**row,'name':'renamed','comment':'New annotation.','execution_view_id':'same_mapping'}]})
    assert control_views({'execution_views':[{**row,'runtime_view_use':'pointer_target'}]})==[]
    assert control_views({'execution_views':[row]})!=control_views({'execution_views':[{**row,'base_addr':0x4000}]})


def test_runtime_command_cannot_silently_override_evidence_use_or_identity():
    from amiga_reversing.disasm.restoration_runtime_definitions import reduce
    for parameters in ({'runtime_view_use':'pointer_target'}, {'execution_view_id':17}, {'owner_action_id':'forged'}):
        with pytest.raises(ValueError,match='unsupported parameters|nonempty string identity'):
            reduce(ROOT,{},'target.execution_view.add',parameters,source=None,identity='current_definition:'+'a'*64,size=8)


def test_disk_runtime_commands_route_to_canonical_data_owner_and_not_overlay(tmp_path):
    import tempfile,shutil
    from tests.test_disk_set import fixture
    directory=Path(tempfile.mkdtemp(prefix='runtime_scope_',dir=ROOT/'targets'));directory.rmdir()
    try:
        _,directory,paths,_=fixture(tmp_path,project_root=ROOT,target_name=directory.name)
        f={'root':directory,'target':directory.name}
        with real_server() as origin:
            c=Session(origin,f);initial=c.call('state',migrate_current_definitions=True,media_paths=paths);actions=[]
            def change(command,parameters):
                row=c.call('inspect',member_id='palette',source_offset=0,row_kind='data')
                result=c.complete(c.call('interpret',member_id='palette',expected_revision=row['revision'],
                    command_id=command,context=row['target_context'],parameters=parameters,
                    evidence={'reason':'Canonical data-owner routing; raw fixture proves consumer semantics.',
                              'evidence_refs':[row['locator']['row_key']]}),member_id='palette')
                actions.append(result['action']);return result
            change('target.custom_struct.add',{'name':'ScopedPair','size':4,'fields':[{'name':'value','type':'LONG','offset':0,'size':4}]})
            change('target.runtime_data_range.add',{'runtime_data_range_id':'scope','runtime_address':0x3000,'size':4,
                'element_count':1,'element_stride':4,'struct_name':'ScopedPair','name':'scope',
                'observation_provenance':'Synthetic declaration, not observed RAM.'})
            change('target.runtime_observation_view.add',{'execution_view_id':'copy','source_start':0,'source_end':4,'base_addr':0x4000,'name':'copy'})
            state=c.ready()
            assert state['owners']['main']==initial['owners']['main'] and state['owners']['overlay']==initial['owners']['overlay']
            for family,id_key,identity in [('runtime_data_ranges','runtime_data_range_id','scope'),('runtime_observation_views','execution_view_id','copy')]:
                saved=c.call('query',member_id='palette',kind='definitions',path='policy/'+family)
                assert saved['canonical_owner']=='palette' and saved['items'][0][id_key]==identity
                for other in ('main','overlay','return_view'):
                    assert c.call('query',member_id=other,kind='definitions',path='policy/'+family)['items']==[]
                with fresh_server() as (fresh_origin,_):
                    assert Session(fresh_origin,f).call('query',member_id='palette',kind='definitions',path='policy/'+family)['items']==saved['items']
            palette=c.call('inspect',member_id='palette',source_offset=0,row_kind='data')
            main=c.call('inspect',member_id='main',source_offset=0)
            with pytest.raises(OperationRefusal,match='wrong_owner_or_stale_context'):
                c.call('interpret',member_id='main',expected_revision=main['revision'],command_id='target.runtime_data_range.remove',
                    context=palette['target_context'],parameters={'runtime_data_range_id':'scope','runtime_address':0x3000},
                    evidence={'reason':'Wrong owner must refuse.','evidence_refs':[main['locator']['row_key']]})
            assert c.ready()['revision']==state['revision']
            for action in reversed(actions):
                c.call('rollback',member_id='palette',expected_revision=c.ready()['revision'],action_id=action['action_id'])
            assert c.ready()['revision']==initial['revision']
    finally:shutil.rmtree(directory,ignore_errors=True)
