"""Adversarial primary definition claims and the shared native input boundary."""
import copy,json
import pytest
from amiga_reversing.tools import definition_resources as resources,definition_binding_program as bindings
from amiga_reversing.disasm import restoration_append as append,authored_subjects as subjects
from tests.restore_workflow.fixture import ROOT,real_server,fresh_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate,undo,source,OperationRefusal
from tests.test_restore_binding_program import full_oracle
from tests.test_restore_authored_mutation_contract import scene
from tests.test_restore_append_semantic_generation import edit
from tests.test_restore_caller_session import MemberSession


def test_native_policy_lowering_preserves_unknown_and_rejects_stale_subjects():
    policy=subjects.bind_policy({'custom_structs':[{'name':'Pair','size':4,'fields':[]}],
        'function_summaries':[{'inputs':[{'struct_name':'Pair'}],
            'effects':{'registers':{'state':'unknown'},'memory':{'state':'unknown'},'escapes':{'state':'unknown'}}}]},'owner',admission=True)
    before=copy.deepcopy(policy);native=subjects.native_policy(policy,'owner')
    assert policy==before and native['function_summaries'][0]['effects']==policy['function_summaries'][0]['effects']
    assert native['function_summaries'][0]['inputs']==[{'struct_name':'Pair'}]
    assert 'authored_subject' not in native['custom_structs'][0]
    for damage in ('identity','missing','owner','no_definitions','opaque_reference','opaque_subject'):
        bad=copy.deepcopy(policy)
        if damage=='identity':bad['function_summaries'][0]['inputs'][0]['authored_references']['struct_name']['id']='0'*32
        elif damage=='missing':bad['function_summaries'][0]['inputs'][0].pop('authored_references')
        elif damage=='owner':bad['custom_structs'][0]['authored_subject']['producer']['owner']='overlay'
        elif damage=='no_definitions':bad['custom_structs']=[]
        else:bad['function_summaries'][0]['effects']['memory'][subjects.REFERENCES if damage=='opaque_reference' else subjects.SUBJECT]={'unowned':True}
        with pytest.raises(ValueError):subjects.native_policy(bad,'owner')


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('count',[0,64])
def test_normal_physical_entry_roles_cold_inverse(tmp_path,disk,count,monkeypatch,record_property):
    with scene(tmp_path,disk,count,monkeypatch) as (c,route,base):
        actions=[]
        for offset,name in ((28,'physical_records'),(28,'physical_records_again'),(0,'source_entry_renamed')):
            saved=mutate(c,'label.rename',{'name':name},offset=offset,row_kind='label');actions.append(saved['action'])
            # A data-label owner is not an instruction selection. Inspect its
            # actual code consumer and read the current normal source export.
            view=c.call('inspect',source_offset=0,expected_revision=saved['revision'],include_outgoing_references=True)
            assert view['revision']==view['outgoing_references']['revision']==saved['revision']
            assert name in source(c)
            if offset==28:assert name in str(view)
            full_oracle(c.fixture,route)
        if count==0:
            proof=c.call('verify',expected_revision=saved['revision'],**({} if disk else {'binary_assets':True}))
            assert proof['exact'];record_property('contribution_frozen_bytes',json.dumps(proof))
        note=mutate(c,'comment.edit',{'text':'Independent retained contribution note.'},offset=12)
        with fresh_server() as (fresh,_):
            cold=MemberSession(fresh,c.fixture)
            for action in reversed(actions):undo(cold,action)
            assert 'Independent retained contribution note.' in str(cold.call('inspect',source_offset=12))
            undo(cold,note['action']);assert cold.ready()['revision']==base
        full_oracle(c.fixture,route)


@pytest.mark.parametrize('damage',['missing_namespace','wrong_namespace_target','missing_binding'])
def test_normal_contribution_cannot_omit_or_forge_definition(tmp_path,damage,monkeypatch):
    with scene(tmp_path,False,0,monkeypatch) as (c,route,base):
        original=bindings.require_definition_outputs
        def omitted(current,changes):
            changes=dict(changes)
            key=current.owner+bindings.SEP+'namespace'+bindings.SEP+'new_records'
            assert key in changes
            if damage=='missing_namespace':changes.pop(key)
            elif damage=='wrong_namespace_target':changes[key]={**changes[key],'target_subject':['source',0,0]}
            else:changes[bindings.bkey(current.owner,changes[key]['binding_subject'])]=None
            return original(current,changes)
        with monkeypatch.context() as local:
            local.setattr(bindings,'require_definition_outputs',omitted)
            with pytest.raises(OperationRefusal,match='defin|namespace'):
                mutate(c,'label.rename',{'name':'new_records'},offset=28,row_kind='label')
        assert c.ready()['revision']==base


@pytest.mark.parametrize('command,parameters',[
 ('target.custom_struct.add',{'name':'New','size':4,'fields':[]}),
 ('target.custom_struct.edit',{'name':'Pair','size':4,'fields':[{'name':'second','type':'WORD','offset':2,'size':2}]}),
 ('target.custom_struct.rename',{'previous_name':'Pair','name':'NewPair'}),
 ('target.custom_struct.remove',{'name':'Pair'}),
 ('target.custom_struct_field.add',{'struct_name':'Pair','name':'first','type':'WORD','offset':0,'size':2}),
 ('target.custom_struct_field.edit',{'struct_name':'Pair','name':'second','type':'WORD','offset':2,'size':2}),
 ('target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'renamed'}),
 ('target.custom_struct_field.remove',{'struct_name':'Pair','offset':2}),
])
def test_normal_catalog_subject_claim_refuses_stale_identity(tmp_path,command,parameters):
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        rows=c.call('query',kind='definitions',path='policy/custom_structs')['items']
        subject=copy.deepcopy(next(r for r in rows if r['name']=='Pair')['authored_subject']);subject['id']='0'*32
        with pytest.raises(OperationRefusal,match='stale authored subject'):
            edit(c,route,command,{**parameters,'authored_subject':subject})
        assert c.ready()['revision']==base


def test_reviewed_catalog_change_is_only_optional_subject_claim():
    import hashlib
    from amiga_reversing.disasm.manual_action_catalog import target_action_catalog
    from tests.restore_workflow.run import COVERAGE
    review=json.loads((ROOT/'docs/validation/restore-authored-subject-catalog-review-v1.json').read_text())
    current={r['action_id']:r for r in target_action_catalog()};mapping=json.loads(COVERAGE.read_text())
    digest=lambda value:hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    assert len(review['commands'])==8
    for entry in review['commands']:
        command=copy.deepcopy(current[entry['command']])
        assert digest(command)==entry['new_sha256']==mapping['commands'][entry['command']]['catalog_definition_sha256']
        assert command['parameter_schema']['properties'].pop('authored_subject')==entry['schema']
        assert digest(command)==entry['old_sha256']
        assert mapping['commands'][entry['command']]['cases']
