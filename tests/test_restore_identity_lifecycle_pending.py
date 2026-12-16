"""Retained observable lifecycle control; approved identity is tested separately."""
import json
import pytest
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.fixture import real_server,fresh_server
from tests.restore_workflow.run import Session


def types(c):return c.call('query',kind='definitions',path='policy/custom_structs')['items']
def named(c,name):return next((v for v in types(c) if v['name']==name),None)
def visible(value):
    return {'name':value['name'],'size':value['size'],
        'fields':[{k:field[k] for k in ('name','type','size','offset')} for field in value['fields']]}
def edit(c,command,parameters):
    row=c.call('inspect',source_offset=6)
    return c.complete(c.call('interpret',expected_revision=row['revision'],command_id=command,
        context=row.get('target_context',{'kind':'target'}),parameters=parameters,
        evidence={'reason':'Public unused declaration lifecycle; authored identity is a separate required gate.',
                  'evidence_refs':[row['locator']['row_key']]}))


@pytest.mark.parametrize('path',['rename_return','delete_recreate'])
def test_normal_rename_and_real_delete_recreate_are_distinct_pending_identity(tmp_path,path,record_property):
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True)['revision']
        original=named(c,'Other');assert original is not None
        original_visible=visible(original)
        if path=='rename_return':
            first=edit(c,'target.custom_struct.rename',{'previous_name':'Other','name':'RenamedOther'})
        else:first=edit(c,'target.custom_struct.remove',{'name':'Other'})
        with fresh_server() as (fresh,work):
            reopened=Session(fresh,fixture)
            assert reopened.call('state')['revision']==first['revision']
            assert named(reopened,'Other') is None
            assert (named(reopened,'RenamedOther') is not None)==(path=='rename_return')
            if path=='rename_return':
                second=edit(reopened,'target.custom_struct.rename',{'previous_name':'RenamedOther','name':'Other'})
            else:second=edit(reopened,'target.custom_struct.add',original_visible)
        second_commands=[r['dispatched_commands'] for r in reopened.requests if r['operation']=='interpret']
        assert not any(work.values()),'restart replayed or rediscovered state'
        with fresh_server() as (fresh,work):
            reopened=Session(fresh,fixture)
            observed=named(reopened,'Other');assert visible(observed)==original_visible
            assert named(reopened,'RenamedOther') is None
            assert 'Pair_second' in str(reopened.call('inspect',source_offset=6,expected_revision=second['revision']))
            undo_second=reopened.call('rollback',expected_revision=second['revision'],action_id=second['action']['action_id'])
            assert undo_second['revision']==first['revision']
            assert named(reopened,'Other') is None
        assert not any(work.values())
        with fresh_server() as (fresh,work):
            reopened=Session(fresh,fixture)
            assert reopened.call('state')['revision']==first['revision']
            restored=reopened.call('rollback',expected_revision=first['revision'],action_id=first['action']['action_id'])
            assert restored['revision']==base and visible(named(reopened,'Other'))==original_visible
        assert not any(work.values())
        with fresh_server() as (fresh,work):
            reopened=Session(fresh,fixture)
            assert reopened.call('state')['revision']==base and visible(named(reopened,'Other'))==original_visible
        assert not any(work.values())
        commands=[r['dispatched_commands'] for r in c.requests if r['operation']=='interpret']
        record_property('pending_identity_lifecycle',json.dumps({'path':path,
            'identity_expectation':'retained visible lifecycle only; approved subject rule tested in test_restore_authored_identity',
            'initial':original,'recreated_or_returned':observed,'base_revision':base,
            'final_visible_revision':second['revision'],'exact_inverse_revision':restored['revision'],
            'first_command':commands,'second_command':second_commands,'first_action':first['action']['action_id'],'second_action':second['action']['action_id'],
            'restart_without_replay':True}))


def test_append_identity_lifecycle_requires_public_definition_read(tmp_path,record_property):
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        fixture={**fixture,'storage_backend':'append-first'}
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True)['revision']
        try:actual=types(c)
        except OperationRefusal as error:
            record_property('append_identity_read_blocker',json.dumps({'stage':'normal definitions query',
                'error':str(error),'head_unchanged':c.call('state')['revision']==base,
                'unexecuted':['rename-return versus delete-recreate lifecycle','approved authored identity qualification blocked at reader']}))
            pytest.fail('REQUIRED_APPEND_IDENTITY_READ: '+str(error))
        assert any(v['name']=='Other' for v in actual)
