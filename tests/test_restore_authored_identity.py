"""Approved authored identity contract on the actual opt-in normal session.

Internal rows are diagnostics of the existing producer handoff, not a second
identity authority. Missing authored identity remains a required product red.
"""
import copy
import json
import pytest
from tests.test_restore_append_region_frontier import case, Client, admit, read_current
from tests.restore_workflow.fixture import real_server, fresh_server
from tests.restore_workflow.cases import OperationRefusal
from amiga_reversing.tools import definition_resources as resources


def type_rows(fixture):
    with resources.operation():
        return copy.deepcopy(read_current(fixture).value('policy/custom_structs'))


def change(client, start, command, parameters, *, expected=None):
    row=client.call('inspect',source_offset=start+44)
    return client.complete(client.call('interpret',expected_revision=expected or row['revision'],
        command_id=command,context={'kind':'target'},parameters=parameters,
        evidence={'reason':'Approved authored subject lifecycle on disposable public fixture.',
                  'evidence_refs':[row['locator']['row_key']]}))


def subject(row):
    # Fail closed; a name hash, native ordinal, action or revision is not an ID.
    value=row.get('authored_subject')
    return value if isinstance(value,dict) and value.get('producer') and value.get('id') else None


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('rival',['occupied_name','unrelated_note'])
def test_normal_authored_type_identity_collision_and_inverse(tmp_path,disk,rival,record_property):
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        first=Client(origin,fixture);second=Client(origin,fixture);base=admit(first)
        original=next(r for r in type_rows(fixture) if r['name']=='Pair')
        second.call('inspect',source_offset=start+44,expected_revision=base)
        renamed=change(first,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        assert 'RenamedPair_second' in str(first.call('inspect',source_offset=start+44,
            expected_revision=renamed['revision'],include_outgoing_references=True))
        try:
            change(second,start,'target.custom_struct_field.rename',
                {'struct_name':'Pair','offset':2,'name':'stale_wrong_subject'},expected=base)
        except OperationRefusal:pass
        else:pytest.fail('stale pre-rename edit accepted against a different current namespace')
        assert first.call('state')['revision']==renamed['revision']
        renamed_type=next(r for r in type_rows(fixture) if r['name']=='RenamedPair')
        if rival=='occupied_name':
            # Identical visible layout must still create a different subject.
            new_type={k:copy.deepcopy(original[k]) for k in ('name','size','fields')}
            new_type['fields']=[{k:f[k] for k in ('name','type','size','offset')} for f in new_type['fields']]
            other=change(second,start,'target.custom_struct.add',new_type)
            try:
                change(second,start,'target.custom_struct_field.rename',
                    {'struct_name':'Pair','offset':2,'name':'stale_recreated_alias'},expected=base)
            except OperationRefusal:pass
            else:pytest.fail('stale edit aliased the recreated same-name subject')
            assert first.call('state')['revision']==other['revision']
        else:
            row=second.call('inspect',source_offset=24)
            other=second.call('interpret',expected_revision=row['revision'],command_id='comment.edit',
                context=row['commands']['context'],parameters={'text':'Independent identity lifecycle note.'},
                evidence={'reason':'Unrelated authored annotation.', 'evidence_refs':[row['locator']['row_key']]})
            other=second.complete(other)
        before_undo=first.call('state')['revision'];before_types=type_rows(fixture)
        occupied_error=None
        with fresh_server() as (fresh,work):
            reopened=Client(fresh,fixture)
            view=reopened.call('inspect',source_offset=start+44,expected_revision=before_undo,
                include_outgoing_references=True)
            assert 'RenamedPair_second' in str(view)
            assert type_rows(fixture)==before_types
            if rival=='occupied_name':
                try:reopened.call('rollback',expected_revision=before_undo,action_id=renamed['action']['action_id'])
                except OperationRefusal as error:occupied_error=str(error)
                else:pytest.fail('inverse overwrote an occupied original name')
                assert reopened.call('state')['revision']==before_undo
                assert type_rows(fixture)==before_types
                assert {'Pair','RenamedPair'}<={r['name'] for r in before_types}
            else:
                restored=reopened.call('rollback',expected_revision=before_undo,action_id=renamed['action']['action_id'])
                assert 'Pair_second' in str(reopened.call('inspect',source_offset=start+44,
                    expected_revision=restored['revision'],include_outgoing_references=True))
                assert 'Independent identity lifecycle note.' in str(reopened.call('inspect',source_offset=24))
        assert not any(work.values()),'cold reopen replayed or rediscovered state'
        with fresh_server() as (fresh,work):
            reopened=Client(fresh,fixture)
            reopened.call('state')
            after_types=type_rows(fixture)
            if rival=='occupied_name':
                assert reopened.call('state')['revision']==before_undo and after_types==before_types
                # Remove the new subject, then restore the old one exactly.
                try:removed=reopened.call('rollback',expected_revision=before_undo,action_id=other['action']['action_id'])
                except OperationRefusal as error:
                    record_property('authored_identity_first_blocker',json.dumps({'disk':disk,'stage':'inverse new same-name subject',
                        'error':str(error),'occupied_inverse_refusal':occupied_error,
                        'head_unchanged':reopened.call('state')['revision']==before_undo,
                        'original':original,'renamed':renamed_type,'cold_types':before_types,
                        'unexecuted':['restore original subject after freeing name','authored subject/reference identity qualification']}))
                    pytest.fail('AUTHORED_IDENTITY_INVERSE: '+str(error))
                assert removed['revision']==renamed['revision']
                restored=reopened.call('rollback',expected_revision=removed['revision'],action_id=renamed['action']['action_id'])
                assert restored['revision']==base
            else:
                final=reopened.call('rollback',expected_revision=reopened.call('state')['revision'],action_id=other['action']['action_id'])
                assert final['revision']==base
        assert not any(work.values())
        details={'disk':disk,'rival':rival,'original':original,'renamed':renamed_type,
            'cold_types':before_types,'after_inverse_types':after_types,'occupied_refusal':occupied_error,
            'exact_final_revision':base,'identity_source':'existing accepted policy rows; no manufactured subject'}
        record_property('approved_identity_lifecycle',json.dumps(details))
        original_id=subject(original);renamed_id=subject(renamed_type)
        assert original_id is not None and renamed_id is not None,(
            'AUTHORED_IDENTITY: full admission and selected producer lack producer-qualified subject',details)
        assert renamed_id==original_id
        if rival=='occupied_name':
            assert 'Pair' in occupied_error and any(word in occupied_error.lower() for word in ('occupied','collision','namespace')),occupied_error
            recreated=next(r for r in before_types if r['name']=='Pair')
            assert subject(recreated) is not None and subject(recreated)!=original_id
        else:
            restored_type=next(r for r in after_types if r['name']=='Pair')
            assert subject(restored_type)==original_id
