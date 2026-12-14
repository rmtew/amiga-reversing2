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


@pytest.mark.parametrize('disk',[False,True])
def test_delete_recreate_rejects_stale_subject_at_current_revision(tmp_path,disk,record_property):
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        original=next(r for r in type_rows(fixture) if r['name']=='Other')
        original_id=subject(original);assert original_id
        removed=change(client,start,'target.custom_struct.remove',{'name':'Other','authored_subject':original_id})
        assert all(r['name']!='Other' for r in type_rows(fixture))
        with fresh_server() as (fresh,work):
            reopened=Client(fresh,fixture)
            visible={k:copy.deepcopy(original[k]) for k in ('name','size','fields')}
            visible['fields']=[{k:f[k] for k in ('name','type','size','offset')} for f in visible['fields']]
            recreated=change(reopened,start,'target.custom_struct.add',visible)
            now=next(r for r in type_rows(fixture) if r['name']=='Other')
            assert subject(now) and subject(now)!=original_id
            field=now['fields'][0];head=recreated['revision']
            with pytest.raises(OperationRefusal,match='stale authored subject'):
                change(reopened,start,'target.custom_struct_field.rename',{'struct_name':'Other',
                    'offset':field['offset'],'name':'must_not_bind_recreated','authored_subject':original_id},expected=head)
            assert reopened.call('state')['revision']==head and next(r for r in type_rows(fixture) if r['name']=='Other')==now
            assert reopened.call('rollback',expected_revision=head,action_id=recreated['action']['action_id'])['revision']==removed['revision']
            restored=reopened.call('rollback',expected_revision=removed['revision'],action_id=removed['action']['action_id'])
            assert restored['revision']==base and subject(next(r for r in type_rows(fixture) if r['name']=='Other'))==original_id
        assert not any(work.values())
        record_property('subject_targeted_recreate',{'disk':disk,'old_subject':original_id,
            'new_subject':subject(now),'stale_current_revision_edit_refused':True,'exact_inverse':True})


def test_native_nominal_lowering_cannot_alias_recreated_name():
    from amiga_reversing.disasm.authored_subjects import create
    from amiga_reversing.tools.definition_owned_program import canonical_observation_types,native_observation_types
    from amiga_reversing.tools.definition_append_current import canonical_declaration,native_declaration
    old=create('owner');new=create('owner')
    before=[{'name':'Pair','authored_subject':old}]
    observation=canonical_observation_types([{'resolved_type':32768}],before,'owner')
    declaration=canonical_declaration({'kind':3,'nominal_type_plus_one':1,'nominal_field_plus_one':0},before)
    renamed=[{'name':'RenamedPair','authored_subject':old},{'name':'Pair','authored_subject':new}]
    assert native_observation_types(observation,renamed,'owner')[0]['resolved_type']==32768
    with pytest.raises(ValueError,match='spelling differs'):native_declaration(declaration,renamed)
    # A declaration must be produced again with its actual current spelling;
    # rebinding an old name or refreshing an old observation is forbidden.
    for lowering,value in ((native_observation_types,observation),(native_declaration,declaration)):
        with pytest.raises(ValueError,match='absent or ambiguous'):
            if lowering is native_observation_types:lowering(value,[{'name':'Pair','authored_subject':new}],'owner')
            else:lowering(value,[{'name':'Pair','authored_subject':new}])


def nominal_subjects(fixture,offset):
    from amiga_reversing.tools import definition_owned_program as owned
    with resources.operation():
        current=read_current(fixture)
        return [r['resolved_nominal']['subject'] for cell in current.value(owned.PROOFS)
            for r in cell[3] if r.get('consumer')==offset and r.get('resolved_nominal')]


@pytest.mark.parametrize('disk',[False,True])
def test_normal_reused_name_has_distinct_live_reference_subject(tmp_path,disk,record_property):
    from tests.test_restore_append_region_frontier import oracle
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        first=Client(origin,fixture);second=Client(origin,fixture);base=admit(first)
        old=next(r for r in type_rows(fixture) if r['name']=='Pair');old_id=subject(old)
        renamed=change(first,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair','authored_subject':old_id})
        visible={k:copy.deepcopy(old[k]) for k in ('name','size','fields')}
        visible['fields']=[{k:f[k] for k in ('name','type','size','offset')} for f in visible['fields']]
        created=change(second,start,'target.custom_struct.add',visible)
        new=next(r for r in type_rows(fixture) if r['name']=='Pair');new_id=subject(new)
        assert old_id!=new_id
        linked=change(second,start,'target.code.register_seed.add',
            {'hunk':0,'addr':start+50,'register':'A4','struct_name':'Pair'})
        changed=change(second,start,'target.custom_struct_field.rename',
            {'struct_name':'Pair','offset':2,'name':'new_second','authored_subject':new_id})
        with fresh_server() as (fresh,work):
            cold=Client(fresh,fixture)
            for offset,text,identity in ((start+44,'RenamedPair_second',old_id),(start+50,'Pair_new_second',new_id)):
                current=cold.call('inspect',source_offset=offset,expected_revision=changed['revision'],include_outgoing_references=True)
                assert text in str(current['instructions']) and text in str(current['outgoing_references'])
                assert identity in nominal_subjects(fixture,offset)
            types=type_rows(fixture)
            assert subject(next(r for r in types if r['name']=='Pair'))==new_id
            assert subject(next(r for r in types if r['name']=='RenamedPair'))==old_id
            oracle(fixture)  # independent complete native semantic generation
            for action in (changed,linked,created,renamed):
                cold.call('rollback',expected_revision=cold.call('state')['revision'],action_id=action['action']['action_id'])
            assert cold.call('state')['revision']==base
        assert not any(work.values())
        record_property('live_reference_identity',{'disk':disk,'original_subject':old_id,'new_subject':new_id,
            'current_source_and_outgoing_references':True,'canonical_observations_bound_to_distinct_subjects':True,
            'complete_native_oracle':True,'exact_inverse_revision':base})


@pytest.mark.parametrize('scope',['selected','complete'])
def test_normal_publisher_refuses_dropped_authored_subject(tmp_path,monkeypatch,scope):
    from amiga_reversing.tools import definition_policy_records as records
    from amiga_reversing.tools.definition_mutation_batch import MutationBatch
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        if scope=='selected':
            prepare=records.prepare_replace;seen=[]
            def missing(current,family,after,before,*args,**kwargs):
                if family=='custom_structs':
                    after=copy.deepcopy(after)
                    for row in after:row.pop('authored_subject',None)
                    seen.append(True)
                return prepare(current,family,after,before,*args,**kwargs)
            monkeypatch.setattr(records,'prepare_replace',missing)
            with pytest.raises(OperationRefusal,match='authored type subject'):
                change(client,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
            assert seen
        else:
            # Exercise the actual full-generation handoff, not a serialized
            # look-alike or a native result without its owned body.
            with resources.operation():
                current=read_current(fixture);document=current.document()
                from amiga_reversing.tools import definition_owned_program as owned
                bodies=owned.owned_body_proof(document)
                assert MutationBatch.complete_generation(current,document,bodies).generation is not None
                for row in document['policy']['custom_structs']:row.pop('authored_subject')
                # The real native body can be valid while the typed authored
                # input contract is incomplete. Reject at that latter boundary.
                bodies=owned.owned_body_proof(document)
                with pytest.raises(ValueError,match='authored type subject'):
                    MutationBatch.complete_generation(current,document,bodies)
        assert client.call('state')['revision']==base


def test_exact_inverse_restores_stale_preimage_evidence_without_refresh(tmp_path):
    from amiga_reversing.tools import definition_type_scopes as scopes
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        old=next(r for r in type_rows(fixture) if r['name']=='Pair')
        renamed=change(client,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        with resources.operation():
            current=read_current(fixture)
            preimage=copy.deepcopy(current.value(scopes.PREFIX+'Other'))
            assert not scopes.current_dependencies(preimage,current),'fixture needs already stale preimage evidence'
        visible={k:copy.deepcopy(old[k]) for k in ('name','size','fields')}
        visible['fields']=[{k:f[k] for k in ('name','type','size','offset')} for f in visible['fields']]
        created=change(client,start,'target.custom_struct.add',visible)
        assert client.call('rollback',expected_revision=created['revision'],action_id=created['action']['action_id'])['revision']==renamed['revision']
        with resources.operation():
            current=read_current(fixture);restored=current.value(scopes.PREFIX+'Other')
            assert restored==preimage
            assert not scopes.current_dependencies(restored,current),'inverse falsely refreshed old evidence'
