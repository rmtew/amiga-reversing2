"""The normal region producer owns physical and nominal source together."""
import copy
from unittest.mock import patch
import pytest
from tests.test_definition_call_inputs import call_routine
from tests.test_restore_region_call_contracts import call_case,current,replace_contract
from tests.test_restore_caller_session import MemberSession
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.cases import OperationRefusal


@pytest.mark.parametrize('disk',[False,True])
def test_real_physical_expression_is_a_native_before_input_and_output(tmp_path,disk):
    from amiga_reversing.tools import definition_region_storage as regions
    with call_case(tmp_path,disk) as (f,start),real_server() as origin:
        client=MemberSession(origin,f);base=client.call('state',migrate_current_definitions=True,**({'media_paths':f['media_paths']} if disk else {}))['revision']
        doc=current(client,disk).document();preserved=copy.deepcopy(next(r for r in doc['policy']['function_summaries'] if r['entry_offset']==start+38));contract=copy.deepcopy(preserved)
        for effect in contract['effects']['registers']['locations']:
            if effect['location']['register']=='A0':effect['effect']='clobbered'
        seen=[];evaluate=regions.evaluate
        def observe(*a,**kw):
            result=evaluate(*a,**kw)
            if result.region['start']<=58<result.region['end']:
                before=result.native['baseline_globals']['expressions'];after=result.native['candidate_globals']['expressions']
                assert [r for r in before if r.get('source_offset')==58]==[r for r in doc['source_globals']['expressions'] if r.get('source_offset')==58]
                assert [r for r in after if r.get('source_offset')==58]==[r for r in before if r.get('source_offset')==58]
                seen.append(True)
            return result
        with patch.object(regions,'evaluate',observe):saved=replace_contract(client,start,contract)
        assert seen,{k:v for k,v in saved['job'].items() if 'refusal' in k or k=='scope'}
        from tests.restore_workflow.cases import clean_reopen_agreement
        from tests.test_restore_region_disk import clean_disk
        for offset in (start+26,start+44):assert 'Pair_second(a2)' not in str(client.call('inspect',source_offset=offset))
        if disk:clean_disk(client)
        else:clean_reopen_agreement(client,dependency_kinds=(9,10,11,12,13,15))
        rejoined=replace_contract(client,start,preserved)
        for offset in (start+26,start+44):assert 'Pair_second(a2)' in str(client.call('inspect',source_offset=offset))
        assert 'abs_0_00001060' in str(client.call('inspect',source_offset=58))
        # Two actual semantic saves, then exact coupled inverse and reopen.
        assert client.call('rollback',expected_revision=rejoined['revision'],action_id=rejoined['actions'][0]['action_id'])['revision']==saved['revision']
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base


@pytest.mark.parametrize('disk',[False,True])
def test_omitted_physical_import_cannot_publish_partial_owned_cell(tmp_path,disk):
    import ctypes as C
    from amiga_reversing.tools import definition_owned_program as primary,source_definition_records as records
    with call_case(tmp_path,disk) as (f,start),real_server() as origin:
        c=MemberSession(origin,f);base=c.call('state',migrate_current_definitions=True,**({'media_paths':f['media_paths']} if disk else {}))['revision']
        contract=copy.deepcopy(next(r for r in current(c,disk).value('policy/function_summaries') if r['entry_offset']==start+38))
        for effect in contract['effects']['registers']['locations']:
            if effect['location']['register']=='A0':effect['effect']='clobbered'
        binding=primary.SelectedSourceInputs.globals;omitted=[]
        def omit(inputs,units):
            value,keep=binding(inputs,units)
            if not inputs.canonical and any(u['source_offset']==58 for u in units):
                value=records.Globals.from_buffer_copy(value);value.expressions=C.POINTER(records.Expression)();value.expression_count=0;omitted.append(True)
            return value,keep
        with patch.object(primary.SelectedSourceInputs,'globals',omit),pytest.raises(OperationRefusal,match='owned expression preimage differs'):
            replace_contract(c,start,contract)
        assert omitted and c.ready()['revision']==base


@pytest.mark.parametrize('disk',[False,True])
def test_retained_entry_uses_primary_cells_and_exact_inverse(tmp_path,call_routine,disk):
    from tests.test_accepted_call_boundary import normal_active_call,normal_owner
    from amiga_reversing.tools import definition_record_view as old
    from amiga_reversing.tools import definition_expression_ownership as ownership,definition_routine_inputs as routines
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,saved):
        base=saved.commit_profile['base_revision'];view=saved.value(routines.GROUP)[0]
        assert view['call_context']['subject_model']=='portable-accepted-call-claims-v1'
        with patch.object(old,'_pages',side_effect=AssertionError('retired source-page lookup')):
            restored=saved.reset_routine_source_inputs(start=18,expected_revision=saved.revision)
        assert restored.revision==base
        assert routines.GROUP not in restored.manifest['groups'] and ownership.GROUP not in restored.manifest['groups']


@pytest.mark.parametrize('disk',[False,True])
def test_retained_primary_context_refuses_omitted_or_wrong_owner_claim(tmp_path,call_routine,disk):
    from tests.test_accepted_call_boundary import normal_active_call
    from amiga_reversing.tools import definition_routine_inputs as routines
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (_,_,saved):
        document=saved.document();routines.validate_call_contexts(document)
        for kind in ('owner','missing_producer','model','dependency'):
            changed=copy.deepcopy(document)
            if kind=='owner':changed['member']='same_address_wrong_owner'
            elif kind=='missing_producer':changed['source_selections']=[u for u in changed['source_selections'] if u['source_offset']!=0]
            elif kind=='model':changed[routines.GROUP][0]['call_context']['subject_model']='unproved-model'
            else:changed['policy']['custom_structs'][0]['name']='ChangedDependency'
            with pytest.raises(ValueError,match='stale or incompatible call'):routines.validate_call_contexts(changed)


@pytest.mark.parametrize('disk',[False,True])
def test_epoch_replacement_requires_present_and_absent_entry_coverage(tmp_path,disk):
    from amiga_reversing.tools import definition_region_storage as regions
    with call_case(tmp_path,disk) as (f,start),real_server() as origin:
        c=MemberSession(origin,f);c.call('state',migrate_current_definitions=True,**({'media_paths':f['media_paths']} if disk else {}))
        owner=current(c,disk);name=regions.scopes.ROUTINES+f'{start:08x}'
        record=owner._borrow_value(name);definition=record['region_storage']['region']
        assert regions.entry_epoch_covered(definition,owner)
        assert 'source_scope_epoch' not in regions.owned_record_claim(owner,name)['dependencies']
        for omitted in ('reads_only','reads_and_selector'):
            changed=copy.deepcopy(definition);inputs=changed['policy_inputs'];family='entry_register_seeds'
            prefix=inputs['selectors'][family]['prefixes'][0]
            del inputs['reads']['families'][family]['prefixes'][prefix]
            if omitted=='reads_and_selector':inputs['selectors'][family]['prefixes'].remove(prefix)
            assert not regions.entry_epoch_covered(changed,owner)
            malformed={**record,'region_storage':{**record['region_storage'],'region':changed}}
            borrow=type(owner)._borrow_value
            def value(self,key,*args,**kwargs):
                return malformed if key==name else borrow(self,key,*args,**kwargs)
            with patch.object(type(owner),'_borrow_value',value):
                assert regions.owned_record_claim(owner,name)==malformed


def test_initial_native_capture_refuses_invalid_canonical_owner_binding(tmp_path):
    from amiga_reversing.tools import definition_checkpoint as dc
    for binding in ({'owner':'overlay','input_revision':'0'*64},
                    {'owner':'main','input_revision':'wrong'},
                    {'owner':'main','input_revision':'0'*64,'unproved':True}):
        with pytest.raises(ValueError,match='invalid canonical disk owner capture binding'):
            dc.migrate(tmp_path/'not-read',{},member='main',source_revision=None,
                       load_address=0x1000,disk_owner_binding=binding)
