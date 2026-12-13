"""Resource audit prerequisites and shared native lifetime evidence."""
from unittest.mock import patch
import pytest
from tests.test_definition_call_inputs import call_routine
from tests.restore_workflow.fixture import real_server
from tests.test_restore_region_call_contracts import call_case
from tests.test_restore_caller_session import MemberSession


def test_sparse_fresh_document_does_not_invent_complete_policy_absence(call_routine):
    from amiga_reversing.tools import definition_physical_policy as physical
    # A validated full source document may omit optional policy families.
    # It is readable, but cannot claim the complete keyed physical frontier.
    assert physical.GROUP not in call_routine.manifest['groups']
    assert 'seeded_entities' not in call_routine.document()['policy']


@pytest.mark.parametrize('disk',[False,True])
def test_normal_resource_fixture_admission_keeps_owned_output_authority(tmp_path,disk):
    from amiga_reversing.tools import definition_region_storage as regions,definition_owned_program as primary
    from tests.test_restore_region_call_contracts import current
    with call_case(tmp_path,disk,0,0) as (fixture,_),real_server() as origin:
        client=MemberSession(origin,fixture)
        def removed(*a,**kw):raise AssertionError('admitted owned cells were sent through retired expression repartition')
        with patch.object(regions,'partition_expressions',removed):
            client.call('state',migrate_current_definitions=True,**({'media_paths':fixture['media_paths']} if disk else {}))
        accepted=current(client,disk)
        assert primary.present(accepted)
        assert not primary.LEGACY & set(accepted.manifest['groups'])
        from amiga_reversing.tools import definition_checkpoint as dc
        document=accepted.document()
        clean,artifact,_=dc.migrate(accepted.original,document['policy'],member=document['member'],
            source_revision='resource-admission-independent-source',load_address=document['context']['load_address'],
            entry_address=document['context']['entry_address'],capture_source_definitions=True)
        artifact.close()
        for field in ('source_globals','source_selections','source_presentation'):assert document[field]==clean[field],field


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('operation',['field','call_effect'])
def test_normal_native_resource_handoff(tmp_path,disk,operation,record_property):
    import contextlib,copy,json,time
    from tests.restore_workflow.persistent_session import fixture_case,field_batch
    from tests.restore_workflow.cases import OperationRefusal
    from tests.test_restore_region_call_contracts import current,replace_contract
    from tests.restore_workflow.scope import measured,set_phase
    from tests.test_accepted_call_boundary import active_effect_worker_allocations
    from tests.test_ordinary_keyed_frontier import totals
    from amiga_reversing.tools import definition_region_storage as region,definition_owned_program as primary
    fixture=(fixture_case(tmp_path,disk) if operation=='field' else call_case(tmp_path,disk,0,0))
    with fixture as (f,route_or_start),real_server() as origin:
        route=route_or_start if operation=='field' else {}
        if disk and route:f={**f,'media_paths':route['media_paths']}
        client=MemberSession(origin,f)
        client.call('state',migrate_current_definitions=True,**route,**({'media_paths':f['media_paths']} if disk and operation=='call_effect' else {}))
        base=client.ready()['revision'];outputs=[];mismatches=[];evaluate=region.evaluate;replace=primary.replace
        def captured(*args,**kw):
            value=evaluate(*args,**kw)
            outputs.append({**{k:v for k,v in value.native.items() if k not in ('instructions','canonical_programs','baseline_globals','candidate_globals','baseline_dependencies','candidate_dependencies')},
                'capture_work':[g['work'] for g in value.native.get('canonical_programs',[])],
                'unit_count':len(value.native['instructions'])})
            return value
        def preimage(owner,updates,before_expressions,after_expressions):
            for offset in updates:
                _,_,cell=primary.at(owner,offset)
                old=[r for r in before_expressions if r.get('source_offset',0)==offset]
                if cell[5]!=old:mismatches.append({'source_offset':offset,'stored':cell[5],'native_before':old})
            return replace(owner,updates,before_expressions,after_expressions)
        if operation=='call_effect':
            doc=current(client,disk).document();contract=copy.deepcopy(next(r for r in doc['policy']['function_summaries'] if r['entry_offset']==route_or_start+38))
            for effect in contract['effects']['registers']['locations']:
                if effect['location']['register']=='A0':effect['effect']='clobbered'
        row=client.call('inspect',source_offset=6,**route) if operation=='field' else None
        saved=None;refusal=None;began=time.perf_counter()
        with measured(read_sets=True,allocation_counts=True) as work,patch.object(region,'evaluate',captured),patch.object(primary,'replace',preimage):
            set_phase('native_resource')
            try:
                saved=(client.complete(client.call('interpret_batch',expected_revision=base,entries=field_batch(row,'resource',comment='Actual native lifetime audit.'),**route)) if operation=='field' else replace_contract(client,route_or_start,contract))
            except OperationRefusal as exc:refusal=str(exc)
        allocation=active_effect_worker_allocations(work)
        record_property('native_resource_handoff',json.dumps({'disk':disk,'operation':operation,'worker_allocator':allocation,
            'native_calls':outputs,'preimage_mismatches':mismatches,'refusal':refusal,'instrumented_elapsed':time.perf_counter()-began,
            'total_work':totals(work)},sort_keys=True))
        if saved:
            assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)['revision']==base
        else:assert client.ready()['revision']==base,'failed transaction lost the original HEAD'
        assert saved is not None,refusal
        if operation=='call_effect':
            assert allocation['native_allocation_calls'] <= 350, allocation
            assert allocation['native_allocation_requested_bytes'] <= 2768552, allocation
