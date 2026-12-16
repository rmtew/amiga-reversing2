"""One operation-owned regional workspace; normal explicit custody cohorts."""
import copy
import time
import pytest
from tests.test_definition_call_inputs import call_routine
from tests.test_accepted_call_boundary import (normal_active_call,normal_edit,
    replace_call_effect,instruction_text,clean_context_agreement)
from tests.restore_workflow.scope import measured,set_phase
from tests.restore_workflow.cases import undo
from tests.restore_workflow.fixture import fresh_server
from tests.test_restore_caller_session import MemberSession


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('code',[0,64])
def test_active_save_reuses_only_operation_owned_node_storage(tmp_path,call_routine,disk,code,record_property):
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,code) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'workspace_value'})
        before=client.ready()['revision']
        selector={'input_authority':'sealed_media_tool_v1'} if disk else {'tool_authority':'sealed_native_v1'}
        from tests.restore_workflow.run import Session
        authority_client=Session(client.origin,f) if disk else client
        admitted=authority_client.call('state',expected_revision=before,**selector)
        base=admitted['revision'];package=client.call('export',binary_assets=True)['package']
        contract=copy.deepcopy(f['call_contract']);contract['results']=[]
        for row in contract['effects']['registers']['locations']:
            if row['location']['register']=='A2':row['effect']='clobbered'
        set_phase('region_workspace');start=time.perf_counter();cpu=time.process_time()
        import resource
        high_water_before=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        with measured(read_sets=True,allocation_counts=True) as observed:
            result=replace_call_effect(client,f,disk,contract)
            durable=time.perf_counter()-start;cpu_durable=time.process_time()-cpu
            assert 'Cell_workspace_value' not in instruction_text(client,12)
            assert 'Cell_workspace_value' in instruction_text(client,18)
            usable=time.perf_counter()-start
        work=result['job']['reconciliation']['ordinary_work'];native=work['native_work']
        record_property('region_workspace',{'disk':disk,'unrelated_routines':code,'durable_seconds':durable,
            'usable_seconds':usable,'server_process_cpu_through_durable':cpu_durable,
            'server_process_high_water_before_kib':high_water_before,
            'server_process_high_water_after_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            'high_water_scope':'Whole test/server process including fixture setup and earlier cohorts, not isolated native peak.',
            'native_work':native,
            'ordinary_work':work,'measured_work':observed})
        # Correctness is established before the resource gate; an empty result
        # or reduced scope cannot qualify as reusable working storage.
        clean_context_agreement(f,disk)
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert 'Cell_workspace_value' not in instruction_text(reopened,12)
            undo(reopened,result['action'])
            assert reopened.ready()['revision']==base
            assert reopened.call('export',binary_assets=True)['package']==package
        # Reuse the same admitted workspace, without the heavy observer. Stop
        # only when both independently requested current views are usable.
        from unittest.mock import patch
        warm=[]
        for _ in range(3):
            foreground=[];complete=client.complete
            began=time.perf_counter();cpu=time.process_time()
            def completed(value):
                foreground.append(time.perf_counter()-began)
                return complete(value)
            with patch.object(client,'complete',completed):
                changed=replace_call_effect(client,f,disk,contract)
            saved=time.perf_counter()-began
            assert 'Cell_workspace_value' not in instruction_text(client,12)
            assert 'Cell_workspace_value' in instruction_text(client,18)
            warm.append({'foreground_seconds':foreground[0],'durable_seconds':saved,
                'usable_seconds':time.perf_counter()-began,'server_process_cpu_seconds':time.process_time()-cpu})
            undo(client,changed['action']);assert client.ready()['revision']==base
        record_property('region_workspace_unobserved',{'disk':disk,'unrelated_routines':code,'samples':warm})
        assert native and work['affected_region_nodes']>0
        assert work['native_allocation_requested_bytes'] < 3955183, 'same 8-node operation still allocates the paired dense baseline'
        for row in native:
            assert row['phase_solves']==2, 'retained source is not proof that the old solve can be skipped'
            assert row['node_workspace_allocations']==1, 'two epochs allocate the same node capacity twice'
            assert row['node_workspace_owned_bytes']==row['nodes']*77520
            assert row['graph_retained_owned_bytes']>=row['node_workspace_owned_bytes']
            assert row['graph_peak_capacity_bytes']>=row['node_workspace_owned_bytes']
            assert row['typed_state_clear_calls']>0
            assert 0<row['typed_state_clear_bytes']<row['typed_state_clear_capacity_bytes']
            assert row['node_initialized_bytes']<row['node_state_capacity_bytes']*2
        assert work['unrelated_region_nodes']==0
        assert work['source_rows_read']==[0,4,8,12,16,18,22,26,28]  # eight owned sites plus one authenticated call target
