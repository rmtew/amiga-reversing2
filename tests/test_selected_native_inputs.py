"""One selected native input/read set on the real normal Restore route."""
import copy
import threading
import time
from unittest.mock import patch
import pytest
from tests.test_definition_call_inputs import call_routine
from tests.test_accepted_call_boundary import (normal_active_call,normal_edit,
    replace_call_effect,instruction_text,clean_context_agreement)
from tests.restore_workflow.scope import measured,set_phase
from tests.restore_workflow.cases import undo
from tests.restore_workflow.fixture import fresh_server
from tests.test_restore_caller_session import MemberSession
from amiga_reversing.tools import source_symbol_program as symbols,definition_resources as resources

@pytest.mark.parametrize('disk',[False,True])
def test_selected_native_inputs_total_metadata_at_fixed_touch(tmp_path,call_routine,disk,record_property):
    return selected_inputs_contract(tmp_path,call_routine,disk,record_property)


def selected_inputs_contract(tmp_path,call_routine,disk,record_property,*,primary=False):
    samples=[]
    for code in (0,64):
        (tmp_path/str(code)).mkdir()
        with normal_active_call(tmp_path/str(code),call_routine.document()['policy'],disk,code) as (client,f,_):
            normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
            admission=None
            if primary:
                from tests.test_accepted_call_boundary import normal_owner
                from amiga_reversing.tools import definition_region_storage as regions
                owner=normal_owner(f,disk);at=time.perf_counter()
                with measured(read_sets=True) as admitted_work:
                    admitted=regions.migrate_contributions(owner,[0,18],expected_revision=owner.revision)
                admission={'seconds':time.perf_counter()-at,'units':admitted.contribution_admission,
                    'work':{phase:{k:v for k,v in values.items() if isinstance(v,(int,float,bool))} for phase,values in admitted_work.items()}}
            base=client.ready()['revision'];contract=copy.deepcopy(f['call_contract']);contract['results']=[]
            for row in contract['effects']['registers']['locations']:
                if row['location']['register']=='A2':row['effect']='clobbered'
            resources.POOL.clear() # Real cold object/page ownership, not warm-only credit.
            row_adapters=[];selected=symbols.selected
            def observed(*a,**kw):
                if threading.current_thread().name.startswith('restore-propagation'):row_adapters.append((a[1],a[2]))
                return selected(*a,**kw)
            set_phase('selected_inputs');began=time.perf_counter()
            with measured(read_sets=True,allocation_counts=True) as work,patch.object(symbols,'selected',observed):
                changed=replace_call_effect(client,f,disk,contract)
                durable=time.perf_counter()-began
                assert 'Cell_admitted_value' not in instruction_text(client,12)
                assert 'Cell_admitted_value' in instruction_text(client,18)
                usable=time.perf_counter()-began
            if changed['job']['scope']!='owned_region_storage_outputs':
                record_property('primary_adoption_failure',{'disk':disk,'code':code,'primary':primary,'job':changed['job']})
            assert changed['job']['scope']=='owned_region_storage_outputs'
            if primary and disk and code==64 and __import__('os').environ.get('RESTORE_REGION_FROZEN')=='1':
                import hashlib
                from pathlib import Path
                frozen=client.ready()['revision'];at=time.perf_counter()
                proof=client.call('verify',expected_revision=frozen)
                assert proof['exact'] and proof['coverage']['complete'] and proof['subject_revision']==frozen
                assert {k:v['sha256'] for k,v in proof['media'].items()}=={k:hashlib.sha256(Path(p).read_bytes()).hexdigest() for k,p in f['media_paths'].items()}
                owners={k:v for k,v in proof['members'].items() if v['kind']=='independent_assembly'}
                assert set(owners)=={'main','overlay','palette'}
                assert all(v['native_exact'] and v['vasm_exact'] for v in owners.values())
                record_property('primary_region_frozen',{'seconds':time.perf_counter()-at,'owners':sorted(owners),'all_media_bytes_exact':True})
            clean_context_agreement(f,disk)
            with fresh_server() as (origin,_):
                fresh=MemberSession(origin,f)
                assert 'Cell_admitted_value' not in instruction_text(fresh,12)
                undo(fresh,changed['action']);assert fresh.ready()['revision']==base
            phases={p:{k:v for k,v in values.items() if isinstance(v,(int,float,bool))} for p,values in work.items()}
            total={key:sum(v.get(key,0) for p,v in phases.items() if p!='__coverage__') for key in
                ('object_hash_bytes','object_json_bytes_parsed','index_node_lookups','constructed_object_bytes')}
            samples.append({'disk':disk,'unrelated_routines':code,'primary':primary,'admission':admission,'row_adapters':row_adapters,
                'durable_seconds':durable,'usable_seconds':usable,'total':total,'work':phases,
                'selected_input_work':changed['job']['reconciliation']['ordinary_work']['selected_input_work'],
                'read_frontier':{phase:{key:value for key,value in values.items() if key in ('object_read_set','index_lookup_sources')} for phase,values in work.items() if phase.endswith(':semantic_job')}})
    record_property('selected_native_inputs',samples)
    assert all(s['selected_input_work']['native_slot_resolver_calls']==1 and s['selected_input_work']['expression_sites']==8 for s in samples)
    assert all(not s['row_adapters'] for s in samples),'selected handoff still resolves/serializes one source row at a time'
    assert samples[0]['total']==samples[1]['total'],'selected input/readback metadata grows with unrelated routines'


@pytest.mark.parametrize('disk',[False,True])
def test_selected_input_symbol_custody_is_not_warm_trust(tmp_path,call_routine,disk):
    from threading import Event
    from tests.test_accepted_call_boundary import normal_owner
    from amiga_reversing.tools import definition_type_scopes as scopes
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,disk);base=client.ready()['revision']
        group=current.manifest['groups'][symbols.GROUP]
        descriptor=group['chunks']['n:Cell_admitted_value']
        path=current.store.root/'objects'/(descriptor['sha256']+'.json');raw=path.read_bytes()
        entered,release=Event(),Event();native=scopes.region_bundle
        def gated(*args,**kwargs):
            if not entered.is_set():entered.set();assert release.wait(30)
            return native(*args,**kwargs)
        value=copy.deepcopy(f['call_contract']);value['results']=[]
        for row in value['effects']['registers']['locations']:
            if row['location']['register']=='A2':row['effect']='clobbered'
        try:
            with patch.object(scopes,'region_bundle',gated):
                pending=replace_call_effect(client,f,disk,value,wait=False)
                assert entered.wait(30) # The actual native handoff is assembled.
                try:
                    path.chmod(0o600);path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                finally:release.set()
                result=client.call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=10)
                assert result['job']['status']=='failed'
                assert 'changed' in result['job']['error'] or 'identity' in result['job']['error']
                assert result['job']['discarded_work']==1 and result['job']['retried_work']==0
        finally:path.write_bytes(raw);path.chmod(0o400)
        with fresh_server() as (origin,_):
            fresh=MemberSession(origin,f)
            assert fresh.ready()['revision']==base
            assert 'Cell_admitted_value' in instruction_text(fresh,12)


def test_current_routing_shape_requires_new_ancestry_not_a_repeat_validation(tmp_path,record_property):
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    from amiga_reversing.tools.definition_resources import operation
    rows=[]
    for unrelated in (0,64):
        root=tmp_path/str(unrelated);root.mkdir()
        index=OwnerIndex.create(root,{'touch':1,**{f'touched_{n}':n for n in range(unrelated)}})
        with operation() as frame:
            assert index['touch']==1
            first={p:len(v[0]) for p,v in frame.files.items() if __import__('pathlib').Path(p).parent.name=='objects'}
            # Borrowing unchanged proof/data cannot remove an ancestor that
            # the primary shape really needs on its FIRST cold lookup.
            assert index['touch']==1
            second={p:len(v[0]) for p,v in frame.files.items() if __import__('pathlib').Path(p).parent.name=='objects'}
            assert first==second
        rows.append({'unrelated':unrelated,'unique_objects':len(first),'unique_bytes':sum(first.values())})
    record_property('routing_shape_boundary',rows)
    assert rows[1]['unique_objects']>rows[0]['unique_objects'] and rows[1]['unique_bytes']>rows[0]['unique_bytes']


@pytest.mark.parametrize('disk',[False,True])
def test_primary_region_inputs_total_metadata_at_fixed_touch(tmp_path,call_routine,disk,record_property):
    return selected_inputs_contract(tmp_path,call_routine,disk,record_property,primary=True)
