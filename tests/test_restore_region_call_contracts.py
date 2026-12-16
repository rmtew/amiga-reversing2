"""Declared call effects must own their complete region/import dependency cone."""
import contextlib
import copy
import time
import json
from threading import Event
from unittest.mock import patch
from pathlib import Path

import pytest

from amiga_reversing.tools import definition_checkpoint as dc,definition_type_scopes as scopes,definition_components as cc
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server,watch_ordinary_work
from tests.restore_workflow.cases import OperationRefusal,clean_reopen_agreement,undo
from tests.restore_workflow.scope import measured,set_phase
from tests.test_restore_caller_session import MemberSession,shared_storage_subsystem,normal_current
from tests.test_restore_region_disk import disk_region,selected,clean_disk


@contextlib.contextmanager
def call_case(tmp_path,disk,code=0,storage=0,*,boundary=None):
    if disk:
        with disk_region(tmp_path,code,storage,call_first=True,effect=boundary) as fixture:
            yield fixture,fixture['start']
    else:
        text,metadata,start,_=shared_storage_subsystem(code,storage,cyclic=True,outside=True,call_first=True)
        if boundary=='alias_writer':text=text.replace('move.l a0,$102A.w','move.l a0,0(a4)')
        elif boundary=='other_caller':text=text.replace('move.w storage_0(pc),d0','bsr.w memory_gate',1)
        path=tmp_path/'call_contract.s';path.write_text(text)
        with project_fixture(source_path=path,metadata_fields=metadata) as fixture:
            yield fixture,start


def current(client,disk):
    return selected(client.fixture)[1] if disk else normal_current(client.fixture)


def replace_contract(client,start,contract,*,pending=False):
    row=client.call('inspect',source_offset=start)
    proof={'reason':'Explicit register effect of an admitted direct call; no guessed shared-cell pointee.',
           'evidence_refs':[row['locator']['row_key']]}
    entries=[{'command_id':'target.function_summary.remove',
              'parameters':{'function_summary_id':f'catalog-function-summary-entry-h0-{start+38:08X}'}}]
    if contract is not None:
        entries.append({'command_id':'target.function_summary.add','parameters':contract})
    for entry in entries:entry.update(context=row.get('target_context',{'kind':'target'}),evidence=proof)
    result=client.call('interpret_batch',expected_revision=row['revision'],entries=entries)
    return result if pending else client.complete(result)


@pytest.mark.parametrize('disk,code',[(False,0),(True,0),(False,64),(True,64)])
def test_normal_call_result_withdrawal_rejoins_owned_storage_cone(tmp_path,disk,code,record_property):
    """A real input/result change must propagate beyond its direct caller."""
    from tests.restore_workflow.fixture import fresh_server
    with call_case(tmp_path,disk,code) as (f,start),real_server() as origin:
        c=MemberSession(origin,f)
        admission_started=time.perf_counter()
        c.call('state',migrate_current_definitions=True,**({'media_paths':f['media_paths']} if disk else {}))
        admission_seconds=time.perf_counter()-admission_started
        base=c.ready()['revision'];before=current(c,disk)
        recipe=before.value(scopes.ROUTINES+f'{start:08x}')['region_storage']
        assert 'policy' not in recipe['region'] and 'roles' not in recipe['region']
        assert all('policy' not in r for r in recipe['readers'].values())
        preserved=next(r for r in before.value('policy/function_summaries') if r.get('entry_offset')==start+38)
        killed=copy.deepcopy(preserved)
        for r in killed['effects']['registers']['locations']:
            if r['location']['register']=='A0':r['effect']='clobbered'
        returned=copy.deepcopy(killed)
        returned['inputs']=[{'location':{'kind':'register','register':'A0','width':4},'value_kind':'abi_pointer'}]
        returned['results']=[{'kind':'identity_input','location':{'kind':'register','register':'A0','width':4},'input_index':0}]
        samples=[];actions=[];frozen_proof=None
        for state,contract in [('withdraw',killed),('result_rejoin',returned),('result_retract',killed),('rejoin',preserved)]:
            set_phase('effect_result_'+state);began=time.perf_counter()
            def forbidden(*a,**k):raise AssertionError('effect result fell back to whole owner reconstruction')
            with measured(read_sets=True,allocation_counts=True) as work,patch.object(cc.CurrentDefinitions,'document',forbidden):
                result=replace_contract(c,start,contract);durable=time.perf_counter()-began
                for offset in (start+26,start+44):
                    assert ('Pair_second(a2)' in str(c.call('inspect',source_offset=offset)))==(state in ('result_rejoin','rejoin'))
                usable=time.perf_counter()-began
            samples.append({'state':state,'durable_seconds':durable,'usable_seconds':usable,
                'foreground_seconds':next(r['seconds'] for r in reversed(c.requests) if r['operation']=='interpret_batch'),
                'profile':result['job']['reconciliation'],
                'work':{p:{k:v for k,v in values.items() if isinstance(v,(int,float,bool))} for p,values in work.items()}})
            actions.append(result['actions'][0])
            import os
            if state=='result_rejoin' and disk and code==0 and os.environ.get('RESTORE_EFFECT_VERIFY')=='1':
                began_proof=time.perf_counter();proof=c.call('verify',expected_revision=result['revision'])
                assert proof['exact'] and proof['coverage']['complete']
                frozen_proof={'seconds':time.perf_counter()-began_proof,'receipt':proof}
            if disk:clean_disk(c)
            else:clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        with fresh_server() as (fresh,_):
            reopened=MemberSession(fresh,f)
            assert 'Pair_second(a2)' in str(reopened.call('inspect',source_offset=start+44))
            for action in reversed(actions):undo(reopened,action)
            assert reopened.ready()['revision']==base
        record_property('effect_result_cone',{'disk':disk,'unrelated_code':code,'samples':samples,
            'admission_seconds':admission_seconds,'region_record_bytes':len(dc.canonical(recipe)),
            'independent_frozen_proof':frozen_proof})
        assert all(s['profile']['ordinary_work']['unrelated_region_nodes']==0 for s in samples)
        assert all(s['profile']['ordinary_work']['affected_region_nodes']==14 for s in samples)


def test_region_policy_absence_is_not_an_unknown_call_effect(tmp_path):
    from tests.test_definition_type_scopes import owner
    from amiga_reversing.tools import definition_region_storage as regions,definition_policy_records as policies
    with owner(tmp_path) as (_,current):
        selectors=policies.region_selectors(0,4,['Pair'],[])
        definition={'start':0,'end':4,'source_owner':current.manifest['header']['member'],'calls':[],
            'policy_inputs':{'schema':'accepted-region-policy-v1','selectors':selectors}}
        admitted=regions.bind_region(definition,current.manifest['groups'])
        assert regions.region_input(current,admitted)['policy']['function_summaries']==[]
        broken=copy.deepcopy(admitted)
        broken['policy_inputs']['selectors']['custom_structs']['keys']=[]
        with pytest.raises(scopes.WiderAnalysisRequired,match='lookup coverage differs'):
            regions.region_input(current,broken)
        assert admitted['policy_inputs']['selectors']['function_summaries']['prefixes']
        null_group=cc._group(current.store.root,['policy','function_summaries'],None)
        nullable=cc.ScopedComponentUpdate(current,{'policy/function_summaries':null_group},
            {'policy/function_summaries':current.manifest['groups'].get('policy/function_summaries')}).commit()
        missing=regions.bind_region(definition,nullable.manifest['groups'])
        assert missing['policy_inputs']['reads']['families']['function_summaries']['empty_object']==null_group['object']
        assert regions.region_input(nullable,missing)['policy']['function_summaries']==[]


def test_call_result_cannot_reuse_old_reader_closure_for_new_destination(tmp_path):
    from amiga_reversing.tools import definition_region_storage as regions
    with call_case(tmp_path,False) as (f,start),real_server() as origin:
        c=MemberSession(origin,f);c.call('state',migrate_current_definitions=True)
        base=c.ready()['revision'];contract=copy.deepcopy(next(r for r in current(c,False).value('policy/function_summaries')
            if r.get('entry_offset')==start+38))
        for r in contract['effects']['registers']['locations']:
            if r['location']['register']=='A0':r['effect']='clobbered'
        native=regions.evaluate;injected=[]
        def changed_destination(*args,**kwargs):
            result=native(*args,**kwargs)
            if args[2]['start']==start:
                cell=copy.deepcopy(result.native['storage']['cells'][0]);cell['source_offset']+=4
                result.native['storage']['cells'].append(cell);injected.append(1)
            return result
        with patch.object(regions,'evaluate',changed_destination):
            changed=replace_contract(c,start,contract)
        assert injected and changed['job']['scope']=='whole_accepted_cfg_reconciliation'
        assert 'destination set' in changed['job']['region_preflight_refusal']
        clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        undo(c,changed['actions'][0]);assert c.ready()['revision']==base


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('code,storage',[(0,0),(32,0),(0,32)])
def test_normal_changed_call_contract_recomputes_caller_and_outside_reader(tmp_path,disk,code,storage,record_property):
    with call_case(tmp_path,disk,code,storage) as (fixture,start),real_server() as origin:
        c=MemberSession(origin,fixture);base=c.call('state',migrate_current_definitions=True,**({'media_paths':fixture['media_paths']} if disk else {}))['revision']
        before=current(c,disk);document=before.document()
        owners_before=c.ready().get('owners',{})
        recipe=document['source_routine_boundaries'][f'{start:08x}'].get('region_storage')
        record_property('admitted_call_region',{'disk':disk,'start':start,'admitted':bool(recipe),
            'refusal':document['source_routine_boundaries'][f'{start:08x}'].get('region_storage_refusal'),
            'calls':document['source_routine_boundaries'][f'{start:08x}'].get('calls')})
        assert recipe,'fixture lacks a qualified existing region boundary'
        boundaries=document['source_routine_boundaries']
        instructions=[u for u in document['source_selections'] if u['kind']=='instruction']
        unowned=[u['source_offset'] for u in instructions if sum(
            r.get('closed') is True and r['start']<=u['source_offset']<r['end'] for r in boundaries.values())!=1]
        effect_rows=[__import__('json').loads(r['semantic_inputs_json']) for r in document['source_dependencies']['rows'] if r['kind']==13]
        incoming=[r for r in document['definitions']['facts'] if r.get('target_section_index')==0
                  and r.get('target_offset')==start and not start<=r.get('offset',-1)<start+38]
        record_property('call_ownership_preflight',{'unowned_instructions':unowned,
            'closed_controls':{k:{field:r.get(field) for field in ('schema','start','end','closed','calls')} for k,r in boundaries.items()},
            'call_effect_lookups':effect_rows,'incoming_to_writer':incoming})
        original=c.call('export',binary_assets=True)['package']
        for offset in (start+26,start+44):
            assert 'Pair_second(a2)' in str(c.call('inspect',source_offset=offset))
        preserved=next(row for row in document['policy']['function_summaries'] if row.get('entry_offset')==start+38)
        clobbered=copy.deepcopy(preserved)
        for effect in clobbered['effects']['registers']['locations']:
            if effect['location']['register']=='A0':effect['effect']='clobbered'
        set_phase('call_contract_replace');began=time.perf_counter()
        def forbidden(*args,**kwargs):raise AssertionError('bounded call save materialized the owner document')
        with measured() as work,watch_ordinary_work() as replay,patch.object(cc.CurrentDefinitions,'document',forbidden):
            result=replace_contract(c,start,clobbered)
        assert not any(replay.values())
        elapsed=time.perf_counter()-began
        # These assertions precede the work gate: a fast unchanged proposal is
        # never a saved semantic result. The original remains runtime untouched.
        for offset in (start+26,start+44):
            assert 'Pair_second(a2)' not in str(c.call('inspect',source_offset=offset))
        if disk:
            assert {k:v for k,v in c.ready()['owners'].items() if k!='main'}=={k:v for k,v in owners_before.items() if k!='main'}
        assert next(row for row in current(c,disk).value('policy/function_summaries')
                    if row.get('entry_offset')==start+38)['effects']==clobbered['effects']
        if disk:clean_disk(c)
        else:clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        profile=result['job']['reconciliation']
        record_property('changed_call_contract',{'disk':disk,'seconds':elapsed,'profile':profile,
            'operation_work':work,'replay_or_discovery':dict(replay),
            'code':code,'storage':storage,
            'region_preflight_refusal':result['job'].get('region_preflight_refusal'),
            'bounded_preflight_refusal':result['job'].get('bounded_preflight_refusal')})
        undo(c,result['actions'][0]);assert c.ready()['revision']==base and c.call('export',binary_assets=True)['package']==original
        assert profile['scope']=='owned_region_storage_outputs'
        assert profile['ordinary_work']['whole_owner_document_materialized'] is False

        ordinary=profile['ordinary_work']
        assert ordinary['unrelated_region_nodes']==ordinary['unrelated_definition_rows']==0
        assert ordinary['affected_region_nodes']==ordinary['affected_definition_rows']==14
        assert ordinary['native_lookup_extent_bytes']==0
        assert ordinary['native_allocation_instrumentation']
        # Account for joins as well as both native producer calls before the
        # preserved historical red ceiling. Never omit them to get green.
        assert ordinary['native_allocation_calls']==sum(r['native_allocator']['calls'] for r in ordinary['native_work'])+ordinary['native_join_allocator']['calls']
        assert ordinary['native_allocation_requested_bytes']==sum(r['native_allocator']['requested_bytes'] for r in ordinary['native_work'])+ordinary['native_join_allocator']['requested_bytes']
        # Frozen engine's selected native work, invariant under both growth axes.
        assert ordinary['native_allocation_calls']==350
        metrics=('typed_state_copy_calls','typed_state_copy_bytes','typed_state_copy_capacity_bytes',
                 'node_state_capacity_bytes','node_state_live_bytes')
        # The formatted suffix temporary and final JSON result each grow by
        # the added metrics: exactly 674 requested bytes, no new state storage.
        diagnostic_bytes=sum(len(json.dumps({k:row[k] for k in metrics},separators=(',',':')))-1
                             for row in ordinary['native_work'])
        assert diagnostic_bytes==337
        assert ordinary['native_allocation_requested_bytes']==3777246+2*diagnostic_bytes
        assert sum(row['typed_state_copy_bytes'] for row in ordinary['native_work'])*2 < sum(
            row['typed_state_copy_capacity_bytes'] for row in ordinary['native_work'])
        assert any(row['node_state_live_bytes']>row['nodes']*2*6064 for row in ordinary['native_work'])
        # Rejoining through another ordinary save, not just snapshot restoration.
        changed=replace_contract(c,start,clobbered)
        restored=replace_contract(c,start,preserved)
        assert restored['job']['scope']=='owned_region_storage_outputs'
        for offset in (start+26,start+44):assert 'Pair_second(a2)' in str(c.call('inspect',source_offset=offset))
        if disk:clean_disk(c)
        else:clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        undo(c,restored['actions'][0]);undo(c,changed['actions'][0])
        assert c.ready()['revision']==base and c.call('export',binary_assets=True)['package']==original


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('mode',['absent','escape','memory','alias'])
def test_call_contract_unknown_or_escape_uses_safe_broad_path(tmp_path,disk,mode,record_property):
    with call_case(tmp_path,disk) as (fixture,start),real_server() as server:
        c=MemberSession(server,fixture);base=c.call('state',migrate_current_definitions=True,**({'media_paths':fixture['media_paths']} if disk else {}))['revision']
        before=current(c,disk).document()
        contract=copy.deepcopy(next(r for r in before['policy']['function_summaries'] if r['entry_offset']==start+38))
        if mode=='absent':contract=None
        elif mode=='escape':contract['effects']['escapes']={'state':'unknown'}
        elif mode=='memory':contract['effects']['memory']={'state':'unknown'}
        else:
            # Identity results are not a register-preservation declaration.
            contract['inputs']=[{'location':{'kind':'register','register':'A0','width':4},'value_kind':'abi_pointer'}]
            contract['results']=[{'kind':'identity_input','location':{'kind':'register','register':'A2','width':4},'input_index':0}]
        result=replace_contract(c,start,contract)
        assert result['job']['scope']=='whole_accepted_cfg_reconciliation'
        assert result['job']['region_preflight_refusal']
        if disk:clean_disk(c)
        else:clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        undo(c,result['actions'][0]);assert c.ready()['revision']==base
        record_property('call_contract_fallback',{'disk':disk,'mode':mode,'reason':result['job']['region_preflight_refusal']})


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('rival',['comment','nominal','same_writer','callee_input'])
def test_call_contract_foreground_composition_and_real_conflict(tmp_path,disk,rival,record_property):
    with call_case(tmp_path,disk) as (fixture,start),real_server() as server:
        c=MemberSession(server,fixture);base=c.call('state',migrate_current_definitions=True,**({'media_paths':fixture['media_paths']} if disk else {}))['revision']
        contract=copy.deepcopy(next(r for r in current(c,disk).value('policy/function_summaries') if r['entry_offset']==start+38))
        for effect in contract['effects']['registers']['locations']:
            if effect['location']['register']=='A0':effect['effect']='clobbered'
        entered,release=Event(),Event();calls=[];native=scopes.region_bundle
        def gate(*args,**kwargs):
            if args[1][0]['source_offset']==start and not calls:
                calls.append(1);entered.set();assert release.wait(30)
            return native(*args,**kwargs)
        with patch.object(scopes,'region_bundle',gate):
            pending=replace_contract(c,start,contract,pending=True)
            assert entered.wait(30)
            began=time.perf_counter()
            try:
                row=c.call('inspect',source_offset=start+50 if rival=='nominal' else start+44)
                assert 'instructions' in row and not release.is_set()
                if rival=='comment':
                    foreground=c.call('interpret',expected_revision=row['revision'],command_id='comment.edit',
                        context=row['commands']['context'],parameters={'text':'Independent source note during call propagation.'},
                        evidence={'reason':'Outside owned derived source, separate lexical definition.','evidence_refs':[row['locator']['row_key']]})
                else:
                    addr=start+50 if rival=='nominal' else start+38 if rival=='callee_input' else start
                    params={'hunk':0,'addr':addr,'register':'A4' if rival=='nominal' else 'A1' if rival=='callee_input' else 'A0','struct_name':'Other'}
                    foreground=c.complete(c.call('interpret',expected_revision=row['revision'],command_id='target.code.register_seed.add',
                        context=row.get('target_context',{'kind':'target'}),parameters=params,
                        evidence={'reason':'Real distinct or overlapping nominal input owner.','evidence_refs':[row['locator']['row_key']]}))
                record_property('foreground_save',foreground)
                assert not release.is_set()
            finally:
                overlap=time.perf_counter()-began;release.set()
            if rival in ('same_writer','callee_input'):
                with pytest.raises(OperationRefusal,match='dependency_conflict') as refused:c.complete(pending)
                assert c.ready()['revision']==foreground['revision']
                record_property('explicit_call_conflict',refused.value.payload)
            else:
                accepted=c.complete(pending)
                assert accepted['job']['scope']=='owned_region_storage_outputs'
                assert accepted['job']['discarded_work']==accepted['job']['retried_work']==0 and len(calls)==1
                assert 'Pair_second(a2)' not in str(c.call('inspect',source_offset=start+44))
                if rival=='comment':assert 'Independent source note' in str(c.call('inspect',source_offset=start+44))
                # The rival now uses complete owned wide output, rather than
                # withdrawing the unrelated entry's observations. Compare all
                # rows; excluding that entry would hide a stale contribution.
                if disk:clean_disk(c)
                else:
                    def complete_model(saved,clean,artifact):
                        rows=lambda d:sorted(dc.canonical(r) for r in d['source_dependencies']['rows'])
                        assert rows(saved)==rows(clean)
                    clean_reopen_agreement(c,dependency_kinds=(),observe=complete_model)
                undo(c,accepted['actions'][0]);assert c.ready()['revision']==foreground['revision']
        undo(c,foreground.get('action',foreground.get('actions',[None])[0]));assert c.ready()['revision']==base
        record_property('call_contract_overlap',{'disk':disk,'rival':rival,'foreground_before_release':True,'useful_overlap_seconds':overlap})


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('boundary',['alias_writer','other_caller'])
def test_call_region_does_not_guess_alias_or_additional_caller_ownership(tmp_path,disk,boundary,record_property):
    with call_case(tmp_path,disk,boundary=boundary) as (fixture,start),real_server() as server:
        c=MemberSession(server,fixture);base=c.call('state',migrate_current_definitions=True,**({'media_paths':fixture['media_paths']} if disk else {}))['revision']
        doc=current(c,disk).document()
        assert not doc['source_routine_boundaries'][f'{start+38:08x}'].get('region_call_import')
        contract=copy.deepcopy(next(r for r in doc['policy']['function_summaries'] if r['entry_offset']==start+38))
        for effect in contract['effects']['registers']['locations']:
            if effect['location']['register']=='A0':effect['effect']='clobbered'
        result=replace_contract(c,start,contract)
        assert result['job']['scope']=='whole_accepted_cfg_reconciliation'
        assert result['job']['region_preflight_refusal']=='complete caller/import ownership not admitted'
        if disk:clean_disk(c)
        else:clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        undo(c,result['actions'][0]);assert c.ready()['revision']==base
        record_property('call_ownership_fallback',{'disk':disk,'boundary':boundary,'clean_broad':True})


def test_call_contract_frozen_exact_media_once(tmp_path,record_property):
    import hashlib
    with call_case(tmp_path,True) as (fixture,start),real_server() as server:
        c=MemberSession(server,fixture);c.call('state',migrate_current_definitions=True,media_paths=fixture['media_paths'])
        contract=copy.deepcopy(next(r for r in current(c,True).value('policy/function_summaries') if r['entry_offset']==start+38))
        for effect in contract['effects']['registers']['locations']:
            if effect['location']['register']=='A0':effect['effect']='clobbered'
        result=replace_contract(c,start,contract)
        assert result['job']['scope']=='owned_region_storage_outputs'
        frozen=c.ready()['revision'];began=time.perf_counter()
        proof=c.call('verify',expected_revision=frozen)
        assert proof['exact'] and proof['coverage']['complete'] and proof['subject_revision']==frozen
        assert {k:v['sha256'] for k,v in proof['media'].items()}=={k:hashlib.sha256(Path(p).read_bytes()).hexdigest() for k,p in fixture['media_paths'].items()}
        owners={k:v for k,v in proof['members'].items() if v['kind']=='independent_assembly'}
        assert set(owners)=={'main','overlay','palette'}
        assert all(v['native_exact'] and v['vasm_exact'] for v in owners.values())
        record_property('call_frozen_verification',{'seconds':time.perf_counter()-began,'independently_assembled_owners':sorted(owners),'all_media_bytes_exact':True})
