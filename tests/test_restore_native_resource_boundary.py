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
    _normal_native_resource_handoff(tmp_path,disk,operation,record_property)


def _normal_native_resource_handoff(tmp_path,disk,operation,record_property,verify=None):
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
        base=client.ready()['revision'];outputs=[];mismatches=[];evaluate=region.evaluate;replace=primary.prepare_replace
        def captured(*args,**kw):
            value=evaluate(*args,**kw)
            outputs.append({**{k:v for k,v in value.native.items() if k not in ('instructions','canonical_programs','baseline_globals','candidate_globals','baseline_dependencies','candidate_dependencies')},
                'capture_work':[g['work'] for g in value.native.get('canonical_programs',[])],
                'unit_count':len(value.native['instructions'])})
            return value
        def preimage(owner,updates,before_expressions,after_expressions,**kwargs):
            for offset in updates:
                _,_,cell=primary.at(owner,offset)
                old=[r for r in before_expressions if r.get('source_offset',0)==offset]
                if cell[5]!=old:mismatches.append({'source_offset':offset,'stored':cell[5],'native_before':old})
            return replace(owner,updates,before_expressions,after_expressions,**kwargs)
        if operation=='call_effect':
            doc=current(client,disk).document();contract=copy.deepcopy(next(r for r in doc['policy']['function_summaries'] if r['entry_offset']==route_or_start+38))
            for effect in contract['effects']['registers']['locations']:
                if effect['location']['register']=='A0':effect['effect']='clobbered'
        row=client.call('inspect',source_offset=6,**route) if operation=='field' else None
        saved=None;refusal=None;began=time.perf_counter()
        with measured(read_sets=True,allocation_counts=True) as work,patch.object(region,'evaluate',captured),patch.object(primary,'prepare_replace',preimage):
            set_phase('native_resource')
            try:
                saved=(client.complete(client.call('interpret_batch',expected_revision=base,entries=field_batch(row,'resource',comment='Actual native lifetime audit.'),**route)) if operation=='field' else replace_contract(client,route_or_start,contract))
            except OperationRefusal as exc:refusal=str(exc)
        allocation=active_effect_worker_allocations(work)
        record_property('native_resource_handoff',json.dumps({'disk':disk,'operation':operation,'worker_allocator':allocation,
            'native_calls':outputs,'preimage_mismatches':mismatches,'refusal':refusal,'instrumented_elapsed':time.perf_counter()-began,
            'total_work':totals(work)},sort_keys=True))
        if saved:
            if verify:verify(client,f,route_or_start,route,saved['revision'],False)
            assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)['revision']==base
            if verify:verify(client,f,route_or_start,route,base,True)
        else:assert client.ready()['revision']==base,'failed transaction lost the original HEAD'
        assert saved is not None,refusal
        if operation=='call_effect':
            assert allocation['native_allocation_calls'] <= 350, allocation
            assert allocation['native_allocation_requested_bytes'] <= 2768552, allocation


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('operation',['field','call_effect'])
def test_normal_transaction_requires_primary_owned_lifetime(tmp_path,disk,operation,record_property):
    """The helper-only seam is insufficient for an actual normal transaction.

    Reuse the existing real save/owned-source-preimage/rollback witness. Field
    is a measured control, not credit for adopting the call-effect lifetime.
    These counters are the current dense packet API and retained value payload;
    bookkeeping and allocator request/peak figures remain separate.
    """
    observations=[]
    def capture(name,value):
        if name=='native_resource_handoff':
            import json
            observations.append(json.loads(value))
    verified=[]
    def verify(client,fixture,start,route,revision,inverse):
        from tests.restore_workflow.fixture import fresh_server
        offsets=(6,) if operation=='field' else (start+26,start+44)
        expected_name='Pair_second' if operation=='call_effect' or inverse else 'Pair_resource'
        expected_present=operation=='field' or inverse
        rows=[]
        for offset in offsets:
            actual=client.call('inspect',expected_revision=revision,source_offset=offset,
                               include_outgoing_references=True,**route)
            assert actual['revision']==actual['outgoing_references']['revision']==revision
            assert (expected_name in str(actual))==expected_present
            rows.append((offset,actual))
        with fresh_server() as (fresh,_):
            reopened=MemberSession(fresh,fixture)
            assert reopened.ready()['revision']==revision
            for offset,actual in rows:
                assert reopened.call('inspect',expected_revision=revision,source_offset=offset,
                                     include_outgoing_references=True,**route)==actual
        if not inverse:
            if disk:
                # fixture_case's disk transport intentionally has no raw
                # `original` fixture field. Read the authenticated owner,
                # matching the existing composed-view oracle.
                from tests.test_accepted_call_boundary import normal_owner
                from amiga_reversing.tools import definition_checkpoint as dc
                owner=normal_owner(fixture,True);document=owner.document()
                clean,artifact,_=dc.migrate(owner.original,document['policy'],member=document['member'],
                    source_revision='owned-lifetime-independent-source',load_address=document['context']['load_address'],
                    entry_address=document['context']['entry_address'],capture_source_definitions=True)
                try:
                    for family in ('source_globals','source_selections','source_presentation'):
                        assert document[family]==clean[family],family
                finally:artifact.close()
            else:
                from tests.restore_workflow.cases import clean_reopen_agreement
                clean_reopen_agreement(client)
        verified.append({'revision':revision,'inverse':inverse,'offsets':list(offsets),
                         'source_and_outgoing_exact_after_restart':True,'full_native_oracle':not inverse})
    _normal_native_resource_handoff(tmp_path,disk,operation,capture,verify)
    assert len(observations)==1
    row=observations[0]
    required=('nodes','visits','typed_state_copy_calls','typed_state_copy_bytes',
              'typed_state_copy_capacity_bytes','node_state_capacity_bytes','node_state_live_bytes')
    calls=row['native_calls']
    assert calls and all(all(key in c for key in required) for c in calls), 'inactive lifetime observer'
    summary={**{key:row[key] for key in ('disk','operation','worker_allocator','preimage_mismatches','refusal')},
             'native_lifetimes':[{key:c[key] for key in required} for c in calls]}
    summary['normal_view_and_inverse']=verified
    assert len(verified)==2
    record_property('normal_owned_lifetime',summary)
    # Preserve every primary adoption assertion; record real owned movement and
    # arena/control capacity alongside legacy fixed-packet counters.
    record_property('normal_owned_lifetime_native',row['native_calls'])
    assert all(c['nodes']>0 and c['visits']>=c['nodes'] for c in calls)
    assert not row['preimage_mismatches'] and row['refusal'] is None
    # Scratch capacity is invocation-owned: no retained result/reader inherits
    # the WORD working arrays, and both independent solves still run.
    assert all(c['word_scratch_owned_bytes']==0 and c['word_scratch_peak_bytes']>0
               and c['word_scratch_uses']>=2 for c in calls)
    if operation=='field':return
    # No dense payload copies/expansion in this adopted lifetime. A compact
    # value still has nonzero active copy traffic and explicit owner overhead;
    # these legacy packet counters must not be renamed into that new traffic.
    violations=[]
    for index,c in enumerate(calls):
        if c['typed_state_copy_calls']:
            violations.append({'producer':index,'dense_packet_copy_calls':c['typed_state_copy_calls'],
                               'active_bytes':c['typed_state_copy_bytes']})
        if c['node_state_capacity_bytes']>c['node_state_live_bytes']:
            violations.append({'producer':index,'retained_payload_capacity':c['node_state_capacity_bytes'],
                               'active_payload_bytes':c['node_state_live_bytes']})
    assert not violations, ('normal transaction still uses dense entry/transfer/retention',violations)
