"""Real shared entry supports, closure changes and final publication controls."""
import json
import copy
from threading import Event
import pytest
from tests.test_restore_propagation_gate import caller_entry_case
from tests.test_restore_append_region_frontier import Client,admit,oracle,annotation
from tests.test_restore_authored_identity import change
from tests.restore_workflow.fixture import fixture_backend,real_server,fresh_server
from tests.restore_workflow.cases import OperationRefusal
from amiga_reversing.tools import definition_type_scopes as scopes


def bind(c,start,entry,name='Other'):
    return change(c,start,'target.code.register_seed.add',
        {'hunk':0,'addr':entry,'register':'A4','struct_name':name})


def current(c,offset):
    return c.call('inspect',source_offset=offset,expected_revision=c.call('state')['revision'],
        read_scope='current',include_outgoing_references=True)


def callers(c,offset):
    return {r['source_offset'] for r in c.call('query',kind='references',source_offset=offset,direction='incoming')['items']}


@pytest.mark.parametrize('disk',[False,True])
def test_shared_callers_join_retract_and_rejoin(tmp_path,disk,record_property):
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    with fixture_backend('append-first'),caller_entry_case(tmp_path,disk,second=True) as (f,s),real_server() as origin:
        a,b=Client(origin,f),Client(origin,f);base=admit(a);callee=s+56;peer=s+62
        before=current(a,callee)
        assert 'Pair_second' in before['source_definition_row']['text']
        with measured(read_sets=True,allocation_counts=True) as first_work:
            set_phase('first_participant_save');first=bind(a,s,s+50)
            set_phase('first_participant_current');mixed=current(b,callee)
        assert 'Pair_second' not in mixed['source_definition_row']['text']
        assert 'Other_other' not in mixed['source_definition_row']['text']
        oracle(f)
        with measured(read_sets=True,allocation_counts=True) as second_work:
            set_phase('second_participant_save');second=bind(b,s,peer)
            set_phase('second_participant_current');second_view=current(a,callee)
        assert 'Other_other' in second_view['source_definition_row']['text']
        assert not violations(first_work),violations(first_work)
        assert not violations(second_work),violations(second_work)
        oracle(f)
        assert {s+50,peer}<=callers(a,callee)
        unbound=change(a,s,'target.code.register_seed.remove',
            {'register_seed_id':second['action']['register_seed']['register_seed_id']})
        assert 'Other_other' not in current(a,callee)['source_definition_row']['text']
        # Remove an actual control support, not merely its register annotation.
        removed=change(a,s,'target.seed.remove',{'seed_id':'participant-peer-root'})
        assert peer not in callers(a,callee) and s+50 in callers(a,callee)
        assert 'Other_other' in current(a,callee)['source_definition_row']['text']
        oracle(f)
        rejoined=change(b,s,'target.code.seed',{'hunk':0,'addr':peer,'name':'peer_caller'})
        assert {s+50,peer}<=callers(a,callee)
        assert 'Other_other' not in current(a,callee)['source_definition_row']['text']
        rebound=bind(b,s,peer)
        assert 'Other_other' in current(a,callee)['source_definition_row']['text']
        oracle(f)
        for result in (first,second):
            work=result['job']['reconciliation']['ordinary_work']
            assert work['whole_owner_document_materialized'] is False
            assert 0<work['native_allocation_calls']<=350
        held=a.call('inspect',source_offset=callee,expected_revision=base,read_scope='held_revision',
            definition_root_pin=before['definition_root_pin'],include_outgoing_references=True)
        assert held['source_definition_row']==before['source_definition_row']
        with fresh_server() as (fresh,replay):
            c=Client(fresh,f)
            for result in (rebound,rejoined,removed,unbound,second,first):
                c.call('rollback',expected_revision=c.call('state')['revision'],action_id=result['action']['action_id'])
            assert c.call('state')['revision']==base
        assert not any(replay.values())
        record_property('participant_supports',json.dumps({'disk':disk,'first':first['job']['reconciliation'],
            'second':second['job']['reconciliation'],'first_work':first_work,'second_work':second_work,
            'actual_support_removal_rejoin':True,'cold_inverse':True}))


@pytest.mark.parametrize('disk',[False,True])
def test_new_caller_invalidates_old_negative_support(tmp_path,disk,monkeypatch):
    with fixture_backend('append-first'),caller_entry_case(tmp_path,disk,second='dormant') as (f,s),real_server() as origin:
        a,b=Client(origin,f),Client(origin,f);base=admit(a)
        assert s+62 not in callers(a,s+56)
        native=scopes.region_bundle;entered,release=Event(),Event();seen=[]
        def ready(*args,**kw):
            result=native(*args,**kw);seen.append(True)
            if len(seen)==1:entered.set();assert release.wait(30)
            return result
        with monkeypatch.context() as local:
            local.setattr(scopes,'region_bundle',ready)
            row=current(a,s+50)
            pending=a.call('interpret',expected_revision=base,command_id='target.code.register_seed.add',
                context={'kind':'target'},parameters={'hunk':0,'addr':s+50,'register':'A4','struct_name':'Other'},
                evidence={'reason':'Negative caller support must remain true.','evidence_refs':[row['locator']['row_key']]})
            try:
                assert entered.wait(20)
                born=change(b,s,'target.code.seed',{'hunk':0,'addr':s+62,'name':'new_peer'})
                assert s+62 in callers(b,s+56) and not release.is_set()
            finally:release.set()
            with pytest.raises(OperationRefusal,match='conflict|dependency|changed'):a.complete(pending)
        assert a.call('state')['revision']==born['revision']
        oracle(f)


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('rival',['note','shared_input'])
def test_participant_publication_composes_or_refuses(tmp_path,disk,rival,monkeypatch):
    with fixture_backend('append-first'),caller_entry_case(tmp_path,disk,second=True) as (f,s),real_server() as origin:
        a,b=Client(origin,f),Client(origin,f);base=admit(a)
        entered,release=Event(),Event();native=scopes.region_bundle;calls=[]
        def owned(*args,**kw):
            result=native(*args,**kw);calls.append(True)
            if len(calls)==1:entered.set();assert release.wait(30)
            return result
        with monkeypatch.context() as local:
            local.setattr(scopes,'region_bundle',owned)
            row=current(a,s+50)
            pending=a.call('interpret',expected_revision=base,command_id='target.code.register_seed.add',
                context={'kind':'target'},parameters={'hunk':0,'addr':s+50,'register':'A4','struct_name':'Other'},
                evidence={'reason':'Exact participant set overlap.','evidence_refs':[row['locator']['row_key']]})
            try:
                assert entered.wait(20)
                assert current(b,s+56)['revision']==base
                foreground=(annotation(b,s+44,'Participant foreground note.') if rival=='note' else bind(b,s,s+62))
                assert not release.is_set()
            finally:release.set()
            if rival=='shared_input':
                with pytest.raises(OperationRefusal,match='conflict|dependency|changed'):a.complete(pending)
                assert a.call('state')['revision']==foreground['revision']
            else:
                saved=a.complete(pending)
                assert saved['job']['discarded_work']==saved['job']['retried_work']==0
                assert 'Participant foreground note.' in str(current(b,s+44))
                oracle(f)


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('domain',['alias','escape'])
def test_unclosed_participant_domains_keep_real_wider_path(tmp_path,disk,domain):
    with fixture_backend('append-first'),caller_entry_case(tmp_path,disk,domain=domain) as (f,s),real_server() as origin:
        c=Client(origin,f);base=admit(c)
        saved=bind(c,s,s+50)
        assert saved['job']['scope']=='whole_accepted_cfg_reconciliation'
        assert saved['job']['bounded_preflight_refusal']
        oracle(f)
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base


@pytest.mark.parametrize('damage',['missing_region','missing_support','invented_support','domain'])
def test_participant_consumer_requires_exact_native_coverage(tmp_path,damage,monkeypatch):
    from amiga_reversing.tools import definition_region_storage as regions,definition_append_current as primary
    real=regions.evaluate;seen=[]
    def damaged(subject,raw,region,*args,**kw):
        if region.get('participant_set'):
            region=copy.deepcopy(region);p=region['participant_set'];seen.append(True)
            if damage=='missing_region':p['regions'].pop()
            elif damage=='missing_support':p['calls']=[]
            elif damage=='invented_support':p['calls'].append({'site':0,'target':p['regions'][-1]['start']})
            else:p['domains']['memory']='complete_empty'
        return real(subject,raw,region,*args,**kw)
    with fixture_backend('append-first'),caller_entry_case(tmp_path,False) as (f,s),real_server() as origin:
        c=Client(origin,f);base=admit(c)
        with monkeypatch.context() as local:
            local.setattr(regions,'evaluate',damaged)
            local.setattr(primary.AppendCurrent,'document',lambda *_:pytest.fail('invalid participant fell back to whole owner'))
            with pytest.raises(OperationRefusal,match='participant|boundary|coverage'):bind(c,s,s+50)
        assert seen and c.call('state')['revision']==base


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('failure',['late_reserve','consumed_bytes','abort'])
def test_participant_failure_keeps_exact_committed_root(tmp_path,disk,failure,monkeypatch):
    from amiga_reversing.tools import definition_append_current as primary,definition_owned_program as owned
    from amiga_reversing.tools import definition_resources as resources
    publish=primary.AppendCurrent.publish_batch;native=scopes.region_bundle;restores=[];seen=[]
    def reserve(*args,**kw):
        dll=args[8];seen.append(True)
        dll.m68k_allocation_fail_after(125)
        try:return native(*args,**kw)
        finally:dll.m68k_allocation_fail_after(0);dll.m68k_allocation_clear_failure()
    def changed(current,batch):
        seen.append(True);key=owned.key(0,114)
        assert key in batch.group(owned.GROUP).expected
        ref=current.store.find(current.tree,primary.rk(current.owner,owned.GROUP,key))
        with current.store.data.open('r+b') as stream:
            stream.seek(ref.offset+ref.size-1);old=stream.read(1)
            stream.seek(ref.offset+ref.size-1);stream.write(bytes([old[0]^1]));stream.flush()
        restores.append((current.store.data,ref.offset+ref.size-1,old))
        return publish(current,batch)
    def abort(*args,**kw):seen.append(True);raise ValueError('deliberate participant publication abort')
    with fixture_backend('append-first'),caller_entry_case(tmp_path,disk) as (f,s),real_server() as origin:
        c=Client(origin,f);base=admit(c)
        try:
            with monkeypatch.context() as local:
                if failure=='late_reserve':local.setattr(scopes,'region_bundle',reserve)
                elif failure=='consumed_bytes':local.setattr(primary.AppendCurrent,'publish_batch',changed)
                else:local.setattr(resources,'before_publish',abort)
                with pytest.raises(OperationRefusal,match='alloc|memory|bytes|digest|changed|abort'):bind(c,s,s+50)
        finally:
            for path,offset,old in restores:
                with path.open('r+b') as stream:stream.seek(offset);stream.write(old);stream.flush()
        assert seen and c.call('state')['revision']==base
        with fresh_server() as (fresh,replay):
            assert 'Pair_second' in current(Client(fresh,f),s+56)['source_definition_row']['text']
        assert not any(replay.values())
