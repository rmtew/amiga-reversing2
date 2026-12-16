"""The real call/register -> storage contribution -> outside-reader frontier.

Full generation is an untimed oracle, never a fallback in this certified lane.
The earlier full-generation type-rename work reds remain independent.
"""
import contextlib
import copy
import json
import time
from threading import Event
from unittest.mock import patch

import pytest

from tests.restore_workflow.fixture import real_server,fresh_server,ROOT
from tests.restore_workflow.cases import OperationRefusal,assert_control_definition_equivalence
from tests.restore_workflow.scope import measured,set_phase
from tests.restore_workflow.index_budget import violations
from tests.test_restore_region_call_contracts import call_case,replace_contract
from tests.test_restore_region_disk import disk_region
from tests.test_restore_caller_session import MemberSession
from tests.test_restore_append_semantic_generation import forbid_components
from amiga_reversing.tools import definition_resources as resources,definition_checkpoint as dc
from amiga_reversing.tools import definition_region_storage as regions,definition_type_scopes as scopes
from amiga_reversing.tools import definition_append_current as primary
from amiga_reversing.disasm import restoration_append as append


class Client(MemberSession):
    def call(self,operation,**parameters):
        if 'media_paths' in self.fixture and parameters.get('state_scope')!='job' and operation!='export':
            parameters={'media_paths':self.fixture['media_paths'],**parameters}
        return super().call(operation,**parameters)


@contextlib.contextmanager
def case(tmp_path,disk,axis='code',count=0):
    if disk:
        with disk_region(tmp_path,code=count if axis=='code' else 0,
                         storage=count if axis=='storage' else 0,
                         owners=count if axis=='owners' else 0,call_first=True) as fixture:
            yield fixture,fixture['start']
    else:
        with call_case(tmp_path,False,count if axis=='code' else 0,count if axis=='storage' else 0) as item:
            yield item


def read_current(fixture):
    route={'member_id':'main','media_paths':fixture['media_paths']} if 'media_paths' in fixture else {}
    return append.open_current(fixture['root'],route,ROOT)


def contract(client,start):
    with resources.operation():
        current=read_current(client.fixture)
        return next(r for r in current.value('policy/function_summaries') if r.get('entry_offset')==start+38)


def withdrawn(old):
    new=copy.deepcopy(old)
    for row in new['effects']['registers']['locations']:
        if row['location']['register']=='A0':row['effect']='clobbered'
    return new


def annotation(client,offset,text):
    row=client.call('inspect',source_offset=offset)
    return client.call('interpret',expected_revision=row['revision'],command_id='comment.edit',
        context=row['commands']['context'],parameters={'text':text},
        evidence={'reason':'Independent authored note, no semantic input change.',
                  'evidence_refs':[row['locator']['row_key']]})


def admit(client):
    base=client.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
    authority={'input_authority':'sealed_media_tool_v1'} if 'media_paths' in client.fixture else {'tool_authority':'sealed_native_v1'}
    return client.call('state',expected_revision=base,**authority)['revision']


def require_frontier(monkeypatch):
    # Fail at the real normal dispatch boundary, not after a wider success.
    save=regions.save
    def strict(*args,**kw):
        try:return save(*args,**kw)
        except scopes.WiderAnalysisRequired as error:raise AssertionError('REGION FRONTIER: '+str(error)) from error
    monkeypatch.setattr(regions,'save',strict)
    def forbidden(*args,**kwargs):raise AssertionError('certified region attempted whole-owner generation')
    monkeypatch.setattr(primary.AppendCurrent,'document',forbidden)
    monkeypatch.setattr(primary,'generation_changes',forbidden)


def oracle(fixture,*,complete=False):
    # Deliberate independent full analysis, outside ordinary measured work.
    with resources.operation():saved=read_current(fixture).document()
    clean,artifact,_=dc.migrate(fixture['original'],saved['policy'],member=saved['member'],
        source_revision='independent-region-frontier-oracle',load_address=0x1000,entry_address=0x1000,
        capture_source_definitions=True,
        **({'disk_owner_binding':saved['disk_owner_binding']} if 'disk_owner_binding' in saved else {}))
    with contextlib.closing(artifact):
        for name in ('source_globals','source_selections','source_presentation'):assert saved[name]==clean[name],name
        assert_control_definition_equivalence(saved['definitions'],clean['definitions'])
        selected=lambda d:sorted(dc.canonical(r) for r in d['source_dependencies']['rows'] if r['kind'] in (9,10,11,12,13,15,17))
        assert selected(saved)==selected(clean)
        if complete:
            assert saved['definitions']==clean['definitions']
            assert sorted(map(dc.canonical,saved['source_dependencies']['rows']))==sorted(map(dc.canonical,clean['source_dependencies']['rows']))
    return {'source_and_control_multisets':True,'observations':True,'all_definitions_and_observations':complete}


@pytest.mark.parametrize('disk,axis,count',[(False,'code',0),(False,'code',64),(False,'storage',64),
    (True,'code',0),(True,'code',64),(True,'owners',64),(False,'history',64)])
def test_append_region_frontier_normal_withdrawal(tmp_path,disk,axis,count,record_property,monkeypatch):
    forbid_components(monkeypatch)
    with case(tmp_path,disk,axis,count) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        if axis=='history':
            # Committed real normal saves, not detached roots or fake archive entries.
            for n in range(count):annotation(client,start+44,'History '+str(n))
            base=client.call('state')['revision']
        old=contract(client,start);killed=withdrawn(old)
        with resources.operation():
            recipe=read_current(fixture).value(scopes.ROUTINES+f'{start:08x}')['region_storage']
        allowed=[(recipe['region']['start'],recipe['region']['end'])]+[(r['start'],r['end']) for r in recipe['readers'].values()]
        returned=copy.deepcopy(killed)
        returned['inputs']=[{'location':{'kind':'register','register':'A0','width':4},'value_kind':'abi_pointer'}]
        returned['results']=[{'kind':'identity_input','location':{'kind':'register','register':'A0','width':4},'input_index':0}]
        samples=[];actions=[]
        for phase,value in [('withdraw',killed),('identity_rejoin',returned),('identity_retract',killed),('rejoin',old)]:
            set_phase('frontier_'+phase)
            began=time.perf_counter()
            from amiga_reversing.tools.definition_append_store import AppendStore
            value_reader=AppendStore.value;foreign=[]
            def selected_value(store,key,reference,**kwargs):
                if '\x1fr\x1faccepted_source_program\x1f' in key:
                    offset=int(key.rsplit(':',1)[1],16)
                    if not any(a<=offset<b for a,b in allowed):foreign.append(offset)
                return value_reader(store,key,reference,**kwargs)
            with monkeypatch.context() as local,measured(read_sets=True,allocation_counts=True) as work:
                require_frontier(local)
                local.setattr(AppendStore,'value',selected_value)
                result=replace_contract(client,start,value);durable=time.perf_counter()-began
                rows=[client.call('inspect',expected_revision=result['revision'],source_offset=off,
                      include_outgoing_references=True) for off in (start+26,start+44)]
                usable=time.perf_counter()-began
            assert not foreign,foreign
            for row in rows:assert ('Pair_second(a2)' in str(row))==(phase in ('identity_rejoin','rejoin'))
            profile=result['job']['reconciliation'];ordinary=profile['ordinary_work']
            assert result['job']['scope']=='owned_region_storage_outputs'
            assert ordinary['whole_owner_document_materialized'] is False
            assert ordinary['affected_region_nodes']==ordinary['affected_definition_rows']==14
            assert ordinary['unrelated_region_nodes']==ordinary['unrelated_definition_rows']==0
            assert ordinary['native_allocation_instrumentation'] and ordinary['native_allocation_calls']>0
            assert ordinary['native_allocation_requested_bytes']>0
            actions.append(result['actions'][0])
            samples.append({'phase':phase,'profile':profile,'work':work,'budget_violations':violations(work),
                            'durable_seconds':durable,'usable_seconds':usable,'commit':result['commit_profile'],'unrelated_source_payloads':foreign})
            if phase=='withdraw':proof=oracle(fixture)
        with fresh_server() as (fresh,_):
            reopened=Client(fresh,fixture)
            for off in (start+26,start+44):assert 'Pair_second(a2)' in str(reopened.call('inspect',source_offset=off))
            for action in reversed(actions):reopened.call('rollback',expected_revision=reopened.call('state')['revision'],action_id=action['action_id'])
            assert reopened.call('state')['revision']==base
        record_property('append_region_frontier',json.dumps({'disk':disk,'axis':axis,'count':count,'samples':samples,
            'cold_reopen':True,'inverse':base,'oracle':proof}))
        # Existing budgets, no larger allowance for a newly supported lane.
        assert not any(s['budget_violations'] for s in samples),[s['budget_violations'] for s in samples]


@pytest.mark.parametrize('disk,shared',[(False,False),(False,True),(True,False),(True,True)])
def test_append_frontier_two_normal_clients_compose_or_refuse(tmp_path,disk,shared,monkeypatch,record_property):
    forbid_components(monkeypatch)
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        first,second=Client(origin,fixture),Client(origin,fixture)
        base=admit(first);old=contract(first,start)
        entered,release=Event(),Event();native=scopes.region_bundle;calls=[]
        def gated(*args,**kwargs):
            calls.append(1)
            if len(calls)==1:
                entered.set();assert release.wait(45),'foreground gate timed out'
            return native(*args,**kwargs)
        with patch.object(scopes,'region_bundle',gated):
            pending=replace_contract(first,start,withdrawn(old),pending=True)
            assert entered.wait(30)
            try:
                row=second.call('inspect',expected_revision=base,source_offset=start+44,
                                include_outgoing_references=True)
                assert 'Pair_second(a2)' in str(row) and not release.is_set()
                if shared:
                    # Different authored keys, REAL shared Pair input. The
                    # wider producer remains off-lock and may finish first.
                    response=second.call('interpret',expected_revision=base,
                        command_id='target.custom_struct_field.rename',context={'kind':'target'},
                        parameters={'struct_name':'Pair','offset':2,'name':'changed_shared'},
                        evidence={'reason':'Change the actual Pair field consumed by both regions.',
                                  'evidence_refs':[row['locator']['row_key']]})
                    other=second.complete(response)
                else:other=annotation(second,start+44,'Preserved while propagation is gated.')
                assert not release.is_set()
            finally:release.set()
            if shared:
                with pytest.raises(OperationRefusal,match='conflict|changed|ownership|region|dependency|contribution'):
                    first.complete(pending)
                assert first.call('state')['revision']==other['revision']
                assert 'Pair_changed_shared(a2)' in str(second.call('inspect',source_offset=start+44))
            else:
                saved=first.complete(pending)
                assert saved['job']['scope']=='owned_region_storage_outputs'
                assert saved['job']['discarded_work']==saved['job']['retried_work']==0
                row=second.call('inspect',expected_revision=saved['revision'],source_offset=start+44)
                assert 'Pair_second(a2)' not in str(row) and 'Preserved while propagation is gated.' in str(row)
                annotation(second,start+44,'Later independent note survives selective inverse.')
                inverse=second.call('rollback',expected_revision=second.call('state')['revision'],action_id=saved['actions'][0]['action_id'])
                current=second.call('inspect',expected_revision=inverse['revision'],source_offset=start+44)
                assert 'Pair_second(a2)' in str(current) and 'Later independent note survives selective inverse.' in str(current)
        record_property('frontier_clients',json.dumps({'disk':disk,'shared':shared,'foreground_completed_while_native_gated':True,
            'discard_or_compose':'refusal' if shared else 'original result composed; selective inverse retained note'}))


@pytest.mark.parametrize('damage',['reader_coverage','destination','unknown_memory'])
def test_append_frontier_must_not_certify_incomplete_or_changed_closure(tmp_path,damage,monkeypatch):
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client);old=contract(client,start)
        if damage=='reader_coverage':
            require=regions.require_region_input
            def missing(current,definition,**kw):
                if definition['start']==start+40:raise scopes.WiderAnalysisRequired('missing outside reader policy proof')
                return require(current,definition,**kw)
            monkeypatch.setattr(regions,'require_region_input',missing)
        elif damage=='destination':
            evaluate=regions.evaluate
            def changed_destination(*args,**kw):
                result=evaluate(*args,**kw)
                if args[2]['start']==start:
                    cell=copy.deepcopy(result.native['storage']['cells'][0]);cell['source_offset']+=4
                    result.native['storage']['cells'].append(cell)
                return result
            monkeypatch.setattr(regions,'evaluate',changed_destination)
        else:
            old['effects']['memory']={'state':'unknown'}
        # Prevent wider generation from masking the negative's actual refusal.
        def no_fallback(*a,**kw):raise AssertionError('regional closure refused; whole generation is required')
        monkeypatch.setattr(primary.AppendCurrent,'document',no_fallback)
        with pytest.raises(OperationRefusal,match='whole generation is required|complete|closure|unknown'):
            replace_contract(client,start,withdrawn(old))
        assert client.call('state')['revision']==base


def test_append_frontier_one_independent_frozen_raw_byte_proof(tmp_path,record_property):
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        saved=replace_contract(client,start,withdrawn(contract(client,start)))
        proof=client.call('verify',expected_revision=saved['revision'],binary_assets=True)
        assert proof['framework_exact'] and proof['exact']
        assert proof['definition_root_pin']['revision']==saved['revision']
        record_property('frontier_frozen_bytes',json.dumps(proof))


@pytest.mark.parametrize('disk',[False,True])
def test_append_frontier_entry_claims_share_keyed_epoch_and_outputs(tmp_path,disk,monkeypatch):
    from tests.test_restore_region_disk import seed_id
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        with resources.operation():before=read_current(fixture).value('source_scope_epoch')
        row=client.call('inspect',source_offset=start)
        with monkeypatch.context() as local:
            require_frontier(local)
            saved=client.complete(client.call('interpret',expected_revision=base,
                command_id='target.code.register_seed.remove',context={'kind':'target'},
                parameters={'register_seed_id':seed_id(start,'A1')},
                evidence={'reason':'Withdraw an actual joined producer input.', 'evidence_refs':[row['locator']['row_key']]}))
        assert saved['job']['scope']=='owned_region_storage_outputs'
        for off in (start+26,start+44):assert 'Pair_second(a2)' not in str(client.call('inspect',expected_revision=saved['revision'],source_offset=off,include_outgoing_references=True))
        with resources.operation():
            current=read_current(fixture);after=current.value('source_scope_epoch')
            assert after!=before and after['schema']=='accepted-routine-scope-epoch-keyed-v1'
            subtree=current.store.subtree(current.tree,primary.rk(current.owner,'policy/entry_register_seeds',''))
            assert after['primary_meaning']==subtree.meaning.hex()
        oracle(fixture)
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved.get('action',saved.get('actions',[None])[0])['action_id'])['revision']==base


@pytest.mark.parametrize('disk',[False,True])
def test_append_frontier_derives_each_exact_policy_claim_once(tmp_path,disk,monkeypatch,record_property):
    """The real producer, guard and publisher share one authenticated claim.

    Different physical roots/claims/frames remain separate obligations. Final
    extent authentication is independent and is checked by the integrity suite.
    """
    from collections import Counter
    from amiga_reversing.tools import definition_policy_records as policies
    derived=Counter();original=policies._derive_selection
    def observe(current,reads):
        tree=current.tree
        root=(tree.offset,tree.size,tree.digest.hex()) if isinstance(tree,primary.Extent) else ('prepared',id(tree))
        key=(id(resources.current()),str(current.store.data),root,current.owner,primary.digest(reads))
        derived[key]+=1
        return original(current,reads)
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client);old=contract(client,start)
        with monkeypatch.context() as local:
            local.setattr(policies,'_derive_selection',observe)
            saved=replace_contract(client,start,withdrawn(old))
            current=client.call('inspect',expected_revision=saved['revision'],source_offset=start+44,include_outgoing_references=True)
        assert 'Pair_second(a2)' not in str(current)
        record_property('exact_policy_derivations',json.dumps({'disk':disk,'derivations':sum(derived.values()),'distinct_obligations':len(derived),'max_per_obligation':max(derived.values())}))
        assert derived and max(derived.values())==1,dict(derived)


def test_append_policy_claim_identity_refuses_substitution_and_rechecks_bytes(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_policy_records as policies
    from amiga_reversing.tools.definition_append_store import AppendStore
    derived=[];derive=policies._derive_selection
    def observed(current,reads):
        derived.append((id(resources.current()),current.root_binding))
        return derive(current,reads)
    monkeypatch.setattr(policies,'_derive_selection',observed)
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation() as frame:
            current=read_current(fixture)
            reads=current.value(scopes.ROUTINES+f'{start:08x}')['region_storage']['region']['policy_inputs']['reads']
            a=policies.checked_selection(current,reads);n=len(derived)
            assert policies.checked_selection(read_current(fixture),reads) is a
            assert len(derived)==n
            # A forged/omitted positive claim cannot borrow a successful one.
            bad=copy.deepcopy(reads);bad['families']['custom_structs']['keys']['Pair']=None
            with pytest.raises(ValueError,match='dependency changed'):policies.checked_selection(current,bad)
            assert len(derived)==n+1
            # Independently rebuilt exact physical root, same logical revision.
            tree=None
            for key,value in current.store.items(current.tree):tree=current.store.changed(tree,key,value)
            pin=current.store.commit({},expected=current.root_binding,staged=tree)
            assert pin.revision==current.revision and pin!=current.root_binding
            next_current=read_current(fixture)
            b=policies.checked_selection(next_current,reads)
            assert b==a and b is not a and len(derived)==n+2
            # Genuinely changed policy on an owned prepared generation.
            before=next_current.record('policy/custom_structs','Pair');after=copy.deepcopy(before)
            after['size']+=2
            changes=primary.selected_replacement(next_current,'policy/custom_structs',[before],[after])
            staged=next_current.store.stage(changes,expected=next_current.root_binding)
            proposed=primary.AppendCurrent(next_current.store,staged,next_current.owner,next_current.store.bound_source)
            with pytest.raises(ValueError,match='dependency changed'):policies.checked_selection(proposed,reads)
            assert len(derived)==n+3
            # A successful proof is still subject to fresh consumed-byte checks.
            ref=next_current.store.find(next_current.tree,primary.rk(next_current.owner,'policy/custom_structs','Pair'))
            with next_current.store.data.open('r+b') as stream:
                stream.seek(ref.offset+ref.size-1);old=stream.read(1)
                stream.seek(ref.offset+ref.size-1);stream.write(bytes([old[0]^1]));stream.flush()
            try:
                assert policies.checked_selection(next_current,reads) is b
                with pytest.raises(ValueError,match='digest|bytes|changed'):resources.before_publish()
            finally:
                with next_current.store.data.open('r+b') as stream:
                    stream.seek(ref.offset+ref.size-1);stream.write(old);stream.flush()
        assert frame.policy_claims==[]
        with resources.operation():
            c=policies.checked_selection(read_current(fixture),reads)
            assert c==a and c is not a


def test_nonappend_mapping_keeps_existing_identity_fallback(monkeypatch):
    """Default/unknown mappings must not load the POSIX opt-in backend."""
    import builtins
    from types import MappingProxyType
    from amiga_reversing.tools import definition_components as components
    load=builtins.__import__
    def protected(name,*args,**kwargs):
        if name.endswith('definition_append_current'):
            raise AssertionError('unrelated mapping loaded append backend')
        return load(name,*args,**kwargs)
    monkeypatch.setattr(builtins,'__import__',protected)
    with pytest.raises(TypeError,match='no immutable identity'):
        components._publication_identity(MappingProxyType({'unknown':1}))
