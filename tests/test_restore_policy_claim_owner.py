"""The real producer borrows one exact selected policy/namespace frontier."""
from contextvars import ContextVar
import json
import pytest
from tests.test_restore_append_type_frontier import _active_type_lifecycle


@pytest.mark.parametrize('disk',[False,True])
def test_normal_generation_policy_claims_have_one_discovery_owner(tmp_path,disk,monkeypatch,record_property):
    from amiga_reversing.tools import definition_policy_records as policy
    from amiga_reversing.tools.definition_append_current import LogicalMap
    deriving=ContextVar('policy_discovery',default=False);independent=[];owners=[]
    derive=policy._derive_selection;point=LogicalMap.__getitem__;prefix=LogicalMap.prefix_items
    def run(*a,**kw):
        token=deriving.set(True)
        try:return derive(*a,**kw)
        finally:deriving.reset(token)
    def get(owner,key):
        if deriving.get() and owner.name.startswith('policy/'):independent.append(('point',owner.name,key))
        return point(owner,key)
    def span(owner,key):
        if deriving.get() and owner.name.startswith('policy/'):independent.append(('range',owner.name,key))
        yield from prefix(owner,key)
    with monkeypatch.context() as local:
        local.setattr(policy,'_derive_selection',run);local.setattr(LogicalMap,'__getitem__',get);local.setattr(LogicalMap,'prefix_items',span)
        if hasattr(policy,'AcceptedPolicyInputs'):
            init=policy.AcceptedPolicyInputs.__init__
            def capture(owner,*a,**kw):
                init(owner,*a,**kw);owners.append(owner)
            local.setattr(policy.AcceptedPolicyInputs,'__init__',capture)
        _active_type_lifecycle(tmp_path,disk,'code',64,local,record_property,check_budget=False)
    record_property('policy_discovery',json.dumps({'disk':disk,'independent_routes':independent,
        'owners':[dict(o.work) for o in owners]}))
    assert not independent,('selected claims discovered again by independent policy readers',independent[:12])
    assert owners and any(o.work['primary_values'] for o in owners)
    for owner in owners:
        assert owner.current is None and not owner.descriptors and not owner.values and not owner.groups
        with pytest.raises(ValueError,match='lifetime'):owner.require(owner.current)


def test_selected_claim_owner_rejects_missing_absence_alias_and_moved_root(tmp_path,monkeypatch):
    import copy
    from tests.test_restore_append_region_frontier import case,Client,admit,read_current
    from tests.restore_workflow.fixture import real_server
    from amiga_reversing.tools import definition_resources as resources,definition_policy_records as policy
    from amiga_reversing.tools import definition_generation_proof as generation,definition_type_scopes as scopes
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        admit(Client(origin,fixture))
        with resources.operation():
            current=read_current(fixture);member=current.value(scopes.PREFIX+'Pair')
            owner=generation.reader(current,member['proof_generation']['name']);owner.require(current,owner.marker)
            inputs=owner.policy_inputs;claims=owner.record['claims']['policy']
            assert policy._derive_selection(current,claims,inputs=inputs)==policy._derive_selection(current,claims)
            before=dict(inputs.work)
            policy._derive_selection(current,claims,inputs=inputs)
            assert inputs.work==before,'borrowed consumers reconstruct primary policy rows'
            bad=copy.deepcopy(claims);bad['families']['custom_structs']['keys']['unclaimed']=None
            with pytest.raises(ValueError,match='unowned'):policy._derive_selection(current,bad,inputs=inputs)
            bad=copy.deepcopy(claims);family=bad['families']['entry_register_seeds'];prefix=next(iter(family['prefixes']))
            family['prefixes'][prefix]={'invented':None}
            with pytest.raises(ValueError,match='absence changed'):policy._derive_selection(current,bad,inputs=inputs)
            key=next(k for f,k in inputs.descriptors if f=='entry_register_seeds' and inputs.descriptors[f,k] is not None and 'alias_of' in inputs.descriptors[f,k])
            saved=inputs.descriptors['entry_register_seeds',key]
            inputs.descriptors['entry_register_seeds',key]={**saved,'alias_of':'wrong-owner'}
            with pytest.raises(ValueError,match='unowned|alias|primary'):inputs.row('entry_register_seeds',key)
            inputs.descriptors['entry_register_seeds',key]=saved
            selectors={f:{'keys':[],'prefixes':[]} for f in policy.FAMILIES}
            missing=policy.AcceptedPolicyInputs(current,selectors)
            with pytest.raises(ValueError,match='unowned'):
                missing.coordinate_rows('entry_register_seeds',start,start+2)
            tree=current.tree;current.tree=copy.copy(tree)
            with pytest.raises(ValueError,match='root'):inputs.require(current)
            current.tree=tree
            with pytest.raises(ValueError,match='root'):inputs.require(read_current(fixture))


def test_normal_policy_namespace_insertion_conflicts_with_inflight_rename(tmp_path,monkeypatch):
    import threading
    from tests.test_restore_append_region_frontier import case,Client,admit
    from tests.restore_workflow.fixture import real_server,fresh_server
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import definition_region_storage as regions
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        first=Client(origin,fixture);second=Client(origin,fixture);base=admit(first)
        entered,released=threading.Event(),threading.Event();evaluate=regions.evaluate;held=[]
        def gate(*a,**kw):
            result=evaluate(*a,**kw)
            if not held:
                held.append(True);entered.set();assert released.wait(30)
            return result
        row=first.call('inspect',source_offset=start+44,expected_revision=base)
        with monkeypatch.context() as local:
            local.setattr(regions,'evaluate',gate)
            pending=first.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},
                parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Final new-name absence must be current.','evidence_refs':[row['locator']['row_key']]})
            assert entered.wait(15)
            try:
                assert 'Pair_second' in str(second.call('inspect',expected_revision=base,source_offset=start+44))
                occupied=second.complete(second.call('interpret',expected_revision=base,command_id='target.custom_struct.add',context={'kind':'target'},
                    parameters={'name':'RenamedPair','size':2,'fields':[{'name':'value','type':'WORD','size':2,'offset':0}]},
                    evidence={'reason':'A genuine independently committed namespace conflict.','evidence_refs':[row['locator']['row_key']]}))
            finally:released.set()
            with pytest.raises(OperationRefusal,match='conflict|changed|collision'):first.complete(pending)
        assert second.call('state')['revision']==occupied['revision']
        assert 'Pair_second' in str(second.call('inspect',expected_revision=occupied['revision'],source_offset=start+44))
        with fresh_server() as (fresh,_):
            cold=Client(fresh,fixture)
            assert cold.call('rollback',expected_revision=occupied['revision'],action_id=occupied['action']['action_id'])['revision']==base


def test_policy_and_source_handoffs_borrow_one_exact_root_working_set(tmp_path,monkeypatch):
    from tests.test_restore_append_region_frontier import case,Client,admit,read_current
    from tests.restore_workflow.fixture import real_server
    from amiga_reversing.tools import definition_resources as resources,definition_policy_records as policy
    from amiga_reversing.tools.definition_append_store import AppendStore
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        admit(Client(origin,fixture))
        with resources.operation():
            current=read_current(fixture)
            selectors=policy.region_selectors(start,start+2,{'Pair'},[])
            first=policy.AcceptedPolicyInputs(current,selectors)
            expected=first.row('custom_structs','Pair')
            routes=[];bodies=[];headers=[];walks=[]
            initial_reads=current.store.work['read_bytes'];initial_parsed=current.store.work['value_parse_bytes']
            select=AppendStore.select;span=AppendStore.select_ranges;value=AppendStore.value;metadata=AppendStore.primary_header;node=AppendStore.node
            def point(*a,**kw):routes.append('point');return select(*a,**kw)
            def ranges(*a,**kw):routes.append('range');return span(*a,**kw)
            def consumed(*a,**kw):bodies.append(True);return value(*a,**kw)
            def header(*a,**kw):headers.append(True);return metadata(*a,**kw)
            def visited(*a,**kw):walks.append(True);return node(*a,**kw)
            with monkeypatch.context() as local:
                local.setattr(AppendStore,'select',point);local.setattr(AppendStore,'select_ranges',ranges)
                local.setattr(AppendStore,'value',consumed);local.setattr(AppendStore,'primary_header',header);local.setattr(AppendStore,'node',visited)
                second=policy.AcceptedPolicyInputs(current,selectors)
                assert second.row('custom_structs','Pair')==expected
                assert current.record('policy/custom_structs','Pair')==expected
            assert not routes and not walks,('independent immutable handoff routing',routes,len(walks))
            assert current.store.work['read_bytes']==initial_reads
            assert current.store.work['value_parse_bytes']==initial_parsed
            # Preserve the existing typed consumer boundary: a descriptor
            # still reaches store.value rather than reusing a prior DTO.
            assert bodies
            # This is one exact-root lifetime, not a replacement for the final
            # fresh read or a capability that can survive request completion.
            resources.before_publish()
        with pytest.raises(ValueError,match='lifetime'):second.require(current)
