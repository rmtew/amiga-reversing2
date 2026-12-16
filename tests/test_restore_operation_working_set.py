"""Actual normal handoff: one selected typed preimage, independent final guards."""
from collections import Counter
from contextvars import ContextVar
import json
import pytest
from tests.test_restore_append_type_frontier import _active_type_lifecycle
from amiga_reversing.tools import definition_owned_program as owned,definition_region_storage as regions
from amiga_reversing.tools.definition_append_current import AppendCurrent
from amiga_reversing.tools.definition_append_store import AppendStore


@pytest.mark.parametrize('disk',[False,True])
def test_normal_active_generation_has_one_typed_preparation(tmp_path,disk,monkeypatch,record_property):
    active=ContextVar('selected_preparation_ledger',default=None);ledgers=[]
    save=regions.save;at=owned.at;publish=AppendCurrent.publish_batch;find=AppendStore.find;ranges=AppendStore.select_ranges
    working_type=getattr(owned,'AcceptedGenerationInputs',None)
    acquire=None if working_type is None else working_type.acquire
    def run(*a,**kw):
        ledger={'preparing':True,'source_heads':Counter(),'routes':Counter(),'ranges':Counter(),'working_sets':[]};ledgers.append(ledger)
        token=active.set(ledger)
        try:return save(*a,**kw)
        finally:active.reset(token)
    def source(current,offset):
        ledger=active.get()
        if ledger and ledger['preparing']:ledger['source_heads'][offset]+=1
        return at(current,offset)
    def point(store,tree,key):
        ledger=active.get()
        if ledger:ledger['routes'][(ledger['preparing'],key)]+=1
        return find(store,tree,key)
    def span(store,tree,prefixes):
        prefixes=tuple(prefixes);ledger=active.get()
        if ledger:ledger['ranges'][(ledger['preparing'],prefixes)]+=1
        return ranges(store,tree,prefixes)
    def commit(current,batch):
        ledger=active.get()
        if ledger:ledger['preparing']=False
        return publish(current,batch)
    def typed(owner,current,group,key):
        ledger=active.get()
        if ledger and all(value is not owner for value in ledger['working_sets']):ledger['working_sets'].append(owner)
        return acquire(owner,current,group,key)
    with monkeypatch.context() as local:
        local.setattr(regions,'save',run);local.setattr(owned,'at',source)
        local.setattr(AppendStore,'find',point);local.setattr(AppendStore,'select_ranges',span)
        local.setattr(AppendCurrent,'publish_batch',commit)
        if working_type is not None:local.setattr(working_type,'acquire',typed)
        _active_type_lifecycle(tmp_path,disk,'code',64,local,record_property,check_budget=False)
    first=ledgers[0]
    record_property('typed_preparation',json.dumps({'disk':disk,'source_heads':dict(first['source_heads']),
        'working_sets':[dict(value.work) for value in first['working_sets']],
        'point_requests':sum(first['routes'].values()),'distinct_point_scopes':len(first['routes']),
        'range_requests':sum(first['ranges'].values()),'distinct_range_scopes':len(first['ranges']),
        'repeated_points':[[phase,key,count] for (phase,key),count in first['routes'].items() if count>1],
        'repeated_ranges':[[phase,list(prefixes),count] for (phase,prefixes),count in first['ranges'].items() if count>1]}))
    assert max(first['source_heads'].values(),default=0)<=1,('same owned source reconstructed during preparation',dict(first['source_heads']))
    assert len(first['working_sets'])==1 and first['working_sets'][0].work['source_records']>0
    with pytest.raises(ValueError,match='lifetime'):
        first['working_sets'][0].require(first['working_sets'][0].current)


def test_typed_working_input_refuses_changed_subject_and_unowned_span(tmp_path):
    import copy
    from tests.test_restore_append_region_frontier import case,Client,admit,read_current
    from tests.restore_workflow.fixture import real_server
    from amiga_reversing.tools import definition_resources as resources,definition_type_scopes as scopes
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        admit(Client(origin,fixture))
        with resources.operation():
            current=read_current(fixture)
            frontier=current.value(scopes.PREFIX+'Pair')['region_type_frontier']
            definitions=list((frontier['regions']|frontier['input_only']).values())
            generation=regions.AffectedRegionGeneration(current,definitions);working=generation.working_set
            assert working is not None
            definition=definitions[0]
            rows=generation.units(definition['start'],definition['end']);assert rows
            with pytest.raises(ValueError,match='unowned'):
                working.at(current,len(current.raw)+2)
            with pytest.raises(ValueError,match='owner/root/lifetime'):
                working.at(read_current(fixture),definition['start'])
            changed=copy.deepcopy(definition)
            changed['policy_inputs']['reads']['families']['custom_structs']['keys']['not_a_claim']=None
            with pytest.raises(scopes.WiderAnalysisRequired,match='unowned'):
                generation.values(current,changed)
            # Portable identity alone cannot authorize a changed physical root.
            tree=current.tree;current.tree=copy.copy(tree)
            with pytest.raises(ValueError,match='owner/root/lifetime'):
                working.at(current,definition['start'])
            current.tree=tree
