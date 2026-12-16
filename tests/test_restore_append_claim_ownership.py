"""Kill controls for the primary typed family handoff, not a new backend.

These exercise the existing canonical writer/value/guard seams on disposable
public bytes. Passing them rejects the local shortcuts; no alternative layout
or normal workflow qualification is implied.
"""
import copy,json
import pytest
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools import definition_append_current as primary
from amiga_reversing.tools.definition_append_store import AppendStore,canonical,sha
from tests.test_restore_append_region_frontier import case,Client,admit,read_current
from tests.restore_workflow.fixture import real_server


@pytest.mark.parametrize('disk',[False,True])
def test_primary_claim_writer_requires_retained_source_identity(tmp_path,disk,record_property):
    """A body's bytes alone cannot be the authoritative source-slot claim."""
    with case(tmp_path,disk,'code',64) as (fixture,start),real_server() as origin:
        admit(Client(origin,fixture))
        with resources.operation():
            current=read_current(fixture);name='accepted_source_program'
            key=f'00000000:{start+26:08x}'
            value=current.record(name,key)
            before=current.store.get(current.tree,primary.mk(current.owner,name,key))
            assert value[3]==1 and set(before['source_symbol_rows'])=={f'1:{n}' for n in range(4)}
            # Operand three is reserved even where no emitted operand uses it.
            # It is a producer-owned stable slot, not an ordinal inferred from
            # whichever subset of expressions a reader happened to load.
            assert not any(e['kind']==1 and e.get('operand_index',0)==3 for e in value[5])
            other=copy.deepcopy(before)
            other['source_symbol_rows']['1:3']=max(before['source_symbol_rows'].values())+100
            first=primary.group_values(current.owner,name,[value],'cells',metadata={key:before})
            second=primary.group_values(current.owner,name,[value],'cells',metadata={key:other})
            assert first[primary.rk(current.owner,name,key)]==second[primary.rk(current.owner,name,key)]
            assert first[primary.mk(current.owner,name,key)]!=second[primary.mk(current.owner,name,key)]
            record_property('primary_source_claim',json.dumps({'disk':disk,'source_key':key,
                'body_bytes':len(canonical(value)),'metadata_bytes':len(canonical(before)),
                'result':'writer retains meaningful claim state not reconstructible from body alone'}))


@pytest.mark.parametrize('disk',[False,True])
def test_inlined_primary_claim_forces_cold_body_read(tmp_path,disk,record_property):
    """Reject solving metadata ownership by putting its whole body in V."""
    with case(tmp_path,disk,'code',64) as (fixture,start),real_server() as origin:
        admit(Client(origin,fixture))
        with resources.operation():
            current=read_current(fixture);name='accepted_source_dependencies'
            key=f'00000000:{start+26:08x}'
            metadata=current.store.get(current.tree,primary.mk(current.owner,name,key))
            body=current.record(name,key)
            paired={'claim':metadata,'body':body}
            probe=AppendStore.create(tmp_path/'inline-probe')
            pin=probe.commit({'claim/value':paired})
        with resources.operation():
            cold=AppendStore(probe.root);tree=cold.resolve(pin)
            ref=cold.find(tree,'claim/value');before=cold.work['read_bytes']
            actual=cold.value('claim/value',ref)['claim']
            read=cold.work['read_bytes']-before
            assert actual==metadata
            assert read==ref.size and read>len(canonical(metadata))+len(canonical(body))
            assert any(span[1:]==(ref.offset,ref.size) for span in resources.current().extents)
            record_property('inline_claim_cost',json.dumps({'disk':disk,'metadata_bytes':len(canonical(metadata)),
                'body_bytes':len(canonical(body)),'actual_metadata_only_read_bytes':read,
                'result':'current V codec authenticates and parses entire body for claim-only access'}))


def test_json_child_reference_is_not_a_logical_family_root(tmp_path):
    """Physical placement cannot enter the canonical logical claim identity."""
    with resources.operation():
        store=AppendStore.create(tmp_path/'physical-probe')
        raw=canonical({'owned':'same public source body'})
        a=store.put(raw,sha(raw));b=store.put(raw,sha(raw))
        assert a.meaning==b.meaning and a.digest==b.digest and a.offset!=b.offset
        left=store.stage({'family':{'claim':{'state':'complete'},'body':a.row()}},tree=None)
        right=store.stage({'family':{'claim':{'state':'complete'},'body':b.row()}},tree=None)
        assert left.meaning!=right.meaning,'test no longer exposes physical JSON coupling'


def test_json_child_reference_does_not_register_owned_fresh_bytes(tmp_path):
    """A typed child codec/guard is necessary; a JSON wrapper is not custody.

    The current format does not interpret a JSON string as a child reference.
    This intentionally demonstrates an INVALID proposed encoding, not a
    production safety regression or permission to accept such a family.
    """
    with resources.operation():
        store=AppendStore.create(tmp_path/'custody-probe')
        raw=canonical({'owned':'public body'})
        child=store.put(raw,sha(raw))
    with store.data.open('r+b') as stream:
        stream.seek(child.offset);stream.write(bytes([raw[0]^1])+raw[1:]);stream.flush()
    with resources.operation():
        # No current semantic child decoder exists for this ordinary JSON.
        # Its bytes are durable/authenticated, but the alleged child is absent
        # from the new publication frame's final consumed-byte guard.
        pin=store.commit({'family':{'body':child.row()}})
        assert not any(span[1:]==(child.offset,child.size) for span in resources.current().extents)
    with resources.operation(),pytest.raises(ValueError,match='extent bytes differ'):
        store.read(child)
    with resources.operation():
        assert store.get(store.resolve(pin),'family')=={'body':child.row()}


@pytest.mark.parametrize('disk',[False,True])
def test_local_reader_fusion_needs_primary_writer_and_family_identity(tmp_path,disk,monkeypatch,record_property):
    """Charge real normal calls; zero-cost metadata removal still loses.

    Counts are a candidate kill screen. No access is skipped or reclassified,
    and the original work observer independently charges every call.
    """
    import collections,contextvars,sys
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import BUDGET
    get,node=AppendStore.get,AppendStore.node
    active=contextvars.ContextVar('claim_cost_get',default=None)
    counts=collections.Counter();nodes=collections.Counter()
    def caller():
        frame=sys._getframe(2)
        while frame and (frame.f_code.co_filename==__file__ or frame.f_code.co_filename.endswith('/scope.py')):
            frame=frame.f_back
        return frame.f_code if frame is not None else None
    def consumed(store,tree,key,*args,**kwargs):
        role=key.split(primary.SEP)[1] if primary.SEP in key else 'root'
        origin=caller()
        logical=origin is not None and origin.co_name=='__getitem__' and origin.co_filename.endswith('/definition_append_current.py')
        label=('logical_map' if logical else 'other',role)
        counts[label]+=1;token=active.set(label)
        try:return get(store,tree,key,*args,**kwargs)
        finally:active.reset(token)
    def walked(store,ref):
        nodes[active.get()]+=1
        return node(store,ref)
    with case(tmp_path,disk,'code',64) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        row=client.call('inspect',source_offset=start+44,expected_revision=base)
        with monkeypatch.context() as patch:
            patch.setattr(AppendStore,'get',consumed);patch.setattr(AppendStore,'node',walked)
            with measured(read_sets=True,allocation_counts=True) as observed:
                set_phase('primary_claim_save')
                saved=client.complete(client.call('interpret',expected_revision=base,
                    command_id='target.custom_struct.rename',context={'kind':'target'},
                    parameters={'previous_name':'Pair','name':'RenamedPair'},
                    evidence={'reason':'Measure canonical primary handoff before altering storage.',
                              'evidence_refs':[row['locator']['row_key']]}))
                set_phase('primary_claim_current')
                for offset in (start-34,start+26,start+44,start+50):
                    view=client.call('inspect',source_offset=offset,expected_revision=saved['revision'],include_outgoing_references=True)
                    assert 'RenamedPair_second' in str(view)
        actual_nodes=sum(nodes.values())
        ranges=sum(values.get('budget_range_routes',0) for phase,values in observed.items() if not phase.startswith('__'))
        actual_routes=sum(counts.values())+ranges
        ideal={'nodes':actual_nodes-nodes['logical_map','m'],
               'routes':actual_routes-counts['logical_map','m']}
        record_property('primary_claim_route_screen',json.dumps({'disk':disk,
            'actual_nodes':actual_nodes,'actual_routes':actual_routes,'range_obligations':ranges,
            'get_calls':[{'consumer':k[0],'role':k[1],'calls':v,'nodes':nodes[k]} for k,v in counts.items()],
            'nodes_outside_get':nodes[None],
            'ideal_zero_cost_logical_map_m_removal':ideal,
            'status':'local metadata-reader fusion rejected; family identity and writer checks remain'}))
        assert ideal['nodes']>BUDGET.nodes and ideal['routes']>BUDGET.routes
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base
