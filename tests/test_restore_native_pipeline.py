"""Normal operation owns native scratch; accepted outputs never borrow it."""
import json
import pytest
from tests.test_restore_append_type_frontier import _active_type_lifecycle


@pytest.mark.parametrize('disk',[False,True])
def test_normal_native_generation_pipeline(tmp_path,disk,monkeypatch,record_property):
    from amiga_reversing.tools import definition_region_storage as regions
    evaluate=regions.evaluate;held=[];native=[]
    def owned(*args,**kw):
        import copy
        result=evaluate(*args,**kw)
        if native:assert native[0]==held[0],'later reset changed accepted output'
        native.append(result.native)
        if not held:held.append(copy.deepcopy(result.native))
        return result
    properties={}
    def capture(name,value):properties[name]=value;record_property(name,value)
    with monkeypatch.context() as local:
        local.setattr(regions,'evaluate',owned)
        _active_type_lifecycle(tmp_path,disk,'code',64,local,capture,check_budget=False)
    data=json.loads(properties['active_type_frontier']);work=data['profile']['ordinary_work']['native_work']
    record_property('native_pipeline',json.dumps({'disk':disk,'bundles':work,
        'total_requests':data['profile']['ordinary_work']['native_allocation_calls'],
        'total_requested_bytes':data['profile']['ordinary_work']['native_allocation_requested_bytes']}))
    assert len(work)==4 and sum(row.get('pipeline_input_builds',1) for row in work)==1
    assert [row['pipeline_epoch'] for row in work]==[1,2,3,4]
    assert data['profile']['ordinary_work']['native_allocation_calls']<=350
    assert data['profile']['ordinary_work']['native_allocation_requested_bytes']<=2768552


@pytest.mark.parametrize('stage,count',[('setup',1),('setup',4),('bundle',1),('bundle',8),('bundle',24),('bundle',60),('bundle',100),('bundle',145)])
def test_normal_pipeline_allocator_refusal_is_atomic_and_cleans_scratch(tmp_path,monkeypatch,stage,count):
    import ctypes as C
    from tests.test_restore_append_region_frontier import case,Client,admit
    from tests.restore_workflow.fixture import real_server
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import definition_type_scopes as scopes
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        before=client.call('inspect',expected_revision=base,source_offset=start+44,include_outgoing_references=True)
        invoke=scopes._NativeRegionGeneration.invoke;generate=scopes.with_region_generation;observed=[];states=[]
        def life(dll):
            value=(C.c_uint64*3)();dll.m68k_region_pipeline_lifetimes(value);return list(value)
        def operation(*args,**kwargs):
            dll=args[2]
            if stage=='setup':dll.m68k_allocation_fail_after(C.c_size_t(count))
            try:return generate(*args,**kwargs)
            finally:
                dll.m68k_allocation_fail_after(C.c_size_t(0));states.append(life(dll))
        def fail(owner,*args):
            if not observed and stage=='bundle':owner.dll.m68k_allocation_fail_after(C.c_size_t(count))
            observed.append(True)
            try:return invoke(owner,*args)
            finally:owner.dll.m68k_allocation_fail_after(C.c_size_t(0))
        def request():
            return client.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},
                parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Fault must discard the owned operation.',
                'evidence_refs':[before['locator']['row_key']]})
        with monkeypatch.context() as local:
            local.setattr(scopes._NativeRegionGeneration,'invoke',fail);local.setattr(scopes,'with_region_generation',operation)
            with pytest.raises(OperationRefusal,match='allocation failure'):client.complete(request())
        assert states and all(value[0]==value[1] and value[2]==0 for value in states)
        assert client.call('state')['revision']==base
        after=client.call('inspect',expected_revision=base,source_offset=start+44,include_outgoing_references=True)
        assert after['instructions']==before['instructions'] and after['outgoing_references']==before['outgoing_references']
        saved=client.complete(request())
        assert 'RenamedPair_second' in str(client.call('inspect',expected_revision=saved['revision'],source_offset=start+44))
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base


def test_operation_arena_reset_reuses_only_capacity_and_failed_growth_is_atomic():
    import ctypes as C
    from amiga_reversing.disasm import c_backend
    from tests.restore_workflow.fixture import ROOT
    dll=c_backend._platform_file_dll(ROOT)
    class Stats(C.Structure):
        _fields_=[(name,C.c_size_t) for name in ('current_used','peak_used','current_capacity','peak_capacity','current_block_count','total_block_count')]
    dll.arena_create.argtypes=[C.c_size_t];dll.arena_create.restype=C.c_void_p
    dll.arena_alloc.argtypes=[C.c_void_p,C.c_size_t];dll.arena_alloc.restype=C.c_void_p
    dll.arena_calloc.argtypes=[C.c_void_p,C.c_size_t,C.c_size_t];dll.arena_calloc.restype=C.c_void_p
    dll.arena_reset_reuse.argtypes=[C.c_void_p];dll.arena_destroy.argtypes=[C.c_void_p]
    dll.arena_stats.argtypes=[C.c_void_p];dll.arena_stats.restype=Stats
    arena=dll.arena_create(4096);assert arena
    try:
        sizes=[17,9000,21];addresses=[dll.arena_alloc(arena,n) for n in sizes];assert all(addresses)
        for address,n in zip(addresses,sizes):C.memset(address,0xa5,n)
        before=dll.arena_stats(arena);dll.arena_reset_reuse(arena)
        assert dll.arena_stats(arena).current_used==0
        assert dll.arena_stats(arena).current_capacity==before.current_capacity
        renewed=[dll.arena_calloc(arena,1,n) for n in sizes];assert renewed==addresses
        assert all(C.string_at(address,n)==bytes(n) for address,n in zip(renewed,sizes))
        assert dll.arena_stats(arena).total_block_count==before.total_block_count
        C.memset(renewed[0],0x37,sizes[0]);prior=dll.arena_stats(arena)
        dll.m68k_allocation_fail_after(C.c_size_t(1))
        assert not dll.arena_alloc(arena,65536)
        assert C.string_at(renewed[0],sizes[0])==b'7'*sizes[0]
        after=dll.arena_stats(arena)
        assert (after.current_used,after.current_capacity)==(prior.current_used,prior.current_capacity)
    finally:
        dll.m68k_allocation_fail_after(C.c_size_t(0));dll.m68k_allocation_clear_failure();dll.arena_destroy(arena)
