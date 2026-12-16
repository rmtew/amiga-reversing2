"""Connected test-only extent/root requirements; no production integration."""
import json,os,subprocess,sys
from dataclasses import replace
import pytest
from tests.restore_workflow.append_head_discriminator import IndexedProbe,Link,Ref,wire
from tests.restore_workflow.index_budget import BUDGET,violations
from tests.test_append_head_discriminator import BASE,external_mutate

A=b'main/source/0008';B=b'main/source/0010';TYPE=b'main/type/Pair'
NAME=b'main/name/new';LO=b'main/name/';HI=b'main/name0'
MIDDLE=b'main/source/000c'
INITIAL={A:BASE['a'],MIDDLE:b'untouched middle',B:BASE['b'],TYPE:b'Pair.second:word'}


def build(tmp_path,extra=0,history=0):
    p=IndexedProbe(tmp_path/'extent',create=True)
    values={**INITIAL,**{b'other/source/'+str(i).zfill(4).encode():b'unrelated opaque bytes' for i in range(extra)}}
    first=p.commit(p.prepare_edit(values))
    for i in range(history):
        p.commit(p.prepare_edit({b'history/value':str(i).encode()}))
    return p,first,values


def assert_local(*readers):
    assert not any(k.startswith(b'other/') for p in readers for k in p.payload_keys),'unrelated payload consumed'


def costs(p):return dict(p.cost)
def reset(p):
    for k in p.cost:p.cost[k]=0
    p.payload_keys=[];p.consumed={};p.written={}
    p.lock_cost={k:0 for k in p.cost}


def cap_report(p,locked):
    # Same original v27 limits, not a looser feasibility-only ceiling. Include
    # logical hashing and all bytes; no subtraction of payload or failed reads.
    row={'budget_index_hash_bytes':p.cost['hash_bytes']+p.cost['logical_hash_bytes'],
         'budget_index_parse_bytes':p.cost['parse_bytes'],
         'budget_index_written_bytes':p.cost['append_bytes'],
         'budget_point_routes':p.cost['routes'],'index_node_lookups':p.cost['nodes'],
         'budget_max_route_pages':p.cost['max_depth'],'budget_max_route_key_bytes':96,
         'filesystem_file_syncs':p.cost['data_syncs']+p.cost['head_syncs'],
         'filesystem_directory_syncs':p.cost['directory_syncs'],
         'budget_index_hash_bytes_under_lock':locked['hash_bytes']+locked['logical_hash_bytes'],
         'budget_index_parse_bytes_under_lock':locked['parse_bytes'],
         'budget_index_written_bytes_under_lock':locked['append_bytes'],
         'index_node_lookups_under_lock':locked['nodes'],
         'filesystem_file_syncs_under_lock':locked['data_syncs']+locked['head_syncs'],
         'filesystem_directory_syncs_under_lock':locked['directory_syncs'],
         'budget_head_parse_bytes':p.cost['head_read_bytes'],
         'budget_head_parse_bytes_under_lock':locked['head_read_bytes'],
         'budget_head_written_bytes':p.cost['head_bytes']}
    return row,violations({'__coverage__':{'bounded_index_budget':True},'fixture_operation':row})


@pytest.mark.parametrize('extra,history',[(0,0),(64,0),(0,64),(64,64)])
def test_cold_selected_extents_ranges_absence_and_current_cost(tmp_path,extra,history,record_property):
    p,first,values=build(tmp_path,extra,history);admission=costs(p);reset(p)
    edit=p.prepare_edit({A:b'changed public source',NAME:b'new_name'},reads=[TYPE],ranges=[(LO,HI)])
    preparation=costs(p);reset(p)
    pin=p.commit(edit);locked=dict(p.lock_cost)
    # Reopen with no cached tree, including selection through committed history.
    code='''import json,sys
from tests.restore_workflow.append_head_discriminator import IndexedProbe
from tests.test_append_extent_contract import A,LO,HI
p=IndexedProbe(sys.argv[1]);pin=tuple(json.loads(sys.argv[2]));first=tuple(json.loads(sys.argv[3]))
result={'point':p.read_point(pin,A).hex(),'absent':p.read_point(pin,b'main/name/absent'),
 'range':[(k.hex(),v.hex()) for k,v in p.read_range(pin,LO,HI)],
 'source_range':[(k.hex(),v.hex()) for k,v in p.read_range(pin,A,b'main/source/0011')],
 'old':p.read_point(first,A).hex()}
print(json.dumps({'result':result,'cost':p.cost,'payload_keys':[k.hex() for k in p.payload_keys]}))
'''
    run=subprocess.run([sys.executable,'-c',code,str(p.root),json.dumps(pin),json.dumps(first)],
        env={**os.environ,'PYTHONPATH':'.'},capture_output=True,text=True,check=True)
    answer=json.loads(run.stdout)
    assert answer['result']=={'point':b'changed public source'.hex(),'absent':None,
        'range':[[NAME.hex(),b'new_name'.hex()]],'old':values[A].hex(),
        'source_range':[[k.hex(),v.hex()] for k,v in [(A,b'changed public source'),(MIDDLE,b'untouched middle'),(B,BASE['b'])]]}
    from types import SimpleNamespace
    cold=SimpleNamespace(cost=answer['cost'],payload_keys=[bytes.fromhex(k) for k in answer['payload_keys']])
    # Real unrelated payloads exist, but no selected/current read traverses them.
    assert_local(p,cold)
    for k,v in cold.cost.items():
        if k=='max_depth':p.cost[k]=max(p.cost[k],v)
        else:p.cost[k]+=v
    for k,v in preparation.items():
        if k=='max_depth':p.cost[k]=max(p.cost[k],v)
        else:p.cost[k]+=v
    row,reds=cap_report(p,locked)
    assert reds==[],reds
    record_property('extent_cost',json.dumps({'extra':extra,'history':history,
        'admission':admission,'preparation':preparation,'commit_locked':locked,
        'cold_views':cold.cost,'total':p.cost,'v27_observed':row,'v27_reds':reds}))


def test_moved_parent_composition_dependency_absence_and_non_lifo_inverse(tmp_path):
    p,first,values=build(tmp_path)
    a=p.prepare_edit({A:b'edit A',NAME:b'new name'},reads=[TYPE],ranges=[(LO,HI)])
    b=p.prepare_edit({B:b'edit B'},reads=[TYPE])
    second=p.commit(b);third=p.commit(a) # moved parent, compatible actual claims
    assert p.read_point(third,A)==b'edit A' and p.read_point(third,B)==b'edit B'
    # Inverse A out of order retains B; then inverse B restores exact logical R.
    inverse_a=p.commit(p.prepare_edit({A:values[A],NAME:None}))
    assert p.read_point(inverse_a,NAME) is None
    assert inverse_a[0]==second[0]
    restored=p.commit(p.prepare_edit({B:values[B]}))
    assert restored[0]==first[0]
    assert IndexedProbe(p.root).read_point(first,A)==values[A]
    assert IndexedProbe(p.root).read_point(restored,A)==values[A]
    assert p.selection(first[0]).ref==p.selection(first).ref # first committed packing
    assert first[1]!=restored[1] # exact physical generations stay distinguishable
    assert IndexedProbe(p.root).selection(first).ref.sha256==first[1]
    assert IndexedProbe(p.root).selection(restored).ref.sha256==restored[1]
    with pytest.raises(ValueError,match='exact pin'):
        p.read_point((first[0],third[1]),A)
    # Accepted shared type change refuses an old dependent edit, not addresses.
    stale=p.prepare_edit({A:b'must refuse'},reads=[TYPE])
    current=p.commit(p.prepare_edit({TYPE:b'Pair.second:long'}));head=p.head_raw()
    with pytest.raises(ValueError,match='dependency conflict'):p.commit(stale)
    assert p.head_raw()==head and p.read_point(current,A)==values[A]
    # Negative namespace coverage catches an inserted name even when write
    # addresses and the previously positive type dependency remain unchanged.
    stale=p.prepare_edit({A:b'not a namespace collision bypass'},ranges=[(LO,HI)])
    p.commit(p.prepare_edit({NAME:b'claimed elsewhere'}));head=p.head_raw()
    with pytest.raises(ValueError,match='namespace conflict'):p.commit(stale)
    assert p.head_raw()==head
    absent=p.prepare_edit({b'main/other':b'no'},reads=[b'main/name/missing'])
    p.commit(p.prepare_edit({b'main/name/missing':b'now present'}))
    with pytest.raises(ValueError,match='dependency conflict'):p.commit(absent)


def test_corrupt_routes_payloads_locators_and_frozen_reads_refuse(tmp_path):
    p,first,values=build(tmp_path,64)
    root=p.selection(first);row=p.node(root)
    assert row['t']=='branch'
    for field in ('offset','size','sha256'):
        wrong=replace(root.ref,**{field:root.ref.offset+1 if field=='offset' else root.ref.size-1 if field=='size' else '0'*64})
        with pytest.raises(ValueError):p.node(Link(wrong,root.logical))
    with pytest.raises(ValueError,match='logical binding'):p.node(replace(root,logical='0'*64))
    # Trace the actual selected payload extent, not a fabricated offset.
    reset(p);assert p.read_point(first,A)==values[A]
    payload=next(r for r in p.consumed if p.extent(r).get('t')=='value' and p.extent(r).get('k')==A.hex())
    original=p.data.read_bytes()
    external_mutate(p.data,payload.offset)
    for reader in (p,IndexedProbe(p.root)):
        with pytest.raises(ValueError,match='extent bytes'):reader.read_point(first,A)
    p.data.write_bytes(original)
    # Corrupt an actual routing extent: both point and absence proofs refuse.
    external_mutate(p.data,root.ref.offset)
    with pytest.raises(ValueError,match='extent bytes'):IndexedProbe(p.root).read_point(first,A)
    with pytest.raises(ValueError,match='extent bytes'):IndexedProbe(p.root).read_point(first,b'missing')


@pytest.mark.parametrize('phase',['data_appended','data_synced','head_written','head_synced','checked','replaced','directory_synced'])
def test_indexed_atomic_root_real_process_crash_cuts(tmp_path,phase):
    p,first,values=build(tmp_path);end=p.data.stat().st_size
    code='''import os,sys
from tests.restore_workflow.append_head_discriminator import IndexedProbe
p=IndexedProbe(sys.argv[1]);edit=p.prepare_edit({b'main/source/0008':b'changed',b'main/name/new':b'name'})
def gate(phase):
 if phase==sys.argv[2]:
  pending=p.pending
  if pending is not None and pending.exists():print(pending.read_text(),flush=True)
  os._exit(23)
p.commit(edit,gate=gate)
'''
    run=subprocess.run([sys.executable,'-c',code,str(p.root),phase],env={**os.environ,'PYTHONPATH':'.'},capture_output=True,text=True)
    assert run.returncode==23,run.stderr
    if phase=='data_appended':
        with p.data.open('r+b') as f:f.truncate(end) # actual loss of unsynced tail
    cold=IndexedProbe(p.root);tree,_=cold.state();current=(tree.logical,tree.ref.sha256)
    assert cold.read_point(first,A)==values[A]
    if phase in ('replaced','directory_synced'):
        assert cold.read_point(current,A)==b'changed'
        assert cold.read_point(current,NAME)==b'name'
    else:
        assert current==first and cold.read_point(current,NAME) is None
        if run.stdout.strip():
            staged=tuple(json.loads(run.stdout)['current'])
            with pytest.raises(ValueError,match='not committed'):cold.read_point(staged,A)
            with pytest.raises(ValueError,match='not committed'):cold.read_point(staged[0],A)


@pytest.mark.parametrize('target',['staged','consumed','truncated'])
def test_before_check_corruption_refuses_and_detached_staging_is_not_history(tmp_path,target):
    p,first,_=build(tmp_path);old=p.head_raw();staged=[]
    def gate(phase):
        if phase!='head_synced':return
        staged.append(tuple(json.loads(p.pending.read_bytes())['current']))
        if target=='truncated':
            with p.data.open('r+b') as f:f.truncate(p.data.stat().st_size-1);f.flush();os.fsync(f.fileno())
        else:
            ref=next(iter(p.written if target=='staged' else p.consumed))
            external_mutate(p.data,ref.offset)
    with pytest.raises(ValueError,match='extent bytes'):
        p.commit(p.prepare_edit({A:b'detached'}),gate=gate)
    assert p.head_raw()==old
    # DATA presence and HEAD.pending do not confer committed history.
    staged=staged[0]
    if target!='consumed':
        with pytest.raises(ValueError,match='not committed'):IndexedProbe(p.root).read_point(staged,A)
        with pytest.raises(ValueError,match='not committed'):IndexedProbe(p.root).read_point(staged[0],A)
        assert IndexedProbe(p.root).read_point(first,A)==INITIAL[A]
    else:
        with pytest.raises(ValueError):IndexedProbe(p.root).read_point(first,A)


def test_budget_and_unrelated_payload_observers_are_discriminating(tmp_path):
    p,first,_=build(tmp_path,64);reset(p)
    assert p.read_point(first,b'other/source/0000')==b'unrelated opaque bytes'
    with pytest.raises(AssertionError,match='unrelated payload consumed'):assert_local(p)
    p.cost['parse_bytes']=BUDGET.parse_bytes+1
    _,errors=cap_report(p,{k:0 for k in p.cost})
    assert any('parse' in e and 'under_lock' not in e for e in errors)


def test_named_after_check_diagnostic_is_not_os_custody(tmp_path,record_property):
    p,first,_=build(tmp_path)
    def gate(phase):
        if phase=='checked':external_mutate(p.data,next(iter(p.written)).offset)
    pin=p.commit(p.prepare_edit({A:b'acknowledged before external corruption read'}),gate=gate)
    for reader in (p,IndexedProbe(p.root)):
        with pytest.raises(ValueError,match='extent bytes'):reader.read_point(pin,A)
    assert IndexedProbe(p.root).read_point(first,A)==INITIAL[A]
    record_property('named_diagnostic','after-check external mutation acknowledged; authenticated current/frozen reads refuse; NOT OS custody or stronger-v44 safety pass')


def test_key_route_and_range_bounds_are_real_refusals(tmp_path):
    p,first,_=build(tmp_path)
    with pytest.raises(ValueError,match='key bounds'):p.read_point(first,b'x'*97)
    with pytest.raises(ValueError,match='range order'):p.read_range(first,HI,LO)
    # Distinct bit positions force a long nested Patricia route, not random
    # well-distributed samples that merely happen to stay below the limit.
    old=p.head_raw()
    keys={b'x'+bytes([0])*i+b'\x01':b'public' for i in range(18)}
    with pytest.raises(ValueError,match='route bound'):p.commit(p.prepare_edit(keys))
    assert p.head_raw()==old
    assert IndexedProbe(p.root).read_point(first,A)==INITIAL[A]
    p.commit(p.prepare_edit({b'main/name/'+str(i).encode():b'n' for i in range(9)}))
    tree,_=p.state()
    with pytest.raises(ValueError,match='range result bound'):p.interval(tree,LO,HI)


@pytest.mark.parametrize('shared',[False,True])
def test_overlapping_reserved_writers_rebase_or_refuse(tmp_path,shared,record_property):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    seed,first,values=build(tmp_path)
    a,b=IndexedProbe(seed.root),IndexedProbe(seed.root)
    ea=a.prepare_edit({A:b'A staged'},reads=[TYPE])
    eb=b.prepare_edit({TYPE:b'changed shared type'} if shared else {B:b'B accepted'},reads=[TYPE])
    reserved=threading.Event();resume=threading.Event();attempts=[]
    def hold_first_reservation(ref):
        if not reserved.is_set():
            reserved.set();assert resume.wait(10),'reservation gate not released'
    a.reservation_gate=hold_first_reservation
    def gate(phase):
        if phase=='data_synced':attempts.append(a.staged_pin)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending=pool.submit(a.commit,ea,gate=gate)
        try:
            assert reserved.wait(10),'first writer did not reserve'
            # Must complete BEFORE first writer can fill its reserved hole.
            accepted_b=b.commit(eb)
            assert not pending.done() and not resume.is_set()
            assert IndexedProbe(seed.root).read_point(accepted_b,A)==values[A]
        finally:resume.set()
        if shared:
            with pytest.raises(ValueError,match='dependency conflict'):pending.result(timeout=10)
            current=accepted_b
        else:
            current=pending.result(timeout=10)
            assert a.read_point(current,A)==b'A staged'
            assert a.read_point(current,B)==b'B accepted'
    assert a.cost['retries']==1 and a.cost['abandoned_bytes']>0
    assert a.cost['reserved_bytes']==a.cost['append_bytes']
    spans=sorted([(r.offset,r.offset+r.size) for r in a.reservations+b.reservations])
    assert all(end<=start for (_,end),(start,_) in zip(spans,spans[1:])), 'overlapping reservations'
    assert attempts and attempts[0]!=current
    for selection in (attempts[0],attempts[0][0]):
        with pytest.raises(ValueError,match='not committed'):IndexedProbe(seed.root).read_point(selection,A)
    assert IndexedProbe(seed.root).read_point(first,A)==values[A]
    if shared:assert IndexedProbe(seed.root).read_point(current,A)==values[A]
    for writer in (a,b):
        assert writer.lock_cost['parse_bytes']==writer.lock_cost['append_bytes']==writer.lock_cost['nodes']==0
        assert writer.lock_cost['data_syncs']==0 and writer.lock_cost['head_syncs']<=1
        _,errors=cap_report(writer,writer.lock_cost)
        assert errors==[],errors
        assert writer.cost['reservations']<=BUDGET.mutation_paths*BUDGET.path_nodes
        assert writer.cost['reserved_bytes']<=BUDGET.write_bytes
    record_property('overlap',json.dumps({'shared':shared,'a':a.cost,'b':b.cost,
        'a_locks':a.lock_cost,'b_locks':b.lock_cost,'a_abandoned_pins':attempts[:1],
        'disjoint_reserved_extents':len(spans),'b_published_before_a_filled_reservation':True}))


@pytest.mark.parametrize('partial',[False,True])
def test_abandoned_reservation_and_partial_write_are_charged_not_reused(tmp_path,monkeypatch,partial,record_property):
    seed,first,_=build(tmp_path);old=seed.head_raw()
    failed=IndexedProbe(seed.root);pwrite=os.pwrite;calls=[]
    if partial:
        def broken(fd,raw,offset):
            if calls:raise OSError('injected partial-write failure')
            calls.append(offset)
            return pwrite(fd,raw[:len(raw)//2],offset)
        monkeypatch.setattr(os,'pwrite',broken)
    else:
        def abandon(ref):raise OSError('injected abandoned reservation')
        failed.reservation_gate=abandon
    with pytest.raises(OSError):failed.commit(failed.prepare_edit({A:b'abandoned'}))
    monkeypatch.setattr(os,'pwrite',pwrite)
    assert seed.head_raw()==old
    assert failed.cost['reserved_bytes']>0 and failed.cost['unwritten_reserved_bytes']>0
    assert failed.cost['reserved_bytes']==failed.cost['append_bytes']+failed.cost['unwritten_reserved_bytes']
    assert failed.cost['abandoned_bytes']==failed.cost['reserved_bytes']
    good=IndexedProbe(seed.root);new=good.commit(good.prepare_edit({B:b'after abandoned hole'}))
    assert min(r.offset for r in good.reservations)>=max(r.offset+r.size for r in failed.reservations)
    assert IndexedProbe(seed.root).read_point(first,A)==INITIAL[A]
    assert IndexedProbe(seed.root).read_point(new,B)==b'after abandoned hole'
    record_property('abandon',json.dumps({'partial':partial,'failed':failed.cost,'next':good.cost}))


def test_coordinated_locks_cannot_decode_serialize_or_sync_data(tmp_path,monkeypatch):
    from tests.restore_workflow import append_head_discriminator as module
    p,first,_=build(tmp_path)
    loads=module.json.loads;wire=module.wire;sync=os.fsync
    def no_decode(raw,*a,**kw):
        assert p.lock_kind is None,'JSON decode under coordinated lock'
        return loads(raw,*a,**kw)
    def no_encode(value):
        assert p.lock_kind is None,'JSON encode under coordinated lock'
        return wire(value)
    def no_bulk_sync(fd):
        if p.lock_kind is not None:assert os.fstat(fd).st_ino!=p.data.stat().st_ino,'DATA sync under publication lock'
        return sync(fd)
    monkeypatch.setattr(module.json,'loads',no_decode)
    monkeypatch.setattr(module,'wire',no_encode)
    monkeypatch.setattr(os,'fsync',no_bulk_sync)
    result=p.commit(p.prepare_edit({A:b'no locked rederivation'},reads=[TYPE]))
    assert p.read_point(result,A)==b'no locked rederivation'
    assert p.read_point(first,A)==INITIAL[A]


def test_reservation_budget_refuses_without_publishing_or_reusing_bytes(tmp_path):
    p,first,_=build(tmp_path);old=p.head_raw();reset(p)
    too_many={b'quota/'+str(i).zfill(4).encode():b'x'*1024 for i in range(100)}
    with pytest.raises(ValueError,match='reservation budget'):p.commit(p.prepare_edit(too_many))
    assert p.head_raw()==old and 0<p.cost['reserved_bytes']<=BUDGET.write_bytes
    assert p.cost['abandoned_bytes']==p.cost['reserved_bytes']
    assert p.read_point(first,A)==INITIAL[A]


def test_pending_envelope_mutation_refuses(tmp_path):
    p,first,_=build(tmp_path);old=p.head_raw()
    def gate(phase):
        if phase=='head_synced':external_mutate(p.pending,1)
    with pytest.raises(ValueError,match='pending HEAD differs'):
        p.commit(p.prepare_edit({A:b'pending envelope control'}),gate=gate)
    assert p.head_raw()==old
    assert IndexedProbe(p.root).read_point(first,A)==INITIAL[A]
    assert p.cost['abandoned_bytes']>0


def test_repeated_head_moves_have_charged_finite_retry_bound(tmp_path,record_property):
    seed,first,_=build(tmp_path);a,b=IndexedProbe(seed.root),IndexedProbe(seed.root);moves=[]
    def gate(phase):
        if phase=='data_synced':
            moves.append(b.commit(b.prepare_edit({B:str(len(moves)).encode()})))
    with pytest.raises(ValueError,match='HEAD contention retry bound'):
        a.commit(a.prepare_edit({A:b'never acknowledged'},reads=[TYPE]),gate=gate)
    assert len(moves)==a.cost['retries']==a.cost['data_syncs']==3
    assert a.cost['head_bytes']==a.cost['head_syncs']==0
    assert a.cost['abandoned_bytes']==a.cost['reserved_bytes']==a.cost['append_bytes']>0
    assert IndexedProbe(seed.root).read_point(moves[-1],A)==INITIAL[A]
    assert IndexedProbe(seed.root).read_point(first,B)==INITIAL[B]
    _,errors=cap_report(a,a.lock_cost);assert errors==[],errors
    record_property('retry_bound',json.dumps({'a':a.cost,'a_locks':a.lock_cost,'moves':len(moves)}))
