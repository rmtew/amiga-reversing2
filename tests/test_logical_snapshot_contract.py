"""Design proof before any change to normal Restore admission or publication."""
from dataclasses import replace
import json
from pathlib import Path
import pytest
from tests.restore_workflow.logical_snapshot_contract import Store,Pack,Node,Ref,Pin,leaf,branch,lookup,change,canonical,sha

OWNER='main'
# Existing public fixture, read as frozen bytes; no re-admission/assembly.
FROZEN=(Path(__file__).parent/'restore_workflow'/'two-owners.s').read_bytes()
A=FROZEN[:24];B=FROZEN[24:48]


def small(store,generation,order=('a','b')):
    pack=Pack(store,generation);children={}
    for key in order:children[key]=pack.put(Node(OWNER,7,A if key=='a' else B))
    root=pack.put(Node(OWNER,8,b'',(children['a'],children['b'])))
    return pack.seal(root)


def tree(store,extra=0):
    root=None
    for n,(key,value) in enumerate([(6,A),(12,B)]+[(0x100000+n,b'unrelated') for n in range(extra)]):
        root=change(store,root,OWNER,key,value,generation=n+1)
    pin=store.publish(root,OWNER,None)
    return root,pin



def full_semantics(store,ref,depth=0,prefix=0):
    """Untimed complete logical oracle; no logical-ID or producer shortcut."""
    node=store.read(ref,OWNER)
    if depth==32:
        assert node.kind==1 and not node.children
        assert node.payload[:4]==prefix.to_bytes(4,'big')
        return {prefix:node.payload[4:]}
    assert node.kind==0 and node.payload==b'' and len(node.children)==2
    result={}
    for digit,child in enumerate(node.children):
        if child is not None:result.update(full_semantics(store,child,depth+1,(prefix<<1)|digit))
    return result


def assert_fixed(rows):
    for key in rows[0]['edit_readback']:
        assert len({r['edit_readback'][key] for r in rows})==1,(key,rows)


def test_logical_identity_excludes_pack_order_and_generation(tmp_path):
    store=Store(tmp_path);a=small(store,1);pin=store.publish(a,OWNER,None)
    b=small(store,2,('b','a'));new=store.publish(b,OWNER,pin)
    assert a.logical==b.logical==pin.revision==new.revision
    assert a.physical!=b.physical and a.pack!=b.pack and pin.snapshot!=new.snapshot
    assert sha(canonical(a.wire()))!=sha(canonical(b.wire())), 'old physical-root identity control did not discriminate'
    assert store.open(pin,OWNER)==a and store.open(new,OWNER)==b
    # Persisted pair, not retained builder or any logical->locator dictionary.
    restarted=Store(tmp_path)
    assert restarted.open(restarted.head(),OWNER)==b
    assert restarted.open(pin,OWNER)==a
    with pytest.raises(ValueError,match='snapshot pin'):restarted.open(pin.revision,OWNER)


@pytest.mark.parametrize('change_kind',['offset','length','digest','generation','pack','logical','wrong_owner','missing','truncate','mutate','replace_symlink'])
def test_wrong_physical_or_logical_binding_refuses(tmp_path,change_kind):
    store=Store(tmp_path);root=small(store,1);pin=store.publish(root,OWNER,None)
    if change_kind=='offset':bad=replace(root,offset=root.offset-1)
    elif change_kind=='length':bad=replace(root,length=root.length-1)
    elif change_kind=='digest':bad=replace(root,physical='0'*64)
    elif change_kind=='generation':bad=replace(root,generation=2)
    elif change_kind=='pack':bad=replace(root,pack='0'*64)
    elif change_kind=='logical':bad=replace(root,logical='0'*64)
    elif change_kind=='wrong_owner':
        with pytest.raises(ValueError):store.open(pin,'overlay')
        return
    else:
        bad=root;path=store.root/'sets'/(root.pack+'.records');raw=path.read_bytes();path.chmod(0o600)
        if change_kind=='missing':path.unlink()
        elif change_kind=='truncate':path.write_bytes(raw[:-1])
        elif change_kind=='mutate':path.write_bytes(raw[:root.offset]+bytes([raw[root.offset]^1])+raw[root.offset+1:])
        else:
            path.unlink();other=tmp_path/'other';other.write_bytes(raw);path.symlink_to(other)
    with pytest.raises((ValueError,OSError)):store.read(bad,OWNER)
    assert store.head()==pin


def test_forged_pair_and_mixed_envelope_are_not_blessed(tmp_path):
    store=Store(tmp_path);root=small(store,1);pin=store.publish(root,OWNER,None)
    node=store.read(root,OWNER);a,b=node.children
    # Same valid physical B frame; false expected logical A must fail even
    # though both the set and the physical digest are internally consistent.
    forged=replace(b,logical=a.logical)
    with pytest.raises(ValueError,match='logical binding'):store.read(forged,OWNER)
    with pytest.raises(ValueError,match='unproved child'):Pack(store,2).put(Node(OWNER,8,b'',(forged,b)))
    with pytest.raises(ValueError,match='unproved publication'):store.publish(replace(root,logical='0'*64),OWNER,pin)
    changed=Pack(store,3);wrong=changed.seal(changed.put(Node(OWNER,9,b'other meaning')))
    new=store.publish(wrong,OWNER,pin)
    with pytest.raises(ValueError,match='logical revision'):store.open(Pin(pin.revision,new.snapshot),OWNER)
    # A literal digest and an owned child are different logical universes.
    literal=Node(OWNER,8,a.logical.encode());owned=Node(OWNER,8,b'',(a,))
    assert literal.logical!=owned.logical
    assert Node(OWNER,7,b'unknown').logical!=Node(OWNER,7,b'absent').logical
    assert Node(OWNER,8,b'',(None,)).logical!=Node(OWNER,8,b'',(a,)).logical


def test_non_lifo_inverse_no_history_or_logical_locator_search(tmp_path,monkeypatch):
    store=Store(tmp_path);root,base=tree(store)
    a=change(store,root,OWNER,6,b'authored A',generation=10);a_pin=store.publish(a,OWNER,base)
    b=change(store,a,OWNER,12,b'authored B',generation=11);b_pin=store.publish(b,OWNER,a_pin)
    no_a=change(store,b,OWNER,6,A,generation=12);no_a_pin=store.publish(no_a,OWNER,b_pin)
    assert lookup(store,no_a,OWNER,6)==A and lookup(store,no_a,OWNER,12)==b'authored B'
    # Cold restart. Root envelopes may be addressed ONLY by exact snapshot ID.
    store=Store(tmp_path);current=store.open(no_a_pin,OWNER)
    real_read=Path.read_bytes
    def no_history(path):
        if path.parent.name=='roots' and path.name!=no_a_pin.snapshot+'.json':raise AssertionError('inverse searched historical root')
        return real_read(path)
    with monkeypatch.context() as guard:
        guard.setattr(Path,'read_bytes',no_history)
        final=change(store,current,OWNER,12,B,generation=13);done=store.publish(final,OWNER,no_a_pin)
    assert done.revision==base.revision and done.snapshot!=base.snapshot
    assert lookup(store,final,OWNER,6)==A and lookup(store,final,OWNER,12)==B
    assert full_semantics(store,final)=={6:A,12:B}
    assert store.open(base,OWNER)==root  # Frozen pre-edit reader still exact.
    assert {p.name for p in tmp_path.iterdir()}=={'HEAD','roots','sets','writer.lock'}
    assert all(len(p.stem)==64 for p in (tmp_path/'roots').iterdir())


@pytest.mark.parametrize('phase',['root_durable','before_head'])
def test_one_atomic_publication_crash_and_physical_stale_guard(tmp_path,phase):
    store=Store(tmp_path);old=small(store,1);pin=store.publish(old,OWNER,None)
    repacked=small(store,2,('b','a'))
    def fail(at):
        if at==phase:raise OSError('interrupted publication')
    with pytest.raises(OSError):store.publish(repacked,OWNER,pin,fault=fail)
    restart=Store(tmp_path);assert restart.head()==pin and restart.open(pin,OWNER)==old
    # Equivalent logical content still has a different physical generation.
    next_pin=restart.publish(repacked,OWNER,pin)
    assert next_pin.revision==pin.revision and next_pin.snapshot!=pin.snapshot
    with pytest.raises(ValueError,match='stale physical'):restart.publish(old,OWNER,pin)
    assert restart.open(pin,OWNER)==old


def test_fixed_coordinate_path_costs_and_smallest_record(tmp_path,record_property):
    rows=[];broad_rows=[]
    for extra in (0,8,64):
        store=Store(tmp_path/str(extra));root,pin=tree(store,extra)
        admission=dict(store.work);store.reset()
        # New instance: no retained trees or read cache. Unrelated nodes include
        # long common prefixes and live in the same owner and root generation.
        store=Store(store.root);root=store.open(pin,OWNER)
        current=change(store,root,OWNER,6,b'x',generation=1000)
        done=store.publish(current,OWNER,pin)
        assert lookup(store,current,OWNER,6)==b'x' and lookup(store,current,OWNER,12)==B
        rows.append({'unrelated':extra,'admission':admission,'edit_readback':dict(store.work)})
        # Full semantic equality is outside the measured ordinary operation.
        assert full_semantics(Store(store.root),current)=={6:b'x',12:B,**{0x100000+n:b'unrelated' for n in range(extra)}}
        broad=Store(store.root);wide_root=broad.open(done,OWNER)
        full_semantics(broad,wide_root)  # Deliberate actual whole-tree work.
        wide=change(broad,wide_root,OWNER,6,b'y',generation=1001)
        broad.publish(wide,OWNER,done)
        broad_rows.append({'unrelated':extra,'edit_readback':dict(broad.work)})
    # Exact actual work equality, no dropped counters or subtracted phases.
    assert_fixed(rows)
    with pytest.raises(AssertionError):assert_fixed(broad_rows)
    assert broad_rows[-1]['edit_readback']['record_reads']>broad_rows[0]['edit_readback']['record_reads']
    record_property('logical_snapshot_whole_walk_negative',broad_rows)
    assert rows[0]['edit_readback']['record_reads']>0
    assert rows[0]['edit_readback']['records_constructed']==33
    # Fixed slots are a measured admission/write cost of this proof model,
    # not permission to replace the current compressed index with them.
    record_property('logical_snapshot_path_work',rows)


def test_unapproved_parent_cannot_launder_wrong_child(tmp_path):
    from tests.restore_workflow.logical_snapshot_contract import HEADER,SLOT,ZERO
    store=Store(tmp_path);root=small(store,1);pin=store.publish(root,OWNER,None)
    a,b=store.read(root,OWNER).children
    # This forged parent has valid physical bytes and the SAME logical root,
    # but puts A's expected identity beside B's correct physical location.
    # It is not an approved snapshot or an accepted producer contribution.
    def slot(expected,physical):
        return SLOT.pack(2,bytes.fromhex(expected.logical),bytes.fromhex(physical.physical),physical.offset,
            physical.length,bytes.fromhex(physical.pack),physical.pack_size,physical.generation)
    raw=HEADER.pack(b'PHY1',1,len(OWNER),8,0,2)+OWNER.encode()+slot(a,b)+slot(b,b)
    identity=sha(raw);store.immutable(tmp_path/'sets'/(identity+'.records'),raw)
    unapproved=Ref(root.logical,identity,0,len(raw),identity,len(raw),1)
    decoded=store.read(unapproved,OWNER)  # Node hash alone really DOES match.
    with pytest.raises(ValueError,match='logical binding'):store.read(decoded.children[0],OWNER)
    with pytest.raises(ValueError,match='unproved child'):Pack(store,2).put(Node(OWNER,8,b'',decoded.children))
    with pytest.raises(ValueError,match='unproved publication'):store.publish(unapproved,OWNER,pin)
    assert store.head()==pin
    # A freshly self-hashed envelope is not an accepted frozen receipt/HEAD.
    from tests.restore_workflow.logical_snapshot_contract import envelope
    raw=envelope(unapproved,OWNER);snapshot=sha(raw)
    store.immutable(tmp_path/'roots'/(snapshot+'.json'),raw)
    selected=store.open(Pin(root.logical,snapshot),OWNER)
    assert not selected.proven(OWNER)
    with pytest.raises(ValueError,match='unproved child'):Pack(store,2).put(Node(OWNER,8,b'',store.read(selected,OWNER).children))


def test_41_byte_cold_selected_read_with_150000_byte_set(tmp_path,record_property):
    observations=[]
    for total in (41,150000):
        store=Store(tmp_path/str(total));pack=Pack(store,1)
        if total>41:
            payload=(FROZEN*((total//len(FROZEN))+1))[:total-41-21]
            pack.put(Node(OWNER,7,payload))
        ref=pack.seal(pack.put(Node(OWNER,7,FROZEN[:20])))
        assert ref.length==41 and ref.pack_size==total
        pin=store.publish(ref,OWNER,None);admission=dict(store.work)
        cold=Store(store.root);actual=cold.open(pin,OWNER)
        assert cold.read(actual,OWNER).payload==FROZEN[:20]
        assert cold.work['record_read_bytes']==82
        observations.append({'set_bytes':total,'logical_revision':pin.revision,'admission':admission,'cold':cold.work})
    assert observations[0]['logical_revision']==observations[1]['logical_revision']
    assert observations[0]['cold']==observations[1]['cold']
    record_property('logical_snapshot_small_record',observations)


def test_same_size_backing_replacement_refuses_active_lease(tmp_path):
    store=Store(tmp_path);ref=small(store,1);pin=store.publish(ref,OWNER,None)
    store.open(pin,OWNER)
    path=tmp_path/'sets'/(ref.pack+'.records');raw=path.read_bytes()
    replacement=tmp_path/'replacement';replacement.write_bytes(raw);replacement.replace(path)
    with pytest.raises(ValueError,match='leased set replaced'):store.read(ref,OWNER)
    assert store.head()==pin


@pytest.mark.parametrize('which',['consumed','new_child'])
def test_final_guard_rechecks_actual_read_and_new_child_sets(tmp_path,which):
    store=Store(tmp_path);old,base=tree(store)
    changed=change(store,old,OWNER,6,b'authored A',generation=10)
    selected=old if which=='consumed' else next(r for r,o in store.pending if r.offset==0)
    def mutate(phase):
        if phase!='root_durable':return
        path=tmp_path/'sets'/(selected.pack+'.records');raw=path.read_bytes();path.chmod(0o600)
        path.write_bytes(raw[:selected.offset]+bytes([raw[selected.offset]^1])+raw[selected.offset+1:])
    with pytest.raises(ValueError,match='physical extent'):store.publish(changed,OWNER,base,fault=mutate)
    assert store.head()==base


def test_frozen_envelope_refuses_self_consistent_other_generation(tmp_path):
    store=Store(tmp_path);a=small(store,1);pin=store.publish(a,OWNER,None)
    b=small(store,2,('b','a'));new=store.publish(b,OWNER,pin)
    # Replace bytes under old envelope name with another valid, logically equal
    # snapshot. A logical-only check would accept it; exact physical pin refuses.
    old=tmp_path/'roots'/(pin.snapshot+'.json');old.chmod(0o600)
    old.write_bytes((tmp_path/'roots'/(new.snapshot+'.json')).read_bytes())
    with pytest.raises(ValueError,match='root binding'):store.open(pin,OWNER)
    assert store.open(new,OWNER)==b


def test_complete_absence_unknown_removal_and_rejoin_identity(tmp_path):
    store=Store(tmp_path);root,pin=tree(store)
    assert lookup(store,root,OWNER,7) is None
    unknown=change(store,root,OWNER,7,b'unknown',generation=10)
    unknown_pin=store.publish(unknown,OWNER,pin)
    assert lookup(store,unknown,OWNER,7)==b'unknown'
    assert unknown_pin.revision!=pin.revision
    removed=change(store,unknown,OWNER,7,None,generation=11)
    removed_pin=store.publish(removed,OWNER,unknown_pin)
    assert lookup(store,removed,OWNER,7) is None
    assert removed_pin.revision==pin.revision
    rejoined=change(store,removed,OWNER,7,b'unknown',generation=12)
    joined_pin=store.publish(rejoined,OWNER,removed_pin)
    assert joined_pin.revision==unknown_pin.revision
    assert full_semantics(store,rejoined)=={6:A,7:b'unknown',12:B}


def test_reader_progress_while_repack_staging_is_held(tmp_path):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    store=Store(tmp_path);old=small(store,1);pin=store.publish(old,OWNER,None)
    reader=Store(tmp_path);held=reader.open(pin,OWNER)
    writer=Store(tmp_path);new=small(writer,2,('b','a'))
    staged,release=threading.Event(),threading.Event()
    def gate(phase):
        if phase=='root_durable':
            staged.set();assert release.wait(5),'repack gate watchdog'
    with ThreadPoolExecutor() as pool:
        pending=pool.submit(writer.publish,new,OWNER,pin,fault=gate)
        try:
            assert staged.wait(5),'actual root staging not reached'
            assert reader.read(reader.read(held,OWNER).children[0],OWNER).payload==A
            assert reader.head()==pin and not release.is_set()
        finally:release.set()
        after=pending.result(timeout=5)
    assert after.revision==pin.revision and after.snapshot!=pin.snapshot
    assert reader.read(reader.read(held,OWNER).children[0],OWNER).payload==A
    assert reader.head()==after


def test_existing_revision_only_frozen_selection_contract(tmp_path):
    """Unqualified model integration gate; preserve normal revision-only export.

    tests/test_restore_staged_publication.py exercises this with actual normal
    raw/disk export(revision=first['revision']). No session locator cache can
    stand in for its durable cold selection contract.
    """
    from tests.restore_workflow.root_selection_contract import Archive
    store=Archive(tmp_path);old=small(store,1);before=store.publish(old,OWNER,None)
    repacked=small(store,2,('b','a'));new=store.publish(repacked,OWNER,before)
    cold=Archive(tmp_path)
    selected=cold.open(before.revision,OWNER)
    assert selected.physical==old.physical and selected.pack==old.pack
    assert cold.open(new,OWNER)==repacked and cold.open(before,OWNER)==old
    assert selected.logical==before.revision
    assert cold.read(cold.read(selected,OWNER).children[0],OWNER).payload==A
