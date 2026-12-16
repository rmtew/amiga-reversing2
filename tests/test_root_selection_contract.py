"""Committed root selection is one HEAD decision, not presence of staged data."""
import json
from dataclasses import replace
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor
import pytest
from amiga_reversing.tools.definition_project_index import OwnerIndex,_digits
from tests.restore_workflow.root_selection_contract import Archive
from tests.restore_workflow.logical_snapshot_contract import Pack,Node,Pin,envelope,sha,canonical,change,lookup
from tests.test_logical_snapshot_contract import small,tree,OWNER,A,B,full_semantics


def revision(store,generation,value):
    pack=Pack(store,generation)
    return pack.seal(pack.put(Node(OWNER,7,value)))


def test_staged_root_and_staged_archive_are_not_commit_evidence(tmp_path):
    store=Archive(tmp_path);base_root=small(store,1);base=store.publish(base_root,OWNER,None)
    candidate=small(store,2,('b','a'));staged=[]
    def abort(phase):
        if phase=='selection_staged':
            staged.append(store.prepared);raise OSError('abandoned staged archive')
    with pytest.raises(OSError):store.publish(candidate,OWNER,base,fault=abort)
    orphan=Pin(candidate.logical,sha(envelope(candidate,OWNER)))
    assert staged and (tmp_path/'roots'/(orphan.snapshot+'.json')).exists()
    cold=Archive(tmp_path)
    assert cold.open(base.revision,OWNER)==base_root
    with pytest.raises(ValueError,match='never committed'):cold.open(orphan,OWNER)
    assert cold.head()==base


@pytest.mark.parametrize('phase',['root_durable','selection_staged','before_head','head_published'])
def test_atomic_archive_head_crash_boundary(tmp_path,phase):
    store=Archive(tmp_path);old=revision(store,1,b'original');base=store.publish(old,OWNER,None)
    new=revision(store,2,b'changed');wanted=Pin(new.logical,sha(envelope(new,OWNER)))
    def fail(at):
        if at==phase:raise OSError('publication crash')
    with pytest.raises(OSError):store.publish(new,OWNER,base,fault=fail)
    cold=Archive(tmp_path)
    assert cold.open(base,OWNER)==old
    if phase=='head_published':
        assert cold.head()==wanted and cold.open(wanted.revision,OWNER)==new and cold.open(wanted,OWNER)==new
    else:
        assert cold.head()==base
        with pytest.raises(ValueError,match='never committed'):cold.open(wanted.revision,OWNER)
        with pytest.raises(ValueError,match='never committed'):cold.open(wanted,OWNER)


def test_full_archive_generation_guard_prevents_aba_loss(tmp_path):
    initial=Archive(tmp_path);old=revision(initial,1,b'A');base=initial.publish(old,OWNER,None)
    background=Archive(tmp_path);staged=revision(background,3,b'C')
    entered,release=threading.Event(),threading.Event()
    def gate(phase):
        if phase=='selection_staged':entered.set();assert release.wait(5),'archive gate watchdog'
    with ThreadPoolExecutor() as pool:
        pending=pool.submit(background.publish,staged,OWNER,base,fault=gate)
        try:
            assert entered.wait(5)
            foreground=Archive(tmp_path);other=revision(foreground,2,b'B')
            b=foreground.publish(other,OWNER,base)
            a=foreground.publish(foreground.open(base,OWNER),OWNER,b)
            assert a==base,'control must return to the identical physical current pin'
        finally:release.set()
        with pytest.raises(ValueError,match='stale archive generation'):pending.result(timeout=5)
    cold=Archive(tmp_path)
    assert cold.open(base,OWNER)==old and cold.open(b,OWNER)==other
    with pytest.raises(ValueError,match='never committed'):cold.open(staged.logical,OWNER)


def test_non_lifo_logical_and_exact_frozen_selection_after_restart(tmp_path):
    store=Archive(tmp_path);root,base=tree(store)
    a=change(store,root,OWNER,6,b'authored A',generation=10);pa=store.publish(a,OWNER,base)
    b=change(store,a,OWNER,12,b'authored B',generation=11);pb=store.publish(b,OWNER,pa)
    no_a=change(store,b,OWNER,6,A,generation=12);pc=store.publish(no_a,OWNER,pb)
    cold=Archive(tmp_path);current=cold.open(pc,OWNER)
    final=change(cold,current,OWNER,12,B,generation=13);done=cold.publish(final,OWNER,pc)
    assert done.revision==base.revision and done.snapshot!=base.snapshot
    assert cold.open(base.revision,OWNER)==root  # first committed representation
    assert cold.open(done,OWNER)==final         # exact requested newer packing
    assert cold.open(base,OWNER)==root
    assert full_semantics(cold,final)=={6:A,12:B}
    frozen=cold.open(pb,OWNER)
    assert full_semantics(cold,frozen)=={6:b'authored A',12:b'authored B'}
    with pytest.raises(ValueError):cold.open(base,'overlay')


@pytest.mark.parametrize('what',['missing_index','corrupt_index','missing_root','corrupt_root','missing_pack','corrupt_pack'])
def test_missing_or_corrupt_archive_refuses_without_current_substitution(tmp_path,what):
    store=Archive(tmp_path);root=revision(store,1,b'original');old=store.publish(root,OWNER,None)
    other=revision(store,2,b'other');store.publish(other,OWNER,old)
    if what.endswith('index'):
        descriptor=json.loads((tmp_path/'HEAD').read_bytes())['archive'];path=tmp_path/'objects'/(descriptor['sha256']+'.json')
    elif what.endswith('root'):path=tmp_path/'roots'/(old.snapshot+'.json')
    else:path=tmp_path/'sets'/(root.pack+'.records')
    if what.startswith('missing'):path.unlink()
    else:
        raw=path.read_bytes();path.chmod(0o600);path.write_bytes(bytes([raw[0]^1])+raw[1:])
    cold=Archive(tmp_path)
    with pytest.raises((ValueError,OSError)):cold.open(old.revision,OWNER)
    with pytest.raises((ValueError,OSError)):cold.open(old,OWNER)


def test_changed_metadata_before_head_guard_refuses(tmp_path):
    store=Archive(tmp_path);old=revision(store,1,b'old');base=store.publish(old,OWNER,None)
    new=revision(store,2,b'new');damaged=[]
    def destroy(phase):
        if phase=='selection_staged':
            descriptor=store.prepared['archive'];path=tmp_path/'objects'/(descriptor['sha256']+'.json')
            path.unlink();damaged.append(path)
    with pytest.raises((OSError,ValueError)):store.publish(new,OWNER,base,fault=destroy)
    cold=Archive(tmp_path)
    assert damaged and cold.head()==base and cold.open(base,OWNER)==old
    with pytest.raises(ValueError,match='never committed'):cold.open(new.logical,OWNER)


def test_bounded_root_selection_as_unrelated_revisions_grow(tmp_path,record_property):
    rows=[]
    for extra in (0,8,64):
        folder=tmp_path/str(extra);store=Archive(folder)
        first=revision(store,1,b'selected frozen root');base=store.publish(first,OWNER,None);current=base
        for n in range(extra):
            root=revision(store,n+2,b'unrelated root '+n.to_bytes(4,'big'))
            current=store.publish(root,OWNER,current)
        cold=Archive(folder)
        with cold.measured_index():assert cold.open(base.revision,OWNER)==first
        lookup_work={'roots':dict(cold.work),'index':dict(cold.index_work)}
        writer=Archive(folder)
        with writer.measured_index():
            changed=revision(writer,1000,b'fixed changed root');saved=writer.publish(changed,OWNER,current)
        write_work={'roots':dict(writer.work),'index':dict(writer.index_work)}
        assert writer.open(saved.revision,OWNER)==changed and writer.open(base,OWNER)==first
        depth=len(_digits('L:'+base.revision))
        # Each lookup follows at most one fixed-length digest key, twice for
        # logical+membership. No history list or owner/child scan is admitted.
        assert lookup_work['index']['instrumented_operations']==1
        assert lookup_work['index']['node_lookups']<=2*(depth+2)
        assert lookup_work['index']['object_read_bytes']<=4*(depth+2)*1024
        assert write_work['index']['object_writes']<=4*(depth+2)
        assert write_work['index']['object_write_bytes']<=4*(depth+2)*1024
        rows.append({'unrelated_revisions':extra,'lookup':lookup_work,'publication':write_work,'digest_route_nibbles':depth})
    # Discriminating small bound versus scanning the 2*(N+1) archive entries.
    assert rows[-1]['lookup']['index']['object_read_calls']<64
    assert rows[-1]['publication']['index']['object_writes']<64
    record_property('root_archive_work',rows)


def test_cold_process_no_scan_and_only_root_pins_are_indexed(tmp_path,monkeypatch):
    import os,subprocess,sys
    store=Archive(tmp_path);old=revision(store,1,b'first');first=store.publish(old,OWNER,None)
    repacked=revision(store,2,b'first');second=store.publish(repacked,OWNER,first)
    last=revision(store,3,b'later');store.publish(last,OWNER,second)
    head=json.loads((tmp_path/'HEAD').read_bytes());entries=dict(OwnerIndex(tmp_path,head['archive']))
    assert len(entries)==5
    assert entries['L:'+first.revision]==first.wire()
    assert all(key[:2] in ('L:','S:') and len(key)==66 and set(value)=={'revision','snapshot'} for key,value in entries.items())
    script='''
import json,sys,os
from pathlib import Path
from tests.restore_workflow.root_selection_contract import Archive
from tests.restore_workflow.logical_snapshot_contract import Pin
root=Path(sys.argv[1]);logical=sys.argv[2];exact=Pin(logical,sys.argv[3]);store=Archive(root)
real=os.scandir
def no_scan(path='.'):
    candidate=Path(path)
    if candidate==root or root in candidate.parents:raise AssertionError('root/history scan')
    return real(path)
os.scandir=no_scan
canonical=store.open(logical,'main');pinned=store.open(exact,'main')
print(json.dumps({'logical':canonical.logical,'canonical_pack':canonical.pack,'exact_pack':pinned.pack,'value':store.read(pinned,'main').payload.hex()}))
'''
    result=subprocess.run([sys.executable,'-c',script,str(tmp_path),first.revision,second.snapshot],check=True,capture_output=True,text=True)
    value=json.loads(result.stdout)
    assert value['canonical_pack']==old.pack and value['exact_pack']==repacked.pack and value['value']==b'first'.hex()


@pytest.mark.parametrize('loss',['contents','names'])
def test_simulated_unsynced_archive_child_loss_detects_missing_barriers(tmp_path,loss):
    import os,stat
    from unittest.mock import patch
    outcomes=[]
    for omit in (False,True):
        folder=tmp_path/str(omit);store=Archive(folder);old=revision(store,1,b'old');base=store.publish(old,OWNER,None)
        new=revision(store,2,b'new');synced=set();named=False;omitted=[];lost=[];real=os.fsync
        def barrier(fd):
            nonlocal named
            info=os.fstat(fd);path=Path(os.readlink('/proc/self/fd/'+str(fd)))
            file=path.parent==folder/'objects' and stat.S_ISREG(info.st_mode)
            directory=path==folder/'objects' and stat.S_ISDIR(info.st_mode)
            if omit and (file if loss=='contents' else directory):omitted.append(str(path));return
            result=real(fd)
            if file:synced.add((info.st_dev,info.st_ino))
            if directory:named=True
            return result
        def power_loss(phase):
            if phase!='head_published':return
            head=json.loads((folder/'HEAD').read_bytes());path=folder/'objects'/(head['archive']['sha256']+'.json')
            info=path.stat()
            if ((info.st_dev,info.st_ino) not in synced if loss=='contents' else not named):
                lost.append(str(path))
                if loss=='contents':path.chmod(0o600);path.write_bytes(b'')
                else:path.unlink()
            raise OSError('simulated post-HEAD power loss')
        with patch.object(os,'fsync',barrier),pytest.raises(OSError):store.publish(new,OWNER,base,fault=power_loss)
        cold=Archive(folder)
        if omit:
            assert omitted and lost
            with pytest.raises((ValueError,OSError)):cold.open(new.logical,OWNER)
        else:
            assert not lost and cold.open(base,OWNER)==old and cold.open(new.logical,OWNER)==new
        outcomes.append({'omitted':omit,'loss':loss,'lost_referenced_nodes':len(lost)})
    assert outcomes[0]['lost_referenced_nodes']==0 and outcomes[1]['lost_referenced_nodes']==1
