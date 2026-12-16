"""Disposable actual-file kill test; no Restore/old-store integration."""
import json,os,subprocess,sys
from pathlib import Path
import pytest
from tests.restore_workflow.append_head_discriminator import Probe,logical

RAW=(Path(__file__).parent/'restore_workflow/two-owners.s').read_bytes()
BASE={'a':RAW[:24],'b':RAW[24:48]}
CHANGED={'a':b'changed synthetic bytes','b':BASE['b']}


def initial(tmp_path):
    p=Probe(tmp_path/'probe',create=True);proposal=p.prepare(BASE);pin=p.publish(proposal)
    return p,pin


def external_mutate(path,offset):
    # A different process and a real pre-existing writable mmap; chmod/locks
    # on the publisher do not establish immutable custody of these bytes.
    code='''import mmap,os,sys
with open(sys.argv[1],'r+b') as f:
 with mmap.mmap(f.fileno(),0) as m:
  n=int(sys.argv[2]);m[n]=m[n]^1;m.flush()
 os.fsync(f.fileno())'''
    subprocess.run([sys.executable,'-c',code,str(path),str(offset)],check=True)


def test_intact_exact_pins_and_detached_refusal(tmp_path,record_property):
    p,first=initial(tmp_path);held=Probe(p.root)
    second=p.prepare(BASE,('b','a'))
    assert second.pin[0]==first[0] and second.pin[1]!=first[1]
    with pytest.raises(ValueError,match='not committed'):Probe(p.root).open(second.pin)
    p.publish(second)
    assert Probe(p.root).open(first[0])==BASE
    assert held.open(first)==Probe(p.root).open(second.pin)==BASE
    detached=p.prepare(CHANGED)
    with pytest.raises(ValueError,match='not committed'):Probe(p.root).open(detached.pin)
    p.publish(detached)
    assert Probe(p.root).open(first[0])==BASE and Probe(p.root).open(detached.pin)==CHANGED
    # Independent literal oracle, not the producer's asserted logical label.
    import hashlib
    expected=hashlib.sha256(json.dumps({k:v.hex() for k,v in BASE.items()},sort_keys=True,separators=(',',':')).encode()).hexdigest()
    assert first[0]==expected
    record_property('intact_cost',{'scope':'three tiny file transactions; not Restore/scale/latency','cost':p.cost,'bootstrap':'empty DATA file sync+directory sync excluded','pins':[first,second.pin,detached.pin]})


@pytest.mark.parametrize('target',['consumed','staged','truncated'])
def test_external_mutation_before_check_refuses(tmp_path,target):
    p,first=initial(tmp_path);before=p.head_raw();proposal=p.prepare(CHANGED)
    old_snapshot=next(e for e in p.entries() if tuple(e['pin'])==first)
    from tests.restore_workflow.append_head_discriminator import Ref
    root=p.extent(Ref.read(old_snapshot['snapshot']))
    offset=Ref.read(root['cells']['a']).offset if target=='consumed' else proposal.snapshot.offset
    def gate(phase):
        if phase!='head_synced':return
        if target=='truncated':
            with p.data.open('r+b') as f:f.truncate(proposal.archive.offset+proposal.archive.size-1);f.flush();os.fsync(f.fileno())
        else:external_mutate(p.data,offset)
    with pytest.raises(ValueError):p.publish(proposal,gate=gate)
    assert p.head_raw()==before
    with pytest.raises(ValueError,match='not committed'):Probe(p.root).open(proposal.pin)


@pytest.mark.parametrize('phase',['data_appended','data_synced','head_written','head_synced','checked','replaced','directory_synced'])
def test_process_crash_cuts_reopen_complete_roots(tmp_path,phase):
    p,first=initial(tmp_path);durable_end=p.data.stat().st_size
    code='''import os,sys
from tests.restore_workflow.append_head_discriminator import Probe
from tests.test_append_head_discriminator import CHANGED
p=Probe(sys.argv[1]);proposal=p.prepare(CHANGED)
def crash(phase):
 if phase==sys.argv[2]:os._exit(23)
p.publish(proposal,gate=crash)
'''
    run=subprocess.run([sys.executable,'-c',code,str(p.root),phase],env={**os.environ,'PYTHONPATH':'.'})
    assert run.returncode==23
    if phase=='data_appended':
        # Explicit loss of unsynced new child bytes, not just an exception.
        with p.data.open('r+b') as f:f.truncate(durable_end)
    cold=Probe(p.root);current=tuple(json.loads(cold.head_raw())['current'])
    assert cold.open(first)==BASE
    if phase in ('replaced','directory_synced'):assert cold.open(current)==CHANGED
    else:
        assert current==first
        with pytest.raises(ValueError,match='not committed'):cold.open(logical(CHANGED))


def test_missing_data_sync_negative_is_detected_after_loss(tmp_path):
    p,first=initial(tmp_path);end=p.data.stat().st_size;proposal=p.prepare(CHANGED)
    p.publish(proposal,omit_data_sync=True) # Deliberately broken protocol.
    with p.data.open('r+b') as f:f.truncate(end)
    with pytest.raises(ValueError,match='extent bytes'):Probe(p.root).open(proposal.pin)


def test_mutation_after_final_check_must_not_be_accepted(tmp_path,record_property):
    p,first=initial(tmp_path);proposal=p.prepare(CHANGED)
    def gate(phase):
        if phase=='checked':external_mutate(p.data,proposal.snapshot.offset)
    returned=None;refusal=None
    try:returned=p.publish(proposal,gate=gate)
    except (ValueError,OSError) as error:refusal=str(error)
    actual=None
    try:actual=Probe(p.root).open(proposal.pin)
    except ValueError:pass
    record_property('after_check_counterexample',{'writer_reported_success':returned==proposal.pin,'head_names_bad_pin':tuple(json.loads(p.head_raw())['current'])==proposal.pin,'cold_reader_refused_actual_corruption':actual is None,'refusal':refusal,'scope':'mutable append-file check-to-replace race; not normal Restore qualification'})
    if returned is None:
        assert tuple(json.loads(p.head_raw())['current'])==first,'refusal cannot commit the candidate'
    else:
        assert actual==CHANGED,'publication acknowledged a root whose actual authenticated extents are corrupt'


@pytest.mark.parametrize('field',['offset','size','sha256'])
def test_wrong_extent_binding_is_not_a_valid_exact_pin(tmp_path,field):
    from dataclasses import replace
    from tests.restore_workflow.append_head_discriminator import Ref
    p,first=initial(tmp_path);entry=p.entries()[0];ref=Ref.read(entry['snapshot'])
    wrong=replace(ref,**{field:ref.offset+1 if field=='offset' else ref.size-1 if field=='size' else '0'*64})
    with pytest.raises(ValueError):Probe(p.root).snapshot(first,wrong)
    assert Probe(p.root).open(first)==BASE
