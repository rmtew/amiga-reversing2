"""Faults against the real fresh-fixture extent/root implementation."""
import pytest
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_append_store import AppendStore
from amiga_reversing.tools.definition_root_selection import RootPin


def admitted(tmp_path):
    with resources.operation():
        store=AppendStore.create(tmp_path/'primary')
        pin=store.commit({'owner/field':{'value':1},'owner/namespace/name':{'owner':'owner'}})
    return store,pin


@pytest.mark.parametrize('phase',['data_appended','data_synced','head_written','head_synced','checked','replaced','directory_synced'])
def test_real_primary_interruption_selects_one_committed_root(tmp_path,phase):
    store,old=admitted(tmp_path)
    def cut(at):
        if at==phase:raise OSError('simulated process interruption')
    with resources.operation(),pytest.raises(OSError,match='interruption'):
        store.commit({'owner/field':{'value':2}},expected=old,gate=cut)
    with resources.operation():
        cold=AppendStore(store.root);tree=cold.resolve()
        assert cold.get(tree,'owner/field')=={'value':2 if phase in ('replaced','directory_synced') else 1}
        assert cold.get(cold.resolve(old),'owner/field')=={'value':1}
        assert not list(store.root.glob('.HEAD-*'))


@pytest.mark.parametrize('damage',['consumed','produced','truncated'])
def test_real_primary_before_check_mutation_refuses_head(tmp_path,damage):
    store,old=admitted(tmp_path);head=store.head_bytes();saved=[]
    with pytest.raises(ValueError,match='extent bytes differ'),resources.operation():
        tree=store.resolve(old);store.get(tree,'owner/field')
        def mutate(at):
            if at!='head_synced':return
            target=tree if damage=='consumed' else store.written[-1]
            with store.data.open('r+b') as f:
                f.seek(target.offset);raw=f.read(target.size);saved.append((target.offset,raw))
                if damage=='truncated':f.truncate(target.offset)
                else:f.seek(target.offset);f.write(bytes([raw[0]^1])+raw[1:])
        store.commit({'owner/field':{'value':2}},expected=old,gate=mutate)
    assert store.head_bytes()==head
    # The current and frozen readers authenticate actual data, not a remembered result.
    if damage=='consumed':
        with pytest.raises(ValueError,match='extent bytes differ'),resources.operation():
            store.get(store.resolve(old),'owner/field')


def test_real_primary_exact_pin_history_and_absence(tmp_path):
    store,first=admitted(tmp_path)
    with resources.operation():
        prior=store.resolve(first)
        second=store.commit({'owner/new':3},expected=first)
    with resources.operation():
        tree=store.resolve(second)
        assert store.get(tree,'owner/missing') is None
        assert [key for key,_ in store.items(tree,'owner/namespace/')]==['owner/namespace/name']
        assert store.get(prior,'owner/new') is None
        restored=store.commit({'owner/new':None},expected=second)
        assert restored.revision==first.revision
        rebuilt=None
        for key,value in store.items(store.resolve(restored)):rebuilt=store.changed(rebuilt,key,value)
        restored=store.commit({},expected=restored,staged=rebuilt)
        assert restored.revision==first.revision and restored.snapshot!=first.snapshot
        assert store.resolve(first.revision)==prior
        assert store.resolve(restored)!=prior
        with pytest.raises(ValueError,match='exact root mismatch'):
            store.resolve(RootPin(first.revision,second.snapshot))
        later=store.commit({'owner/final':9},expected=restored)
        cold=AppendStore(store.root)
        assert cold.resolve(first.revision)==prior and cold.resolve(first)==prior
        assert cold.pin(cold.resolve(restored))==restored
        assert cold.get(cold.resolve(later),'owner/final')==9
        detached=store.stage({'owner/new':4},expected=later)
        with pytest.raises(ValueError,match='no physical pin'):store.pin(detached)
        detached=store.seal(detached)
        with pytest.raises(ValueError,match='never committed'):store.resolve(store.pin(detached))


def test_preparation_builds_only_final_reachable_tree(tmp_path):
    store,old=admitted(tmp_path)
    with resources.operation():
        before=store.data.stat().st_size;reservations=store.work['reservations']
        first=store.stage({'owner/field':{'value':2}},expected=old)
        final=store.stage({'owner/field':{'value':3},'owner/new':4},expected=old,tree=first)
        assert store.data.stat().st_size==before,'preparation wrote an intermediate root/path'
        assert store.work['reservations']==reservations
        pin=store.commit({},expected=old,staged=final)
        assert store.get(store.resolve(pin),'owner/field')=={'value':3}


def test_structural_prefix_diff_never_reads_unchanged_payload(tmp_path,monkeypatch):
    store,old=admitted(tmp_path)
    with resources.operation():
        initial=store.commit({'source/alpha':{'opaque':'a'*3000},'source/alpine':{'opaque':'b'*3000}},expected=old)
    with resources.operation():
        a=store.resolve(initial);b=store.stage({'source/beta':{'opaque':'new'}},expected=initial)
        value=store.value;read=[]
        def observe(key,ref):
            read.append(key)
            assert not key.startswith('source/'),'diff materialized source rather than comparing authenticated leaf meaning'
            return value(key,ref)
        monkeypatch.setattr(store,'value',observe)
        assert store.diff(a,b,'source/')==['source/beta']
        assert store.diff(b,a,'source/')==['source/beta']
        assert not read


def test_two_staged_writers_charge_orphans_and_refuse_moved_root(tmp_path):
    import threading
    store,old=admitted(tmp_path);ready=threading.Barrier(2);release=threading.Event();outcomes={}
    def writer(name,wait):
        local=AppendStore(store.root)
        try:
            with resources.operation():
                draft=local.stage({'owner/'+name:name},expected=old)
                def gate(at):
                    if at=='data_synced':
                        ready.wait(5)
                        if wait:assert release.wait(5)
                outcomes[name]=local.commit({},expected=old,staged=draft,gate=gate)
        except ValueError as error:outcomes[name]=str(error)
        finally:
            outcomes[name+'_work']=dict(local.work)
            if not wait:release.set()
    a=threading.Thread(target=writer,args=('a',False));b=threading.Thread(target=writer,args=('b',True))
    a.start();b.start();a.join(10);b.join(10)
    assert not a.is_alive() and not b.is_alive()
    assert 'HEAD moved' in outcomes['b']
    assert outcomes['b_work']['abandoned_bytes']==outcomes['b_work']['written_bytes']>0
    assert outcomes['a_work']['abandoned_bytes']==0
    with resources.operation():
        cold=AppendStore(store.root);tree=cold.resolve()
        assert cold.get(tree,'owner/a')=='a' and cold.get(tree,'owner/b') is None
        assert cold.get(cold.resolve(old),'owner/a') is None


def test_shared_readset_still_rechecks_actual_bytes_and_expires(tmp_path):
    store,pin=admitted(tmp_path)
    with pytest.raises(ValueError,match='extent bytes differ'),resources.operation():
        tree=store.resolve(pin);store.get(tree,'owner/field');nodes=store.work['nodes']
        store.get(tree,'owner/field');assert store.work['nodes']==nodes
        with store.data.open('r+b') as f:
            f.seek(tree.offset);raw=f.read(1);f.seek(tree.offset);f.write(bytes([raw[0]^1]))
        # A borrow within this operation is not evidence of path currency.
        assert store.get(tree,'owner/field')=={'value':1}
    with pytest.raises(ValueError,match='extent bytes differ'),resources.operation():store.get(tree,'owner/field')


def test_ordered_routes_batch_and_diff_match_key_oracle(tmp_path):
    import random
    store,old=admitted(tmp_path);expected={'owner/field':{'value':1},'owner/namespace/name':{'owner':'owner'}}
    keys=['a','aa','a/b','a/b/c','α/one','α/two','名/key']+['x/'+str(n) for n in range(35)]
    rng=random.Random(41)
    with resources.operation():
        tree=store.resolve(old)
        for n in range(40):
            changes={rng.choice(keys):(None if rng.randrange(4)==0 else {'n':n}) for _ in range(5)}
            prior=tree;before=dict(expected);tree=store.changed_many(tree,changes)
            expected.update({k:v for k,v in changes.items() if v is not None})
            for key,v in changes.items():
                if v is None:expected.pop(key,None)
            assert dict(store.items(tree))==dict(sorted(expected.items()))
            assert store.diff(prior,tree,'a')==[k for k in sorted(before.keys()|expected.keys()) if k.startswith('a') and before.get(k)!=expected.get(k)]
            for key in keys:
                assert store.get(tree,key)==expected.get(key)
                assert store.floor(tree,key)==max((k for k in expected if k<=key),default=None)
        pin=store.commit({},expected=old,staged=tree)
    with resources.operation():assert dict(store.items(store.resolve(pin)))==expected


def test_prepared_tree_cannot_escape_or_masquerade_as_physical_pin(tmp_path):
    store,old=admitted(tmp_path)
    with resources.operation():
        draft=store.stage({'owner/new':2},expected=old)
        with pytest.raises(ValueError,match='no physical pin'):store.pin(draft)
    before=store.data.stat().st_size
    with resources.operation(),pytest.raises(ValueError,match='lifetime ended'):store.seal(draft)
    assert store.data.stat().st_size==before


@pytest.mark.parametrize('part',['offset','size','digest','meaning'])
def test_direct_ref_fields_are_independently_checked(tmp_path,part):
    from dataclasses import replace
    store,old=admitted(tmp_path)
    with resources.operation():tree=store.resolve(old)
    replacement={'offset':tree.offset+1,'size':tree.size-1,'digest':bytes(32),'meaning':bytes(32)}[part]
    wrong=replace(tree,**{part:replacement})
    with pytest.raises(ValueError),resources.operation():store.get(wrong,'owner/field')


@pytest.mark.parametrize('damage',['consumed_header','consumed_body','produced_header','produced_body'])
def test_typed_primary_actual_header_and_body_are_in_final_guard(tmp_path,damage):
    from amiga_reversing.tools.definition_append_store import PrimaryRecord
    with resources.operation():
        store=AppendStore.create(tmp_path/'typed')
        old=store.commit({'owner/cell':PrimaryRecord({'state':'complete','size':2},[1,2])})
    head=store.head_bytes()
    with pytest.raises(ValueError,match='extent bytes differ'),resources.operation():
        tree=store.resolve(old);prior=store.find(tree,'owner/cell')
        _,prior_body=store.primary_header('owner/cell',prior)
        assert store.get(tree,'owner/cell')['body']==[1,2]
        draft=store.stage({'owner/cell':PrimaryRecord({'state':'complete','size':2},[3,4])},expected=old)
        proposed=store.seal(store.find(draft,'owner/cell'))
        _,proposed_body=store.primary_header('owner/cell',proposed)
        target={'consumed_header':prior,'consumed_body':prior_body,
                'produced_header':proposed,'produced_body':proposed_body}[damage]
        def mutate(at):
            if at!='head_synced':return
            with store.data.open('r+b') as f:
                f.seek(target.offset);byte=f.read(1);f.seek(target.offset);f.write(bytes([byte[0]^1]))
        store.commit({},expected=old,staged=draft,gate=mutate)
    assert store.head_bytes()==head
    if damage.startswith('consumed'):
        with pytest.raises(ValueError,match='extent bytes differ'),resources.operation():
            cold=AppendStore(store.root);cold.get(cold.resolve(old),'owner/cell')


@pytest.mark.parametrize('part',['offset','size','digest','meaning','key','truncated'])
def test_typed_primary_forged_child_is_not_consumable(tmp_path,part):
    from dataclasses import replace
    from amiga_reversing.tools.definition_append_store import PrimaryRecord,sha,canonical
    import struct
    with resources.operation():
        store=AppendStore.create(tmp_path/'typed')
        pin=store.commit({'owner/cell':PrimaryRecord({'state':'complete'},[1,2])})
    with resources.operation():
        tree=store.resolve(pin);ref=store.find(tree,'owner/cell');header,body=store.primary_header('owner/cell',ref)
        if part in ('offset','size','digest','meaning'):
            field={'offset':body.offset+1,'size':body.size-1,'digest':bytes(32),'meaning':bytes(32)}[part]
            body=replace(body,**{part:field})
        key='owner/wrong' if part=='key' else 'owner/cell';encoded=canonical(header)
        raw=b'T'+struct.pack('>H',len(key))+key.encode()+struct.pack('>H',len(encoded))+encoded+b'1'+body.wire()
        if part=='truncated':raw=raw[:-1]
        forged=store.put(raw,sha(b'T'+key.encode()+encoded+body.meaning))
        with pytest.raises(ValueError):store.value('owner/cell',forged)


@pytest.mark.parametrize('phase',['data_appended','data_synced','head_written','head_synced','checked','replaced','directory_synced'])
def test_typed_primary_crash_retains_complete_exact_pins(tmp_path,phase):
    from amiga_reversing.tools.definition_append_store import PrimaryRecord
    with resources.operation():
        store=AppendStore.create(tmp_path/'typed')
        old=store.commit({'owner/cell':PrimaryRecord({'state':'complete'},[1,2])})
    def cut(at):
        if at==phase:raise OSError('typed interruption')
    with resources.operation(),pytest.raises(OSError,match='typed interruption'):
        store.commit({'owner/cell':PrimaryRecord({'state':'complete'},[3,4])},expected=old,gate=cut)
    with resources.operation():
        cold=AppendStore(store.root);tree=cold.resolve()
        assert cold.get(tree,'owner/cell')['body']==([3,4] if phase in ('replaced','directory_synced') else [1,2])
        assert cold.get(cold.resolve(old),'owner/cell')['body']==[1,2]
