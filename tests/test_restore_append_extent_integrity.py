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
        detached=store.stage({'owner/new':4},expected=restored)
        with pytest.raises(ValueError,match='never committed'):store.resolve(store.pin(detached))
