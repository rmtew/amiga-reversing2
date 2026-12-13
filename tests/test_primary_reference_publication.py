"""Shared producer -> reference -> object adapter -> actual final guard."""
from dataclasses import replace
import hashlib
import os
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools import definition_primary_references as primary


def produce(root):
    producer=primary.Producer(root,generation=3)
    leaf=producer.put({'key':'selected','value':3})
    parent=producer.put({'next':leaf})
    producer.put({'key':'unrelated','value':''.join(hashlib.sha256(str(n).encode()).hexdigest() for n in range(4096))})
    producer.seal()
    return producer,leaf,parent


def test_primary_reference_passes_shared_object_and_final_guard(tmp_path,record_property):
    producer,leaf,parent=produce(tmp_path)
    observed=[];hashed=resources.content_hash
    def count(raw,path=None,**kw):
        if path is not None and str(path).endswith('.records'):observed.append((kw.get('category'),len(raw)))
        return hashed(raw,path,**kw)
    with resources.operation() as frame,patch.object(resources,'content_hash',count):
        with cc.object_access(tmp_path) as access:
            value=cc._read(tmp_path,{'sha256':parent,'size':parent.logical_size})
            assert type(value['next']) is primary.Identity
            assert value['next']==leaf
            assert cc._read(tmp_path,{'sha256':value['next'],'size':leaf.logical_size})=={'key':'selected','value':3}
            access.bind_publication(tmp_path)
            resources.before_publish()
        assert frame.published_generation==frame.generation
        assert len(frame.extents)==2 and all(row[2]=='tool-source' for row in frame.files.values())
    # Exact addressed frames, twice (consumption + final authentication), with
    # no complete-set scan or tool/media authentication shortcut.
    physical=[size for category,size in observed if category!='primary-logical']
    assert physical==[parent.address.length,leaf.address.length]*2
    assert [size for category,size in observed if category=='primary-logical']==[]
    assert max(physical)<producer.set_size//10
    record_property('primary_final_guard',{'selected_bytes':sum(physical),'logical_hash_bytes':parent.logical_size+leaf.logical_size,'set_bytes':producer.set_size,'whole_set_reads':0})


@pytest.mark.parametrize('change',['offset','length','digest','generation'])
def test_primary_reference_wrong_address_refuses(tmp_path,change):
    _,leaf,parent=produce(tmp_path);a=parent.address
    if change=='offset':a=replace(a,offset=a.offset+1,length=a.length-1)
    elif change=='length':a=replace(a,length=a.length-1)
    elif change=='digest':a=replace(a,sha256='0'*64)
    else:a=replace(a,generation=a.generation+1)
    wrong=primary.Identity(str(parent),parent.logical_size,a)
    with resources.operation(),pytest.raises(ValueError):cc._read(tmp_path,{'sha256':wrong,'size':wrong.logical_size})


@pytest.mark.parametrize('change',['mutate','replace','missing'])
def test_primary_reference_final_guard_rechecks_consumed_bytes(tmp_path,change):
    _,leaf,_=produce(tmp_path);path=primary.path(tmp_path,leaf.address)
    with pytest.raises((ValueError,OSError)),resources.operation():
        assert cc._read(tmp_path,{'sha256':leaf,'size':leaf.logical_size})['value']==3
        original=path.read_bytes();path.chmod(0o600)
        if change=='mutate':
            with path.open('r+b') as out:out.seek(leaf.address.offset);out.write(bytes([original[leaf.address.offset]^1]))
        elif change=='replace':
            other=tmp_path/'replacement';other.write_bytes(original);os.replace(other,path)
        else:path.unlink()
        resources.before_publish()


@pytest.mark.parametrize('change',['unsealed','missing','changed_generation'])
def test_primary_owned_output_is_not_a_consumed_input_shortcut(tmp_path,change):
    with pytest.raises((ValueError,KeyError)),resources.operation() as frame:
        producer=primary.Producer(tmp_path,generation=4);identity=producer.put({'owned':True})
        frame.own_primary(identity)
        if change!='unsealed':producer.seal()
        if change=='missing':producer.entries.pop(identity.binding.entry)
        if change=='changed_generation':producer.generation+=1
        resources.before_publish()


def test_primary_index_root_survives_cold_serialization_and_releases_producer(tmp_path):
    import gc,json,weakref
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    with resources.operation() as frame:
        primary.bind_root(tmp_path)
        index=OwnerIndex.create(tmp_path,{'a':1,'b':2,'z':9})
        index=index.changed({'c':3})
        producer=frame.primary_producers[tmp_path.absolute()];held=weakref.ref(producer)
        primary.seal(tmp_path)
        assert not producer._values and not producer.data
        incoming=json.loads(json.dumps(primary.wire(index.descriptor)))
        resources.before_publish()
    del producer,frame,index;gc.collect()
    assert held() is None
    with resources.operation():
        index=OwnerIndex(tmp_path,primary.unwire(incoming))
        assert dict(index)=={'a':1,'b':2,'c':3,'z':9}
        assert 'absent' not in index
        resources.before_publish()


def test_forged_logical_physical_pair_cannot_be_attested_by_a_producer(tmp_path):
    _,leaf,_=produce(tmp_path)
    forged=primary.Identity('0'*64,leaf.logical_size,leaf.address)
    with resources.operation(),pytest.raises(ValueError,match='complete checked admission'):
        primary.Producer(tmp_path).put({'reference':forged})
    with pytest.raises(ValueError,match='unattested primary root reference'):
        primary.wire({'sha256':forged})


def test_decoded_value_reuse_does_not_bless_a_different_logical_claim(tmp_path):
    _,leaf,_=produce(tmp_path)
    with resources.operation():
        assert primary.read(tmp_path,leaf)['value']==3
        forged=primary.Identity('0'*64,leaf.logical_size,leaf.address)
        with pytest.raises(ValueError,match='logical content differs'):primary.read(tmp_path,forged)


def test_producer_snapshots_mutable_input_before_both_encodings(tmp_path):
    value={'field':[1,2]};producer=primary.Producer(tmp_path)
    identity=producer.put(value);value['field'][0]=99;producer.seal()
    with resources.operation():assert primary.read(tmp_path,identity)=={'field':[1,2]}


def test_equal_logical_bytes_do_not_merge_distinct_reference_universes(tmp_path):
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    with resources.operation() as frame:
        primary.bind_root(tmp_path)
        index=OwnerIndex.create(tmp_path,{'a':1,'b':2})
        plain={'next':str(index.descriptor['sha256'])}
        typed={'next':index.descriptor['sha256']}
        producer=frame.primary_producers[tmp_path.absolute()]
        a=producer.put(plain);b=producer.put(typed)
        assert a==b and a.binding.entry!=b.binding.entry
        producer.seal()
        assert type(primary.read(tmp_path,a)['next']) is str
        assert type(primary.read(tmp_path,b)['next']) is primary.Identity


@pytest.mark.parametrize('category,value',[
    ('index',{'run':'1','next':'0'*64}),
    ('owner-metadata',{'kind':'value','object':{'sha256':'0'*64,'size':12}}),
    ('owner-metadata',{'kind':'paged-list','chunks':{'index':{'sha256':'0'*64,'size':12}}}),
    ('input-index',{'schema':'restore-indexed-inputs-v2','members':{'sha256':'0'*64,'size':12}}),
])
def test_primary_producer_rejects_unowned_reference_roles(tmp_path,category,value):
    with pytest.raises(ValueError,match='(ownership|owned)'):
        primary.Producer(tmp_path).put(value,category=category)


def test_identical_concurrent_sets_do_not_replace_an_active_reader(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    gate=threading.Barrier(2)
    def make():
        producer=primary.Producer(tmp_path)
        identity=producer.put({'same':'immutable'})
        # Both have complete fsynced data before the atomic name race.
        def held(phase):
            if phase=='primary_data_durable':gate.wait(timeout=5)
        producer.seal(fault=held)
        return identity
    with ThreadPoolExecutor(max_workers=2) as pool:
        a,b=list(pool.map(lambda _:make(),range(2)))
    assert a.address==b.address
    with resources.operation():
        assert primary.read(tmp_path,a)=={'same':'immutable'}
        original=primary.path(tmp_path,a.address).stat().st_ino
        producer=primary.Producer(tmp_path);producer.put({'same':'immutable'});producer.seal()
        assert primary.path(tmp_path,a.address).stat().st_ino==original
        resources.before_publish()
