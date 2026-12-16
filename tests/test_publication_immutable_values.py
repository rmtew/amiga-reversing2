"""Proofs may borrow certified immutable values, never shallow mutable wrappers."""
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_components as cc,definition_resources as resources


def test_certified_page_is_not_reboxed_at_each_proof_check():
    value=resources.freeze({'types':[{'name':str(n),'fields':[{'offset':i,'name':str(i)} for i in range(20)]} for n in range(10)]})
    original=cc._publication_identity;calls=[]
    def seen(v):calls.append(v);return original(v)
    with patch.object(cc,'_publication_identity',seen):
        a=cc._publication_identity({'page':value,'mutable':[1]})
        b=cc._publication_identity({'page':value,'mutable':[1]})
    assert a==b
    assert len(calls)<=12,'publication repeatedly boxes immutable page contents'
    assert len(calls)>0


def test_plain_and_shallow_wrapped_inputs_still_bind_exact_contents():
    for wrap in (dict,resources.FrozenDict):
        child={'value':1};value=wrap({'child':child})
        old=cc._publication_identity(value);child['value']=2
        assert old!=cc._publication_identity(value)
    for value in (resources.freeze({'bad':(object(),)}),resources.freeze({'bad':1.5})):
        with pytest.raises(TypeError):cc._publication_identity(value)


def test_certified_pages_stay_immutable_and_do_not_cross_owner_roots():
    page=resources.freeze({'value':[1,2]})
    with pytest.raises(TypeError):page['value'].append(3)
    a=cc._publication_identity({'root':'one','page':page})
    assert a!=cc._publication_identity({'root':'two','page':page})
    changed=resources.freeze({'value':[1,3]})
    assert a!=cc._publication_identity({'root':'one','page':changed})
    # Equivalent separately reconstructed pages may conservatively re-derive;
    # no pointer/token is portable proof or substituted for bytes/roots.
    copy=resources.freeze({'value':[1,2]})
    assert cc._publication_identity({'root':'one','page':copy}) is not None


def test_owned_object_readset_binds_mutation_without_reboxing_descriptors(tmp_path):
    access=cc.ObjectAccess(tmp_path)
    for n in range(100):access.add(tmp_path,{'sha256':f'{n:064x}','size':n})
    original=cc._publication_identity;calls=[]
    def seen(v):calls.append(v);return original(v)
    with patch.object(cc,'_publication_identity',seen):
        before=cc._publication_identity(access.consumed)
        assert cc._publication_identity(access.consumed)==before
    assert len(calls)==2,'publication recopies the request-owned authentication set'
    access.add(tmp_path,{'sha256':f'{0:064x}','size':0})
    assert cc._publication_identity(access.consumed)==before
    for mutate in (lambda d:d.pop(f'{1:064x}'),lambda d:d.update({f'{2:064x}':{'sha256':f'{2:064x}','size':999}}),
                   lambda d:d.clear()):
        before=cc._publication_identity(access.consumed);mutate(access.consumed)
        assert cc._publication_identity(access.consumed)!=before
    access.add(tmp_path,{'sha256':f'{3:064x}','size':3})
    with pytest.raises(TypeError):access.consumed[f'{3:064x}']['size']=4



def test_closed_page_sharing_and_request_owner_lifetime():
    import gc,sys
    page=resources.freeze({'rows':[{'value':1}]})
    assert resources.freeze(page) is page
    reference=cc._publication_identity(page)
    resources.POOL.clear();del page;gc.collect()
    assert reference[1]._owner['rows'][0]['value']==1
    with pytest.raises(TypeError):reference[1]._owner['rows'][0]['value']=2
    with pytest.raises(TypeError):reference[1]._owner._proof_frozen=False
    mutable={'value':1};shallow=resources.FrozenDict({'child':mutable})
    copied=resources.freeze(shallow);mutable['value']=2
    assert copied['child']['value']==1 and copied is not shallow
    # Certification uses an accounted object slot, not an unmetered per-page
    # attribute dictionary or a reference cycle back to the publication key.
    assert not hasattr(copied,'__dict__')
    assert resources.retained_size(copied)>=sys.getsizeof(copied)


def test_certified_owner_cannot_be_reinitialized_or_mutated_through_supported_api():
    for page, replacement in ((resources.freeze({'value':1}), {'other':2}),
                              (resources.freeze([1]), [2])):
        before=cc._publication_identity(page)
        with pytest.raises(TypeError):page.__init__(replacement)
        assert cc._publication_identity(page)==before
    owned=cc._OwnedObjectSet();key='a'*64;row={'sha256':key,'size':1}
    owned[key]=row
    with pytest.raises(TypeError):owned.__init__()
    before=cc._publication_identity(owned)
    assert owned.setdefault(key,row)==row and owned.pop('missing',None) is None
    assert before==cc._publication_identity(owned)
    for mutate in (lambda:owned.__delitem__(key),lambda:owned.__ior__({key:row}),lambda:owned.popitem()):
        before=cc._publication_identity(owned);mutate()
        assert before!=cc._publication_identity(owned)
    with pytest.raises(ValueError):owned[key]={'sha256':key,'size':True}


def test_publication_owner_memory_and_construction_cost(record_property):
    """Traced Python bytes, not allocator events or an end-user stopwatch."""
    import ast,copy,gc,statistics,subprocess,time,tracemalloc
    from tests.restore_workflow.fixture import ROOT
    from tests.test_restore_save_timeline import parent_identity_control
    text=subprocess.check_output(['git','show','67d8d127:amiga_reversing/tools/definition_resources.py'],cwd=ROOT,text=True)
    nodes=[n for n in ast.parse(text).body if getattr(n,'name',None) in ('FrozenDict','FrozenList','freeze')]
    namespace={'copy':copy}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'<parent-freeze>','exec'),namespace)
    value={'types':[{'name':str(n),'fields':[{'offset':i,'name':str(i)} for i in range(20)]} for n in range(10)]}
    report={}
    for name,freeze,identity in (('parent',namespace['freeze'],parent_identity_control()),
                                 ('candidate',resources.freeze,cc._publication_identity)):
        page=freeze(value);stack=[page];containers=0
        while stack:
            item=stack.pop()
            if isinstance(item,(dict,list)):
                containers+=1;stack.extend(item.values() if isinstance(item,dict) else item)
        row={'containers':containers,'retained_size':resources.retained_size(page)}
        for label,make in (('initial_freeze',lambda:freeze(value)),
                           ('proof_pair',lambda:(identity(page),identity(page)))):
            samples=[]
            for _ in range(7):
                gc.collect();tracemalloc.start();start=time.perf_counter();result=make()
                seconds=time.perf_counter()-start;live,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
                samples.append({'seconds':seconds,'live_traced_bytes':live,'peak_traced_bytes':peak});del result
            row[label]={'samples':samples,'median':{k:statistics.median(s[k] for s in samples) for k in samples[0]}}
        report[name]=row
    record_property('publication_memory',report)
    assert report['candidate']['containers']==report['parent']['containers']
    assert report['candidate']['proof_pair']['median']['peak_traced_bytes']<report['parent']['proof_pair']['median']['peak_traced_bytes']
    assert report['candidate']['retained_size']<=report['parent']['retained_size']
