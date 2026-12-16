"""One exact-root point/range claim owner; independent fresh frames stay fresh."""
import copy,json,threading
from collections import Counter
import pytest
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_append_store import AppendStore,PrimaryRecord
from tests.restore_workflow.fixture import fixture_backend,real_server
from tests.test_restore_propagation_gate import caller_entry_case
from tests.test_restore_append_region_frontier import Client,admit,oracle
from tests.test_restore_authored_identity import change
from tests.restore_workflow.scope import measured
from tests.restore_workflow.index_budget import violations


def test_exact_physical_root_has_one_claim_owner_across_handles(tmp_path):
    s=AppendStore.create(tmp_path/'store')
    with resources.operation():
        t=s.changed_many(None,{'owner/a':PrimaryRecord({'kind':'test'},{'v':1}),'owner/n/b':2})
        pin=s.commit({},staged=t)
    with resources.operation():
        t=s.resolve(pin);other=copy.copy(s)
        assert s.read_set(t) is other.read_set(t),'equivalent physical-root handles split proof ownership'
        assert s.metadata(t,'owner/a')=={'kind':'test'}
        assert other.get(t,'owner/a')['body']=={'v':1}
        assert other.get(t,'owner/missing') is None
        changed=s.stage({'owner/missing':3},expected=pin)
        assert s.get(changed,'owner/missing')==3 and s.get(t,'owner/missing') is None
        alien=AppendStore.create(tmp_path/'alien')
        with pytest.raises(ValueError):s.get(t,'owner/a',selection=alien.read_set(t))
    with resources.operation():
        assert s.get(s.resolve(pin),'owner/a')['body']=={'v':1}


def test_present_null_is_not_absent_across_shared_handles(tmp_path):
    s=AppendStore.create(tmp_path/'store');missing=object()
    with resources.operation():
        # changed_many uses None for retraction. A stored null remains a
        # distinct value at the storage boundary.
        pin=s.commit({},staged=s.leaf('owner/null',None))
    with resources.operation():
        tree=s.resolve(pin);other=copy.copy(s)
        assert s.get(tree,'owner/null',missing) is None
        assert other.get(tree,'owner/null',missing) is None
        assert other.get(tree,'owner/absent',missing) is missing


def test_shared_claims_still_check_real_bytes_and_expire(tmp_path):
    s=AppendStore.create(tmp_path/'store')
    with resources.operation():pin=s.commit({'owner/value':{'v':1}})
    with resources.operation() as frame:
        tree=s.resolve(pin);reader=s.read_set(tree)
        assert copy.copy(s).get(tree,'owner/value')=={'v':1}
        ref=reader.refs['owner/value']
        with s.data.open('r+b') as output:
            output.seek(ref.offset);raw=output.read(ref.size)
            output.seek(ref.offset);output.write(bytes([raw[0]^1])+raw[1:])
        try:
            with pytest.raises(ValueError,match='extent bytes differ'):frame.check()
        finally:
            with s.data.open('r+b') as output:output.seek(ref.offset);output.write(raw)
    with resources.operation():
        with pytest.raises(ValueError,match='lifetime'):reader.get(tree,'owner/value')
        assert s.get(s.resolve(pin),'owner/value')=={'v':1}


@pytest.mark.parametrize('disk',[False,True])
def test_normal_save_current_view_has_no_repeated_bare_point_proofs(tmp_path,disk,monkeypatch,record_property):
    local=threading.local();walks=Counter();held=[]
    get,find=AppendStore.get,AppendStore.find
    def point(store,tree,key,*args,**kw):
        prior=getattr(local,'logical',False);local.logical=True
        try:return get(store,tree,key,*args,**kw)
        finally:local.logical=prior
    def walk(store,tree,key):
        if getattr(local,'logical',False):
            frame=resources.current();held.append(frame)
            walks[frame,str(store.data),tree,key]+=1
        return find(store,tree,key)
    with fixture_backend('append-first'),caller_entry_case(tmp_path,disk,64) as (f,s),real_server() as origin:
        c=Client(origin,f);base=admit(c)
        with monkeypatch.context() as patch,measured(read_sets=True,allocation_counts=True) as work:
            patch.setattr(AppendStore,'get',point);patch.setattr(AppendStore,'find',walk)
            saved=change(c,s,'target.code.register_seed.add',{'hunk':0,'addr':s+50,'register':'A4','struct_name':'Other'})
            view=c.call('inspect',expected_revision=saved['revision'],source_offset=s+56+640,read_scope='current',include_outgoing_references=True)
        assert view['revision']==view['outgoing_references']['revision']==saved['revision']
        assert 'Other_other' in view['source_definition_row']['text'] and 'Other_other' in str(view['outgoing_references']['items'])
        oracle(f)
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base
        repeated=[{'key':key,'walks':n} for (frame,data,tree,key),n in walks.items() if n>1]
        record_property('exact_root_point_proofs',json.dumps({'disk':disk,'bare_walks':sum(walks.values()),'distinct':len(walks),'repeated':repeated,'work':work,'violations':violations(work),'ordinary':saved['job']['reconciliation']['ordinary_work']}))
        assert not repeated,repeated
        assert not violations(work),violations(work)
