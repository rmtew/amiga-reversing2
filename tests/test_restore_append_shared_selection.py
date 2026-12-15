"""One authenticated path frontier, separate skippable proof and value reads."""
import collections,json
import pytest
from tests.test_restore_append_region_frontier import case,Client,admit,read_current
from tests.restore_workflow.fixture import real_server
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools import definition_append_current as primary
from amiga_reversing.tools.definition_append_store import AppendStore


def test_operation_read_owner_shares_real_point_range_and_order_proofs(tmp_path,monkeypatch):
    from amiga_reversing.tools.definition_append_store import PrimaryRecord
    with resources.operation():
        store=AppendStore.create(tmp_path/'primary')
        pin=store.commit({'owner/a':PrimaryRecord({'state':'complete'},[1]),
            'owner/c':PrimaryRecord({'state':'complete-empty'},[]),
            'unrelated/payload':PrimaryRecord({'state':'unknown'},['must not read'])})
    with resources.operation():
        tree=store.resolve(pin);reads=store.read_set(tree)
        assert reads is store.read_set(tree)
        values=[];walks=[];value=AppendStore.value;node=AppendStore.node
        def consumed(s,k,r,**kw):
            if not kw.get('body'):values.append(k)
            return value(s,k,r,**kw)
        def walked(s,r):walks.append(r);return node(s,r)
        with monkeypatch.context() as patch:
            patch.setattr(AppendStore,'value',consumed);patch.setattr(AppendStore,'node',walked)
            assert list(reads.ranges(['owner/']).items(store,tree,'owner/'))
            count=len(walks)
            assert reads.metadata(tree,'owner/a')['state']=='complete'
            assert reads.get(tree,'owner/a')['body']==[1]
            assert reads.get(tree,'owner/a')['body']==[1]
            assert reads.get(tree,'owner/b') is None
            assert reads.metadata(tree,'owner/c')['state']=='complete-empty'
            assert len(walks)==count,'consumers repeated an already authenticated range traversal'
            assert values==['owner/a'],'metadata/absence consumed a payload'
            assert reads.floor(tree,'owner/b')=='owner/a'
            assert reads.floor(tree,'owner/b')=='owner/a'
            assert reads.get(tree,'owner/a')['body']==[1]
        with pytest.raises(ValueError,match='store differs'):
            reads.find(AppendStore(store.root),tree,'owner/a')
        newer=store.commit({'owner/b':PrimaryRecord({'state':'complete'},[2])},expected=pin)
        changed=store.resolve(newer)
        with pytest.raises(ValueError,match='root/operation'):
            reads.get(changed,'owner/b')
        assert store.read_set(changed).get(changed,'owner/b')['body']==[2]
        foreign=store.select(changed,['owner/a'])
        with pytest.raises(ValueError,match='root/operation'):
            reads.get(tree,'owner/a',selection=foreign)
        with pytest.raises(ValueError,match='root/operation'):
            reads.metadata(tree,'owner/a',selection=foreign)
        resources.before_publish()
    assert not reads.refs and not reads.values,'read owner retained payload beyond the request'
    with resources.operation(),pytest.raises(ValueError,match='root/operation'):
        reads.get(tree,'owner/a')


@pytest.mark.parametrize('part',['header','body'])
def test_operation_borrowed_claims_still_require_fresh_final_extent_bytes(tmp_path,part):
    from amiga_reversing.tools.definition_append_store import PrimaryRecord
    with resources.operation():
        store=AppendStore.create(tmp_path/'primary')
        pin=store.commit({'owner/a':PrimaryRecord({'state':'complete'},[1])})
    with resources.operation():
        tree=store.resolve(pin);reads=store.read_set(tree)
        assert reads.get(tree,'owner/a')['body']==[1]
        header=reads.find(store,tree,'owner/a');_,body=store.primary_header('owner/a',header)
        ref=header if part=='header' else body
        with store.data.open('r+b') as stream:
            stream.seek(ref.offset);old=stream.read(1);stream.seek(ref.offset);stream.write(bytes([old[0]^1]));stream.flush()
        try:
            # Borrowed immutable meaning is request-owned; the final check is
            # an independent actual read, not a second claim derivation.
            assert reads.get(tree,'owner/a')['body']==[1]
            with pytest.raises(ValueError,match='extent bytes differ'):resources.before_publish()
        finally:
            with store.data.open('r+b') as stream:
                stream.seek(ref.offset);stream.write(old);stream.flush()

@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('count',[0,64])
def test_real_declaration_proof_and_value_share_authenticated_walk(tmp_path,disk,count,monkeypatch,record_property):
    with case(tmp_path,disk,'code',count) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture);name='source_globals/declarations'
            chunks=current.manifest['groups'][name]['chunks']
            key=next(d['alias_of'] for k,d in chunks.prefix_items('tn:'+b'Pair'.hex()+'|'))
            nodes=[];values=[];hashes=[];node=AppendStore.node;value=AppendStore.value;digest=primary.digest
            def walked(store,ref):nodes.append(ref);return node(store,ref)
            def consumed(store,key,ref,**kwargs):values.append(key);return value(store,key,ref,**kwargs)
            def hashed(value):hashes.append(value);return digest(value)
            with monkeypatch.context() as local:
                local.setattr(AppendStore,'node',walked);local.setattr(AppendStore,'value',consumed);local.setattr(primary,'digest',hashed)
                descriptor=chunks[key]
                assert primary.rk(current.owner,name,key) not in values,'metadata selection loaded a typed payload'
                selected=current._chunk(name,descriptor)
            assert selected[0][1]['nominal_type_name']=='Pair'
            duplicates=sum(n-1 for n in collections.Counter(nodes).values())
            record_property('shared_declaration',json.dumps({'disk':disk,'count':count,'node_visits':len(nodes),'duplicate_visits':duplicates,'typed_payload_reads':values.count(primary.rk(current.owner,name,key))}))
            assert duplicates==0,'proof and typed value retraversed the same authenticated branch'
            assert len(hashes)==1,'selected content meaning was derived twice at one consumption boundary'

@pytest.mark.parametrize('damage',['before_value','after_value','other_root','expired'])
def test_selected_frontier_preserves_fresh_bytes_exact_root_and_lifetime(tmp_path,damage):
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture);name='source_globals/declarations'
            chunks=current.manifest['groups'][name]['chunks']
            key=next(d['alias_of'] for k,d in chunks.prefix_items('tn:'+b'Pair'.hex()+'|'))
            descriptor=chunks[key];selection=descriptor.selection
            value_key=primary.rk(current.owner,name,key)
            if damage=='expired':pass
            elif damage=='other_root':
                pin=current.store.commit({'test/unrelated':1},expected=current.root_binding)
                # The route capability may not substitute another physical root,
                # even when the selected declaration bytes are unchanged.
                with pytest.raises(ValueError,match='root/operation'):
                    current.store.get(current.store.resolve(pin),value_key,selection=selection)
            else:
                reference=current.store.find(current.tree,value_key)
                if damage=='after_value':current._chunk(name,descriptor)
                with current.store.data.open('r+b') as stream:
                    stream.seek(reference.offset+reference.size-1);old=stream.read(1)
                    stream.seek(reference.offset+reference.size-1);stream.write(bytes([old[0]^1]));stream.flush()
                try:
                    with pytest.raises(ValueError,match='bytes differ|digest|meaning'):
                        if damage=='after_value':resources.before_publish()
                        else:current._chunk(name,descriptor)
                finally:
                    with current.store.data.open('r+b') as stream:
                        stream.seek(reference.offset+reference.size-1);stream.write(old);stream.flush()
        if damage=='expired':
            with resources.operation(),pytest.raises(ValueError,match='root/operation'):
                current._chunk(name,descriptor)

@pytest.mark.parametrize('disk,count',[(False,0),(False,64),(True,0),(True,64)],ids=['raw0','raw64','disk0','disk64'])
def test_paced_pinned_regional_save_to_current_views(tmp_path,disk,count,record_property):
    """Uninstrumented real normal CLI session; setup/admission outside edit clocks."""
    import asyncio,copy,time,statistics
    from tests.restore_workflow.persistent_session import connected,request,complete
    from tests.test_restore_append_region_frontier import contract,withdrawn
    async def run(origin,fixture,start,old,base):
        samples=[];requests=[];route={'member_id':'main','media_paths':fixture['media_paths']} if disk else {}
        async with connected(origin,normal_cli=True) as (session,startup):
            async def call(operation,**kw):
                return await request(session,requests,'restoration_'+operation,{'project':fixture['target'],**route,**kw})
            began=time.perf_counter()
            await call('inspect',expected_revision=base,source_offset=start,include_outgoing_references=True)
            first_current=time.perf_counter()-began
            for n in range(3):
                for change in ('withdraw','rejoin'):
                    row=await call('inspect',expected_revision=base,source_offset=start)
                    value=withdrawn(old) if change=='withdraw' else copy.deepcopy(old)
                    proof={'reason':'Exact admitted direct-call effect; paced normal regional workflow.',
                           'evidence_refs':[row['locator']['row_key']]}
                    entries=[{'command_id':'target.function_summary.remove','parameters':{'function_summary_id':f'catalog-function-summary-entry-h0-{start+38:08X}'}},
                             {'command_id':'target.function_summary.add','parameters':value}]
                    for entry in entries:entry.update(context=row.get('target_context',{'kind':'target'}),evidence=proof)
                    await asyncio.sleep(.05)
                    began=time.perf_counter()
                    pending=await call('interpret_batch',expected_revision=base,entries=entries)
                    foreground=time.perf_counter()-began
                    saved,job=await complete(session,requests,fixture['target'],pending)
                    durable=time.perf_counter()-began
                    assert saved and job['status']=='completed' and job['scope']=='owned_region_storage_outputs'
                    assert job['discarded_work']==job['retried_work']==0
                    base=saved['revision']
                    for offset in (start+26,start+44):
                        current=await call('inspect',expected_revision=base,source_offset=offset,include_outgoing_references=True)
                        assert 'outgoing_references' in current
                        assert ('Pair_second(a2)' in str(current))==(change=='rejoin')
                    usable=time.perf_counter()-began
                    samples.append({'iteration':n,'change':change,'foreground_seconds':foreground,'durable_observed_seconds':durable,'usable_seconds':usable,'request_count':len(requests)})
            return {'startup_seconds':startup,'first_current_seconds':first_current,'samples':samples,
                    'summary':{key:{'median':statistics.median(s[key] for s in samples),'min':min(s[key] for s in samples),'max':max(s[key] for s in samples)} for key in ('foreground_seconds','durable_observed_seconds','usable_seconds')}}
    import time
    with case(tmp_path,disk,'code',count) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);began=time.perf_counter();base=admit(client);admission=time.perf_counter()-began
        old=contract(client,start)
        result=asyncio.run(run(origin,fixture,start,old,base))
    record_property('paced_regional',json.dumps({'disk':disk,'count':count,'admission_seconds':admission,**result}))
    assert all(s['foreground_seconds']<=.25 and s['usable_seconds']<=.25 for s in result['samples']),result['summary']


def test_selected_frontier_distinguishes_two_physical_pins_of_one_logical_revision(tmp_path):
    from tests.test_restore_append_extent_integrity import admitted
    store,first=admitted(tmp_path)
    with resources.operation():
        tree=store.resolve(first);keys=('owner/field','owner/absent')
        selected=store.select(tree,keys)
        assert store.get(tree,keys[0],selection=selected)=={'value':1}
        rebuilt=None
        for key,value in store.items(tree):rebuilt=store.changed(rebuilt,key,value)
        second=store.commit({},expected=first,staged=rebuilt)
        assert first.revision==second.revision and first.snapshot!=second.snapshot
        other=store.resolve(second)
        with pytest.raises(ValueError,match='root/operation'):
            store.get(other,keys[0],selection=selected)
        assert store.get(tree,keys[1],selection=selected) is None
        current=store.select(other,keys)
        assert store.get(other,keys[0],selection=current)=={'value':1}
        assert store.get(other,keys[1],selection=current) is None
        resources.before_publish()


def test_owned_read_frontier_is_the_existing_changed_root_input(tmp_path):
    from amiga_reversing.tools.definition_append_store import PrimaryRecord
    with resources.operation():
        store=AppendStore.create(tmp_path/'primary')
        pin=store.commit({'owner/a':PrimaryRecord({'state':'complete'},[1]),
                          'owner/c':PrimaryRecord({'state':'complete'},[3])})
    with resources.operation():
        tree=store.resolve(pin);reads=store.read_set(tree);ranges=reads.ranges(['owner/'])
        for key in ('owner/a','owner/b','owner/c'):reads.metadata(tree,key)
        update=store.stage({'owner/a':PrimaryRecord({'state':'complete'},[2]),'owner/c':None},tree=tree,with_witness=True)
        selected=update.points(('owner/a','owner/b','owner/c'),before=reads)
        changed=update.ranges(['owner/'],before=ranges,closed=True)
        assert store.get(update.tree,'owner/a',selection=selected)['body']==[2]
        assert store.get(update.tree,'owner/b',selection=selected) is None
        assert store.get(update.tree,'owner/c',selection=selected) is None
        assert [key for key,_ in changed.items(store,update.tree,'owner/')]==['owner/a']
        assert store.get(tree,'owner/a')['body']==[1]
        assert store.get(tree,'owner/c')['body']==[3]
        resources.before_publish()
