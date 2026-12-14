"""Normal publication must own exact claims, not independently walk them again."""
from collections import Counter
from contextvars import ContextVar
import inspect,json
import pytest
from tests.test_restore_append_type_frontier import _active_type_lifecycle

@pytest.mark.parametrize('disk',[False,True])
def test_normal_publication_claims_have_one_owner(tmp_path,disk,monkeypatch,record_property):
    from amiga_reversing.tools import definition_region_storage as regions,definition_resources as resources
    from amiga_reversing.tools.definition_append_store import AppendStore,Extent
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    scope=ContextVar('publication_claim_trace',default=None);ledgers=[]
    save=regions.save;publish=AppendCurrent.publish_batch;get=AppendStore.get;metadata=AppendStore.metadata
    def run(*a,**kw):
        ledger={'phase':'prepare','walks':Counter(),'functions':Counter(),'scopes':{}};ledgers.append(ledger)
        token=scope.set(ledger)
        try:return save(*a,**kw)
        finally:scope.reset(token)
    def commit(*a,**kw):
        ledger=scope.get()
        if ledger:ledger['phase']='publish'
        return publish(*a,**kw)
    def trace(kind,store,tree,key,kw):
        ledger=scope.get()
        if ledger is None:return
        f=inspect.currentframe().f_back.f_back
        callers=[]
        for _ in range(5):
            if f is None:break
            callers.append(f.f_code.co_name);f=f.f_back
        # get/metadata with an explicit frontier do not independently traverse.
        if kw.get('selection') is not None:return
        root=('extent',tree) if isinstance(tree,Extent) else ('draft',id(tree))
        token=(ledger['phase'],id(resources.current()),root,key)
        ledger['walks'][token]+=1;ledger['functions'][(ledger['phase'],kind,tuple(callers))]+=1
    def point(store,tree,key,*a,**kw):
        trace('get',store,tree,key,kw);return get(store,tree,key,*a,**kw)
    def header(store,tree,key,*a,**kw):
        trace('metadata',store,tree,key,kw);return metadata(store,tree,key,*a,**kw)
    with monkeypatch.context() as local:
        local.setattr(regions,'save',run);local.setattr(AppendCurrent,'publish_batch',commit)
        local.setattr(AppendStore,'get',point);local.setattr(AppendStore,'metadata',header)
        _active_type_lifecycle(tmp_path,disk,'code',64,local,record_property,check_budget=False)
    ledger=ledgers[0]
    duplicates=[(phase,key,n) for (phase,frame,root,key),n in ledger['walks'].items()
        if phase=='publish' and '\x1fr\x1fpolicy/' in key and n>1]
    record_property('publication_claim_walks',json.dumps({'disk':disk,
        'walks':sum(ledger['walks'].values()),'distinct_claims':len(ledger['walks']),
        'repeated_publication_policy':duplicates,
        'functions':[(phase,kind,list(callers),n) for (phase,kind,callers),n in ledger['functions'].most_common()]}))
    assert not duplicates,('same exact parent policy claim independently walked in publication',duplicates)

@pytest.mark.parametrize('disk',[False,True])
def test_normal_generation_uses_updater_owned_after_frontier(tmp_path,disk,monkeypatch,record_property):
    from amiga_reversing.tools import definition_generation_proof as proofs
    from amiga_reversing.tools.definition_append_store import AppendStore,DraftTree
    from amiga_reversing.tools import definition_region_storage as regions
    active=ContextVar('normal_after_generation',default=False)
    encoding=ContextVar('after_generation',default=False);walks=[];encode=proofs.encode;select=AppendStore.select_ranges;save=regions.save
    def saving(*a,**kw):
        token=active.set(True)
        try:return save(*a,**kw)
        finally:active.reset(token)
    def run(*a,**kw):
        token=encoding.set(active.get())
        try:return encode(*a,**kw)
        finally:encoding.reset(token)
    def ranges(store,tree,prefixes):
        prefixes=tuple(prefixes)
        if encoding.get() and isinstance(tree,DraftTree):walks.append(prefixes)
        return select(store,tree,prefixes)
    with monkeypatch.context() as local:
        local.setattr(regions,'save',saving);local.setattr(proofs,'encode',run);local.setattr(AppendStore,'select_ranges',ranges)
        _active_type_lifecycle(tmp_path,disk,'code',64,local,record_property,check_budget=False)
    record_property('after_frontier_walks',json.dumps({'disk':disk,'repeated_after_ranges':walks}))
    assert not walks,'new proof rediscovered ranges already owned by the updater'


@pytest.mark.parametrize('changes',[
    {'aa':None,'ab':{'v':4},'ac':{'v':7},'zz':None},
    {'aa':{'v':1},'nonexistent':None},
    {'a':{'v':0},'aa':None,'abb':{'v':9}},
])
def test_actual_updater_frontier_matches_independent_tree_and_refuses_wrong_parent(tmp_path,changes):
    from amiga_reversing.tools import definition_resources as resources
    from amiga_reversing.tools.definition_append_store import AppendStore
    with resources.operation():
        store=AppendStore.create(tmp_path/'primary');old=store.stage({'aa':{'v':1},'ab':{'v':2},'za':{'v':3}})
        ranges=store.select_ranges(old,['a']);points=store.select(old,['aa','ac','zz'])
        staged=store.stage(changes,tree=old,with_witness=True)
        updated=staged.ranges(['a'],ranges);fresh=store.select_ranges(staged.tree,['a'])
        assert dict(updated.items(store,staged.tree,'a'))==dict(fresh.items(store,staged.tree,'a'))
        selected=staged.points(['aa','ac','zz'],points)
        for key in selected.keys:assert selected.find(store,staged.tree,key)==store.find(staged.tree,key)
        # Held readers still own their original root and values.
        assert store.value('aa',ranges.find(store,old,'aa'))=={'v':1}
        alien=store.changed(old,'outside',{'v':8})
        with pytest.raises(ValueError,match='parent'):
            staged.ranges(['a'],store.select_ranges(alien,['a']))
        with pytest.raises(ValueError,match='parent'):
            staged.points(['aa'],store.select(alien,['aa']))
        with pytest.raises(ValueError,match='root'):
            staged.require(store,alien)
        with pytest.raises(TypeError):staged.references['aa']=None
        with pytest.raises(ValueError,match='wider closure'):
            staged.ranges(['z'],ranges,closed=True)
        # Previously owned absence is updated by the complete delta, not guessed.
        assert staged.ranges(['nothing'],None,closed=True).references=={}
        held=staged
    with resources.operation():
        with pytest.raises(ValueError,match='operation'):held.require(store,held.tree)

@pytest.mark.parametrize('disk,count',[(False,0),(False,64),(True,0),(True,64)],ids=['raw0','raw64','disk0','disk64'])
def test_paced_pinned_active_rename_to_usable_views(tmp_path,disk,count,record_property):
    """Same actual heavy rename; no work observers or solver-output reuse."""
    import asyncio,time,statistics
    from tests.test_restore_append_region_frontier import case,Client,admit
    from tests.restore_workflow.fixture import real_server,fresh_server,ROOT
    from tests.restore_workflow.persistent_session import connected,request,complete
    from amiga_reversing.disasm import c_backend
    async def run(origin,fixture,start,base):
        route={'member_id':'main','media_paths':fixture['media_paths']} if disk else {}
        requests=[];samples=[]
        async with connected(origin,normal_cli=True) as (session,startup):
            async def call(operation,**kw):
                return await request(session,requests,'restoration_'+operation,{'project':fixture['target'],**route,**kw})
            began=time.perf_counter();await call('inspect',expected_revision=base,source_offset=start+44,include_outgoing_references=True)
            first=time.perf_counter()-began
            for n in range(-1,3):
                row=await call('inspect',expected_revision=base,source_offset=start+44)
                await asyncio.sleep(.05)
                name='MeasuredPair'+('Warm' if n<0 else str(n));begin_requests=len(requests);began=time.perf_counter()
                pending=await call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},
                    parameters={'previous_name':'Pair','name':name},question='Rename this accepted type?',reason='Actual paced accepted caller/outside-reader rename.',
                    source_evidence_status='analysis_proven',source_evidence_refs=[row['locator']['row_key']])
                foreground=time.perf_counter()-began
                saved,job=await complete(session,requests,fixture['target'],pending)
                durable=time.perf_counter()-began
                assert job['status']=='completed' and job['discarded_work']==job['retried_work']==0
                assert saved['semantic_analysis_runs']==1
                for offset in (start+26,start+44):
                    view=await call('inspect',expected_revision=saved['revision'],source_offset=offset,include_outgoing_references=True)
                    assert view['revision']==view['outgoing_references']['revision']==saved['revision']
                    assert name+'_second' in str(view) and view['outgoing_references']['items']
                usable=time.perf_counter()-began
                began_inverse=time.perf_counter()
                inverse=await call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])
                assert inverse['revision']==base
                samples.append({'iteration':n,'foreground_seconds':foreground,'durable_observed_seconds':durable,
                    'usable_seconds':usable,'inverse_seconds':time.perf_counter()-began_inverse,
                    'request_count':len(requests)-begin_requests,'semantic_runs':1})
            return {'startup_seconds':startup,'first_current_seconds':first,'warmup':samples[0],'samples':samples[1:],
                'summary':{k:{'median':statistics.median(s[k] for s in samples[1:]),'min':min(s[k] for s in samples[1:]),'max':max(s[k] for s in samples[1:])}
                    for k in ('foreground_seconds','durable_observed_seconds','usable_seconds')}}
    with case(tmp_path,disk,'code',count) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);began=time.perf_counter();base=admit(client);admission=time.perf_counter()-began
        began=time.perf_counter();client.call('inspect',expected_revision=base,source_offset=start+44,include_outgoing_references=True);cold=time.perf_counter()-began
        result=asyncio.run(run(origin,fixture,start,base))
        with fresh_server() as (fresh,_):
            began=time.perf_counter();view=Client(fresh,fixture).call('inspect',expected_revision=base,source_offset=start+44,include_outgoing_references=True)
            reopen=time.perf_counter()-began;assert 'Pair_second' in str(view)
        record_property('paced_active_rename',json.dumps({'disk':disk,'count':count,'engine':c_backend.native_backend_identity(ROOT),
            'authority':'sealed media+tool' if disk else 'pinned raw+tool','admission_seconds':admission,
            'cold_cli_current_seconds':cold,'cold_reopen_current_seconds':reopen,**result}))
    assert all(s['foreground_seconds']<=.25 and s['usable_seconds']<=.25 for s in result['samples']),result['summary']
