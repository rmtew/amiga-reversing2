"""Current normal workflow clocks; correctness and every tail remain visible.

No gate waits, profiler or scope counters in timed samples. Trace calls are
separate ordinary edits, with no latency credit. These are synthetic public
opt-in fixtures, not machine execution or the full acceptance inventory.
"""
import asyncio,contextlib,json,os,statistics,time
from unittest.mock import patch
import pytest
from tests.restore_workflow.fixture import real_server,ROOT
from tests.restore_workflow.persistent_session import fixture_case,usable_session_case


def summarize(result):
    groups={};misses=[]
    for mode in ('mutable','pinned'):
        for schedule in ('idle','peer'):
            rows=[r for r in result['samples'] if r['mode']==mode and r['schedule']==schedule]
            metrics={}
            for key in ('foreground_seconds','durable_observed_seconds','usable_seconds','source_read_seconds','reference_read_seconds'):
                values=[r[key] for r in rows]
                metrics[key]={'samples':values,'median':statistics.median(values) if values else None,
                    'min':min(values) if values else None,'max':max(values) if values else None}
            groups[mode+'/'+schedule]={'metrics':metrics,'samples':len(rows),
                'overlap_qualified':sum(bool(r.get('peer') and r['peer']['overlap_qualified']) for r in rows),
                'concurrent_timing_status':('qualified_as_unfinished_job_overlap' if rows and all(r.get('peer') and r['peer']['overlap_qualified'] for r in rows) else 'unqualified') if schedule=='peer' else 'idle'}
            for r in rows:
                for clock in ('foreground_seconds','usable_seconds'):
                    if r[clock]>.25:misses.append({'mode':mode,'schedule':schedule,'iteration':r['iteration'],'clock':clock,'seconds':r[clock],'budget':.25})
    return {'groups':groups,'misses':misses,'warm_latency_status':'red' if misses else 'within_250ms_for_recorded_samples',
        'cold':'cold interpreter/normal CLI startup, first exact state access and first selected source+references are separate; filesystem coldness not controlled',
        'durability':'completed-job observation includes publication, result reporting/freeze and transport; actual sync/HEAD order is in the separate trace'}


@pytest.mark.parametrize('disk,code,owners',[(False,0,0),(False,64,0),(True,0,0),(True,64,0),(True,0,64)],ids=['raw0','raw64','disk0','disk64','disk-owner64'])
def test_current_normal_latency_baseline(tmp_path,disk,code,owners,record_property):
    cycles=int(os.environ.get('RESTORE_CURRENT_LATENCY_CYCLES','5'))
    with fixture_case(tmp_path,disk,extra_code=code,extra_owners=owners) as (f,route),real_server() as origin:
        result=asyncio.run(usable_session_case(origin,f,route,cycles=cycles,readback='composite',
            storage_backend='append-first',pinned_first=bool(code or owners),pause_seconds=.1,
            peer_overlap=True,cold_selection=True,prefix='current_'))
        import hashlib
        from tests.restore_workflow.working_session import _fixture_source
        text,policy=_fixture_source(code,0)
        fixture_pin={'source_sha256':hashlib.sha256(text.encode()).hexdigest(),
            'policy_sha256':hashlib.sha256(json.dumps(policy,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'originals':({k:{'sha256':hashlib.sha256(__import__('pathlib').Path(v).read_bytes()).hexdigest(),'bytes':__import__('pathlib').Path(v).stat().st_size} for k,v in route['media_paths'].items()} if disk else
                {'raw':{'sha256':hashlib.sha256(f['original'].read_bytes()).hexdigest(),'bytes':f['original'].stat().st_size}})}
    verdict=summarize(result)
    record_property('current_latency',json.dumps({'disk':disk,'code':code,'owners':owners,'fixture_pin':fixture_pin,'result':result,'verdict':verdict}))
    # Both modes and schedules face the original budget. A failure is recorded,
    # not repaired by filtering to isolated pinned warm observations.
    assert not verdict['misses'],verdict['misses']


class AppendTrace:
    """High-level nested CPU/wall spans over the actual append path only."""
    def __init__(self,*,count_work=False):
        from tests.test_restore_save_timeline import Timeline
        self.timeline=Timeline();self.commits=[];self.stores=[];self.work=None;self.count_work=count_work
    @contextlib.contextmanager
    def capture(self):
        import os,stat,functools
        from amiga_reversing.disasm import restoration_current_semantics as sem,restoration_current as reads,c_backend,server
        from amiga_reversing.tools import definition_append_current as primary,definition_append_store as store
        from amiga_reversing.tools import definition_resources as resources,definition_region_storage as regions,definition_type_scopes as scopes
        t=self.timeline
        with contextlib.ExitStack() as stack:
            if self.count_work:
                from tests.restore_workflow.scope import measured,set_phase
                self.work=stack.enter_context(measured(allocation_counts=True,read_sets=False));set_phase('causal_work')
            initialize=store.AppendStore.__init__
            def created(owner,*args,**kwargs):
                initialize(owner,*args,**kwargs);self.stores.append(owner)
            stack.enter_context(patch.object(store.AppendStore,'__init__',created))
            targets=[(sem,'_save','worker'),(primary.AppendCurrent,'publish_batch','publish_batch'),
                (store.AppendStore,'stage','tree_stage'),(store.AppendStore,'seal','seal_changed_extents'),
                (store.AppendStore,'changed_many','changed_paths'),(regions,'evaluate','region_producer'),
                (scopes,'window','selected_solver'),
                (resources.ToolBinding,'check','tool_binding'),(c_backend,'_validate_loaded_native_identity','loaded_tool_auth'),
                (reads,'_inspect','current_source_and_refs'),(reads,'_check_current_inspect','final_current_check')]
            for obj,name,label in targets:stack.enter_context(t.wrap(obj,name,label,outermost=True))
            check=resources.OperationFrame.check
            def checked(frame):
                with t.span('fresh_frame_check',frame_id=id(frame),generation=frame.generation,
                    published_generation=frame.published_generation,files=len(frame.files),
                    extents=len(getattr(frame,'extents',{})),tools=len(frame.tools),leases=len(frame.input_leases)):
                    return check(frame)
            stack.enter_context(patch.object(resources.OperationFrame,'check',checked))
            lock=store.AppendStore.lock
            @contextlib.contextmanager
            def locked(owner,publication=False):
                with contextlib.ExitStack() as hold:
                    with t.span('append_lock_acquire',publication=publication):handle=hold.enter_context(lock(owner,publication))
                    with t.span('append_lock_held',publication=publication):yield handle
            stack.enter_context(patch.object(store.AppendStore,'lock',locked))
            commit=store.AppendStore.commit
            def published(owner,*a,**kw):
                previous=kw.get('gate',lambda phase:None);stages=[];before=dict(owner.work)
                def gate(phase):
                    frame=resources.current()
                    stages.append({'phase':phase,'at':time.perf_counter(),'thread_cpu':time.thread_time(),
                        'frame_id':id(frame),'generation':frame.generation if frame else None,
                        'published_generation':frame.published_generation if frame else None})
                    previous(phase)
                with t.span('append_commit'):
                    value=commit(owner,*a,**{**kw,'gate':gate})
                self.commits.append({'stages':stages,'work':{k:v-before.get(k,0) for k,v in owner.work.items()},'revision':value.revision})
                return value
            stack.enter_context(patch.object(store.AppendStore,'commit',published))
            sync=os.fsync
            def barrier(fd):
                info=os.fstat(fd)
                with t.span('directory_sync' if stat.S_ISDIR(info.st_mode) else 'data_or_head_sync',bytes=info.st_size):return sync(fd)
            stack.enter_context(patch.object(os,'fsync',barrier))
            route=server.route_request
            def routed(method,path,query,body=None):
                with t.span('request',operation=body.get('operation') if isinstance(body,dict) else method,
                    claim='job' if isinstance(body,dict) and body.get('state_scope')=='job' else 'current'):
                    return route(method,path,query,body)
            stack.enter_context(patch.object(server,'route_request',routed))
            # Forward exact ABI objects, including callback CPU on this thread.
            dll,_=scopes.routines._pin_decoder(c_backend.native_backend_identity(ROOT)['sha256'])
            class Native:
                def __init__(self,fn,name):object.__setattr__(self,'fn',fn);object.__setattr__(self,'name',name)
                def __getattr__(self,key):return getattr(self.fn,key)
                def __setattr__(self,key,value):setattr(self.fn,key,value)
                def __call__(self,*a):
                    with t.span('native_call',function=self.name):return self.fn(*a)
            for name in ('platform_file_region_generation_v1','platform_file_region_generation_bundle_v2','platform_file_region_source_bundle_v5',
                'platform_file_accepted_region_input_create_v1','platform_file_accepted_region_program_update_v1',
                'platform_file_accepted_region_program_prepared_v1','m68k_render_source_generation_create_v2','m68k_render_source_generation_json_alloc_v2'):
                stack.enter_context(patch.object(dll,name,Native(getattr(dll,name),name)))
            yield
    def result(self):return {'events':self.timeline.finish(),'commits':self.commits,'store_work':[dict(s.work) for s in self.stores],'scope_work':self.work,'scope':'diagnostic nested spans; self wall/thread CPU exclude direct children; cross-thread spans overlap and cannot be summed as one critical path'}


@pytest.mark.parametrize('disk,mode,owners',[(False,'mutable',0),(False,'pinned',0),(True,'mutable',0),(True,'pinned',0),(True,'mutable',64)],ids=['raw64-mutable','raw64-pinned','disk64-mutable','disk64-pinned','disk-owner64-idle-mutable'])
def test_current_append_causal_trace(tmp_path,disk,mode,owners,record_property):
    trace=AppendTrace(count_work=os.environ.get('RESTORE_CURRENT_TRACE_WORK')=='1')
    with fixture_case(tmp_path,disk,extra_code=0 if owners else 64,extra_owners=owners) as (f,route),real_server() as origin:
        result=asyncio.run(usable_session_case(origin,f,route,cycles=0,trace=True,trace_authority=mode,
            readback='composite',storage_backend='append-first',peer_overlap=not bool(owners),trace_observer=trace))
    evidence=trace.result()
    record_property('current_causal_trace',json.dumps({'disk':disk,'mode':mode,'owners':owners,'result':result,'append_trace':evidence}))
    assert evidence['commits'] and evidence['events']
    assert all([s['phase'] for s in c['stages']][-1]=='directory_synced' for c in evidence['commits'])
    assert result['trace']['observation']['semantic_runs']==1


def test_latency_gate_does_not_filter_mutable_or_peer_tails():
    row={'mode':'mutable','schedule':'peer','iteration':0,'foreground_seconds':.01,
        'durable_observed_seconds':.2,'usable_seconds':.251,'source_read_seconds':.051,'reference_read_seconds':0,
        'peer':{'overlap_qualified':False}}
    result=summarize({'samples':[row]})
    assert result['warm_latency_status']=='red' and result['misses'][0]['seconds']==.251
    assert result['groups']['mutable/peer']['concurrent_timing_status']=='unqualified'


def test_composite_reference_name_cannot_certify_stale_source():
    from tests.restore_workflow.persistent_session import validate_current_readback
    refs={'revision':'r','items':[{'symbol':'Pair_new','source_offset':6}]}
    source={'revision':'r','source_definition_row':{'start_offset':6,'text':'move.w Pair_old(a0),d0','comment_text':'note'},'outgoing_references':refs}
    assert 'Pair_new' in str(source)  # The previous aggregate check is insufficient.
    with pytest.raises(AssertionError):validate_current_readback(source,refs,'r','new','note')
    source['source_definition_row']['text']='move.w Pair_new(a0),d0'
    validate_current_readback(source,refs,'r','new','note')
