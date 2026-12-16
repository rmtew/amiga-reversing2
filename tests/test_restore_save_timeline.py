"""Normal explicit-custody edit timeline; diagnostic nesting is never a budget pass."""
from amiga_reversing.tools import definition_owned_program as owned_program
import contextlib
import cProfile
import functools
import pstats
import threading
import time
from unittest.mock import patch
import pytest
from tests.test_definition_call_inputs import call_routine
from tests.test_accepted_call_boundary import normal_active_call,normal_edit,replace_call_effect,instruction_text

class Timeline:
    def __init__(self):self.events=[];self.local=threading.local();self.lock=threading.Lock()
    @contextlib.contextmanager
    def span(self,name,**details):
        stack=getattr(self.local,'stack',[]);self.local.stack=stack
        row={'name':name,'thread':threading.get_ident(),'start':time.perf_counter(),'cpu_start':time.thread_time(),
             'parent':stack[-1] if stack else None,**details}
        with self.lock:index=len(self.events);self.events.append(row)
        stack.append(index)
        try:yield row
        finally:row.update(end=time.perf_counter(),cpu_end=time.thread_time());stack.pop()
    def wrap(self,obj,name,label=None,*,outermost=False):
        original=getattr(obj,name);local=threading.local()
        @functools.wraps(original)
        def run(*a,**kw):
            if outermost and getattr(local,'active',False):return original(*a,**kw)
            local.active=True
            try:
                with self.span(label or name):return original(*a,**kw)
            finally:local.active=False
        return patch.object(obj,name,run)
    def finish(self):
        out=[]
        for i,e in enumerate(self.events):
            children=[r for r in self.events if r['parent']==i]
            assert all(c['thread']==e['thread'] and e['start']<=c['start']<=c['end']<=e['end'] for c in children)
            out.append({**e,'inclusive_seconds':e['end']-e['start'],
                'self_seconds':e['end']-e['start']-sum(r['end']-r['start'] for r in children),
                'thread_cpu_seconds':e['cpu_end']-e['cpu_start'],
                'self_thread_cpu_seconds':e['cpu_end']-e['cpu_start']-sum(r['cpu_end']-r['cpu_start'] for r in children)})
        return out

@pytest.mark.parametrize('disk',[False,True])
def test_normal_pinned_save_timeline(tmp_path,call_routine,disk,record_property):
    import copy
    from amiga_reversing.disasm import restoration_current_semantics as sem
    from amiga_reversing.tools import definition_components as cc,definition_type_scopes as scopes
    from amiga_reversing.tools import source_symbol_program as symbols,source_definition_records as records,definition_resources as resources
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.cases import undo
    import os
    code=int(os.environ.get('RESTORE_DIAGNOSTIC_CODE','0'))
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,code) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'timeline_value'})
        authority=Session(client.origin,f) if disk else client
        selector={'input_authority':'sealed_media_tool_v1'} if disk else {'tool_authority':'sealed_native_v1'}
        base=authority.call('state',expected_revision=client.ready()['revision'],**selector)['revision']
        contract=copy.deepcopy(f['call_contract']);contract['results']=[]
        for r in contract['effects']['registers']['locations']:
            if r['location']['register']=='A2':r['effect']='clobbered'
        t=Timeline();profiles=[];save=sem._save
        def profiled(*a,**kw):
            profile=cProfile.Profile();profile.enable()
            try:
                with t.span('worker'):return save(*a,**kw)
            finally:profile.disable();profiles.append(profile)
        import os,stat
        fsync=os.fsync
        def barrier(fd):
            with t.span('directory_barrier' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file_barrier'):return fsync(fd)
        targets=[(scopes,'region_bundle','native_region'),(records.AcceptedCallBoundary,'solve','call_prefix'),
            (owned_program,'region_output','canonical_output'),(owned_program.SelectedSourceInputs,'__init__','source_inputs'),
            (cc.ScopedComponentUpdate,'commit','commit'),(cc.ScopedComponentUpdate,'stage','stage'),
            (cc._PublicationProof,'binding','proof_identity'),(cc,'_persist_manifest','manifest'),
            (resources,'before_publish','final_guard'),(resources.OperationFrame,'check','authenticate_files'),
            (cc,'_put','object_construct'),(cc.dc,'canonical','serialization'),(cc.CurrentDefinitions,'__init__','current_open'),
            (cc.ComponentView,'query','bounded_view')]
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(sem,'_save',profiled))
            stack.enter_context(patch.object(os,'fsync',barrier))
            for obj,name,label in targets:stack.enter_context(t.wrap(obj,name,label))
            start=time.perf_counter();before=len(client.requests)
            changed=replace_call_effect(client,f,disk,contract);durable=time.perf_counter()-start
            assert 'Cell_timeline_value' not in instruction_text(client,12)
            assert 'Cell_timeline_value' in instruction_text(client,18)
            usable=time.perf_counter()-start
        rows=[]
        for profile in profiles:
            for (path,line,name),(ccalls,calls,self_time,total,_) in pstats.Stats(profile).stats.items():
                rows.append({'function':path.split('/')[-1]+':'+str(line)+':'+name,'calls':calls,'self_seconds':self_time,'inclusive_seconds':total})
        rows.sort(key=lambda r:r['self_seconds'],reverse=True)
        critical=[r for r in rows if any(word in r['function'] for word in ('freeze','_proof_atom','retained_size','_publication_identity'))]
        record_property('timeline',{'disk':disk,'durable_seconds':durable,'usable_seconds':usable,
            'events':t.finish(),'worker_profile':rows[:50],'critical_profile':critical,
            'requests':[{k:r.get(k) for k in ('operation','seconds','route_timing','semantic_job_seconds')} for r in client.requests[before:]],
            'commit_profile':changed['commit_profile']})
        undo(client,changed['action']);assert client.ready()['revision']==base


def parent_identity_control():
    """Exact prior pure proof reducer, not another writer or application route."""
    import ast,subprocess
    from amiga_reversing.tools import definition_components as cc
    from tests.restore_workflow.fixture import ROOT
    text=subprocess.check_output(['git','show','67d8d127:amiga_reversing/tools/definition_components.py'],cwd=ROOT,text=True)
    node=next(n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name=='_publication_identity')
    namespace={'__name__':cc.__name__,'__package__':cc.__package__}
    exec(compile(ast.Module(body=[node],type_ignores=[]),'<67d8d127-proof-control>','exec'),namespace)
    return namespace['_publication_identity']


def parent_object_access_control():
    """Exact previous ownership scope; same file fsync, reader, publisher and guard."""
    import ast,subprocess
    from amiga_reversing.tools import definition_components as cc
    from tests.restore_workflow.fixture import ROOT
    source=subprocess.check_output(['git','show','fb8ea175:amiga_reversing/tools/definition_components.py'],cwd=ROOT,text=True)
    node=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=='object_access')
    namespace=dict(cc.__dict__)
    exec(compile(ast.Module(body=[node],type_ignores=[]),'<fb8ea175-object-access-control>','exec'),namespace)
    return namespace['object_access']


def parent_selection_control():
    """Exact prior primary walk, including its complete prefix predicate."""
    import ast,subprocess
    from amiga_reversing.tools import definition_project_index as index
    from tests.restore_workflow.fixture import ROOT
    source=subprocess.check_output(['git','show','5877242d:amiga_reversing/tools/definition_project_index.py'],cwd=ROOT,text=True)
    cls=next(n for n in ast.parse(source).body if isinstance(n,ast.ClassDef) and n.name=='OwnerIndex')
    node=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='_iter_items')
    namespace=dict(index.__dict__)
    exec(compile(ast.Module(body=[node],type_ignores=[]),'<5877242d-selection-control>','exec'),namespace)
    # Keep the actual module helper bindings live so the shared work observer
    # sees direct EMPTY-node reads too, not an uninstrumented copied global.
    from types import FunctionType
    original=namespace['_iter_items']
    bound=FunctionType(original.__code__,index.__dict__,original.__name__,original.__defaults__,original.__closure__)
    bound.__kwdefaults__=original.__kwdefaults__
    return bound


@pytest.mark.parametrize('boundary',['proof','durability','selection','policy','publication'])
@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('code',[0,64])
def test_matched_pinned_live_and_cli_timeline(tmp_path,call_routine,disk,code,record_property,boundary):
    import asyncio,copy,os,stat
    from amiga_reversing.disasm import restoration_current_semantics as sem
    from amiga_reversing.tools import definition_components as cc,definition_resources as resources
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.fixture import observed_route_time,fresh_server
    from tests.restore_workflow.persistent_session import connected,request
    from tests.test_restore_caller_session import MemberSession
    from tests.restore_workflow.cases import undo
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,code) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'timeline_value'})
        authority=Session(client.origin,f) if disk else client
        selector={'input_authority':'sealed_media_tool_v1'} if disk else {'tool_authority':'sealed_native_v1'}
        begin=time.perf_counter();base=authority.call('state',expected_revision=client.ready()['revision'],**selector)['revision']
        authority_seconds=time.perf_counter()-begin
        selected_mode=os.environ.get('RESTORE_TIMELINE_MODE')
        if selected_mode is not None:assert selected_mode in ('expanded','borrowed')
        modes=(selected_mode,) if selected_mode else (('expanded','borrowed') if code==0 else ('borrowed','expanded'))
        observe_work=os.environ.get('RESTORE_TIMELINE_WORK')=='1'
        clock_only=os.environ.get('RESTORE_TIMELINE_CLOCK_ONLY')=='1'
        operation=os.environ.get('RESTORE_TIMELINE_OPERATION','effect')
        assert operation in ('effect','field')
        assert not (clock_only and observe_work)
        from amiga_reversing.tools.definition_project_index import OwnerIndex
        from amiga_reversing.tools import definition_policy_records as policy_records,definition_type_scopes as type_scopes
        target,key= (cc,'_publication_identity') if boundary=='proof' else ((cc,'object_access') if boundary=='durability' else ((OwnerIndex,'_iter_items') if boundary=='selection' else (policy_records,'checked_selection')))
        implementations={'expanded':parent_identity_control() if boundary=='proof' else (parent_object_access_control() if boundary=='durability' else (parent_selection_control() if boundary=='selection' else policy_records._derive_selection)),'borrowed':getattr(target,key)}
        if boundary=='publication':
            from amiga_reversing.tools.definition_group_index import MetadataMap
            target,key=MetadataMap,'proposed'
            # Exact previous preparation boundary: construct the durable owner
            # map for each proposed read. No alternate writer or weaker guard.
            def previous(owner,values,removed=()):return owner.changed(values,removed)
            implementations={'expanded':previous,'borrowed':MetadataMap.proposed}
            assert operation=='field','publication comparison must exercise the qualified shared field producer'
        original_package=client.call('export',binary_assets=True)['package'];rows=[]
        async def run():
            async with connected(client.origin,normal_cli=True) as (session,startup):
                first=time.perf_counter()
                ready=await request(session,[],'restoration_state',{'project':f['target']})
                assert ready['revision']==base
                first_access=time.perf_counter()-first
                for transport in ('cli','session'):
                    for iteration in range(-1,3):
                        for mode in (('borrowed',) if iteration < 0 else modes):
                            requests=[];t=Timeline();clocks={};profiles=[];barriers={'files':0,'directories':0,'seconds':0};created=[0]
                            fsync,replace,submit=os.fsync,os.replace,sem._workers.submit
                            def barrier(fd):
                                isdir=stat.S_ISDIR(os.fstat(fd).st_mode);started=time.perf_counter()
                                try:return fsync(fd)
                                finally:
                                    barriers['directories' if isdir else 'files']+=1;barriers['seconds']+=time.perf_counter()-started
                            def renamed(a,b,*args,**kw):
                                if __import__('pathlib').Path(b).parent.name=='objects':created[0]+=1
                                return replace(a,b,*args,**kw)
                            def worker(fn,*args,**kw):
                                def entered():
                                    clocks['worker_start']=time.perf_counter()
                                    profile=cProfile.Profile() if observe_work else None
                                    if profile:profile.enable()
                                    try:
                                        with t.span('worker'):return fn(*args,**kw)
                                    finally:
                                        if profile:profile.disable();profiles.append(profile)
                                        clocks['worker_end']=time.perf_counter()
                                return submit(entered)
                            async def call(op,**kw):
                                if disk and op not in ('export',):kw={'member_id':'main',**kw}
                                start=time.perf_counter()
                                if transport=='cli':value=await asyncio.to_thread(client.call,op,**kw)
                                else:value=await request(session,[],'restoration_'+op,{'project':f['target'],**kw})
                                end=time.perf_counter()
                                requests.append({'operation':op,'start':start,'end':end,
                                    'historical':kw.get('state_scope')=='job',
                                    'route':observed_route_time(start,end,op,f['target'])})
                                assert requests[-1]['route']['available']
                                return value
                            contract=copy.deepcopy(f['call_contract']);contract['results']=[]
                            note=f'Matched {mode}_{transport}_{iteration} authored effect.'
                            for r in contract['effects']['registers']['locations']:
                                if r['location']['register']=='A2':r['effect']='clobbered'
                            with contextlib.ExitStack() as stack:
                                from tests.restore_workflow.scope import measured,set_phase
                                work=stack.enter_context(measured(read_sets=True,allocation_counts=True)) if observe_work else None
                                if observe_work:set_phase('full_request_workflow')
                                stack.enter_context(patch.object(target,key,implementations[mode]))
                                if boundary=='policy' and mode=='expanded':
                                    original_dependencies=type_scopes.dependencies
                                    def expand_dependencies(groups,*,record=None):
                                        values=original_dependencies(groups)
                                        return policy_records.proof_dependencies(record,values) if record is not None else values
                                    stack.enter_context(patch.object(type_scopes,'dependencies',expand_dependencies))
                                if not clock_only:
                                    stack.enter_context(patch.object(os,'fsync',barrier));stack.enter_context(patch.object(os,'replace',renamed))
                                stack.enter_context(patch.object(sem._workers,'submit',worker))
                                for obj,name,label in [(cc.ScopedComponentUpdate,'commit','commit'),(cc.ScopedComponentUpdate,'stage','stage'),
                                    (cc._PublicationProof,'binding','proof_identity'),(cc,'_publish','publication'),
                                    (resources.OperationFrame,'check','authenticate_files'),
                                    (cc.CurrentDefinitions,'__init__','current_snapshot'),(cc,'_seal','root_seal'),
                                    (cc,'_authenticate','input_binding'),(cc.ComponentView,'query','selected_view')]:
                                    if not clock_only:stack.enter_context(t.wrap(obj,name,label))
                                begin=time.perf_counter();cpu=time.process_time()
                                row=await call('inspect',expected_revision=base,source_offset=12);read_end=time.perf_counter()
                                evidence={'reason':'Replace the declared register effect and its actual caller reader atomically.',
                                    'evidence_refs':[row['locator']['row_key']]};context=row.get('target_context',{'kind':'target'})
                                entries=[
                                    {'command_id':'target.function_summary.remove','context':context,'parameters':{'function_summary_id':f['call_contract']['function_summary_id']},'evidence':evidence},
                                    {'command_id':'target.function_summary.add','context':context,'parameters':contract,'evidence':evidence},
                                    {'command_id':'comment.edit','context':row['commands']['context'],'parameters':{'text':note},'evidence':evidence}]
                                field_name='observed_'+transport+('_warm' if iteration<0 else '_'+str(iteration))
                                if boundary=='publication':field_name+='_'+mode # Equal-width, genuinely new semantic output in each arm.
                                if operation=='field':
                                    entries=[{'command_id':'target.custom_struct_field.rename','context':context,
                                        'parameters':{'struct_name':'Cell','offset':4,'name':field_name},'evidence':evidence}]
                                pending=await call('interpret_batch',expected_revision=base,entries=entries)
                                ack=time.perf_counter();assert pending['pending'] and pending['current_evidence'] is False
                                status=await call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=10)
                                observed=time.perf_counter();job=status['job'];assert job['status']=='completed' and status['current_evidence'] is False,job.get('error',job)
                                saved=job['result']
                                a=await call('inspect',expected_revision=saved['revision'],source_offset=12)
                                b=await call('inspect',expected_revision=saved['revision'],source_offset=18)
                                if boundary=='publication':
                                    refs=await call('query',kind='references',source_offset=18,direction='outgoing',expected_revision=saved['revision'])
                                    assert 'Cell_'+field_name in str(refs['items'])
                                usable=time.perf_counter();cpu=time.process_time()-cpu
                                if operation=='effect':
                                    assert note in str(a)
                                    assert 'Cell_timeline_value' not in a['instructions']['items'][0]['text']
                                    assert 'Cell_timeline_value' in b['instructions']['items'][0]['text']
                                else:
                                    assert 'Cell_'+field_name in a['instructions']['items'][0]['text']
                                    assert 'Cell_'+field_name in b['instructions']['items'][0]['text']
                            partition={'initial_current_read':read_end-begin,'submit_to_ack':ack-read_end,
                                'ack_to_durable_observation':observed-ack,'current_views':usable-observed}
                            assert abs(sum(partition.values())-(usable-begin))<1e-8
                            events=t.finish();publications=[e for e in events if e['name']=='publication']
                            assert (clock_only or publications) and 'worker_end' in clocks
                            rows.append({'transport':transport,'mode':mode,'iteration':iteration,'partition':partition,
                                **({'semantic_references':[[r['source_offset'],r.get('operand_index'),r['symbol']] for r in refs['items'] if r.get('symbol','').startswith('Cell_')]} if boundary=='publication' else {}),
                                'foreground_seconds':ack-begin,'durable_observed_seconds':observed-begin,'usable_seconds':usable-begin,
                                'publication_durable_offset':None if clock_only else publications[-1]['end']-begin,'cpu_server_process_seconds':cpu,
                                'barriers':dict(barriers),'new_objects':created[0],'events':events,'requests':list(requests),'work':copy.deepcopy(work),
                                'worker_offsets':{k:v-begin for k,v in clocks.items()},'commit_profile':saved['commit_profile'],
                                'worker_profile':[{'function':str(path)+':'+str(line)+':'+name,'calls':calls,'self_seconds':self_time,'inclusive_seconds':total} for profile in profiles for (path,line,name),(_,calls,self_time,total,_) in sorted(pstats.Stats(profile).stats.items(),key=lambda item:item[1][2],reverse=True)[:40]]})
                            inverse=await call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])
                            assert inverse['revision']==base
                return {'session_startup_seconds':startup,'first_authenticated_access_seconds':first_access}
        startup=asyncio.run(run())
        if boundary=='publication':
            def distinct(samples):
                values=[cc.dc.canonical(r['semantic_references']) for r in samples if r['iteration']>=0]
                assert all(r['semantic_references'] for r in samples),'no actual dependent semantic output measured'
                assert len(values)==len(set(values)),'matched saves reused the same semantic output across modes'
            distinct(rows)
            duplicate=copy.deepcopy([r for r in rows if r['iteration']>=0])
            duplicate[1]['semantic_references']=duplicate[0]['semantic_references']
            with pytest.raises(AssertionError,match='reused the same semantic output'):distinct(duplicate)
        cold_started=time.perf_counter()
        with fresh_server() as (origin,_):
            cold_startup=time.perf_counter()-cold_started
            reopened=MemberSession(origin,f);began=time.perf_counter()
            cold_first=reopened.call('inspect',expected_revision=base,source_offset=12)
            cold_first_seconds=time.perf_counter()-began
            began=time.perf_counter();cold_second=reopened.call('inspect',expected_revision=base,source_offset=18)
            cold_second_seconds=time.perf_counter()-began
            assert 'Cell_timeline_value' in cold_first['instructions']['items'][0]['text']
            assert 'Cell_timeline_value' in cold_second['instructions']['items'][0]['text']
            assert reopened.ready()['revision']==base
            assert reopened.call('export',binary_assets=True)['package']==original_package
        record_property('matched_timeline',{'operation':operation,'clock_only':clock_only,
            'cold_server_startup_seconds':cold_startup,'cold_first_current_cli_seconds':cold_first_seconds,
            'cold_second_current_cli_seconds':cold_second_seconds,'boundary':boundary,'disk':disk,'unrelated_routines':code,'authority_admission_seconds':authority_seconds,
            **startup,'observer_active':observe_work,'implementation_sha256':{str(p):__import__('hashlib').sha256(p.read_bytes()).hexdigest() for p in [__import__('pathlib').Path(cc.__file__),__import__('pathlib').Path(resources.__file__)]},'mode_order':modes,'first_use_rows':[r for r in rows if r['iteration']<0],
            'rows':[r for r in rows if r['iteration']>=0],'exact_reopen_inverse_and_package':True,
            'control':('Previous durable proposal-root construction' if boundary=='publication' else 'Exact parent proof identity reducer' if boundary=='proof' else ('Exact fb8ea175 object-access ownership scope' if boundary=='durability' else ('Exact 5877242d selected-prefix walk' if boundary=='selection' else 'Prior checked selection and expand-before-filter dependency sequence'))) +' inside current runtime; admission/cold cost is separate. No prior whole-application latency claim.'})


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('code',[0,64])
def test_normal_active_publish_owns_child_name_durability(tmp_path,call_routine,disk,code,record_property):
    """Every object keeps its file barrier; one changed-set name barrier precedes root."""
    import copy
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.persistent_session import publication_accounting
    from tests.test_restore_region_call_contracts import current
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    from tests.restore_workflow.cases import undo
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,code) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'transaction_value'})
        authority=Session(client.origin,f) if disk else client
        selector={'input_authority':'sealed_media_tool_v1'} if disk else {'tool_authority':'sealed_native_v1'}
        base=authority.call('state',expected_revision=client.ready()['revision'],**selector)['revision']
        owner=current(client,disk);package=client.call('export',binary_assets=True)['package']
        contract=copy.deepcopy(f['call_contract']);contract['results']=[]
        for effect in contract['effects']['registers']['locations']:
            if effect['location']['register']=='A2':effect['effect']='clobbered'
        with publication_accounting(owner.store.root) as observed:
            changed=replace_call_effect(client,f,disk,contract)
        events=observed['events']
        objects=[e for e in events if e['kind']=='object' and e['new']]
        barriers=[e for e in events if e['kind']=='directory_sync' and e['directory']=='objects']
        record_property('child_name_durability',{'disk':disk,'unrelated_routines':code,'events':events,
            'new_objects':len(objects),'object_name_barriers':len(barriers),'commit_profile':changed['commit_profile']})
        assert objects and any(e['kind']=='head' for e in events),'actual changed-set/HEAD witness missing'
        assert 'Cell_transaction_value' not in instruction_text(client,12)
        assert 'Cell_transaction_value' in instruction_text(client,18)
        # Disk stores component and project roots in one object directory.
        # Each parent must have its own completed child-name phase; grouping
        # across that dependency would publish an undurable component root.
        phases=[];names=0;dirty=False
        for event in events:
            if event['kind']=='object':dirty=True
            elif event['kind']=='directory_sync' and event['directory']=='objects':names+=1
            elif event['kind']=='manifest':
                phases.append({'new_children':dirty,'name_barriers':names})
                if dirty:assert names==1,'parent root repeats child-name durability inside constructor scopes'
                else:assert names==0,'root with no new children repeats name durability'
                names=0;dirty=False
        assert not dirty and not names,'child-name work escaped parent publication'
        assert len(barriers)==sum(p['new_children'] for p in phases)
        assert len(phases)==(2 if disk else 1),'canonical component/project parent witness missing'
        undo(client,changed['action']);assert client.ready()['revision']==base
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert reopened.ready()['revision']==base
            assert reopened.call('export',binary_assets=True)['package']==package


@pytest.mark.parametrize('disk',[False,True])
def test_normal_current_read_refuses_changed_component_root_after_capture(tmp_path,call_routine,disk):
    from amiga_reversing.disasm import restoration_current as normal
    from tests.test_restore_region_call_contracts import current
    from tests.restore_workflow.cases import OperationRefusal
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,0) as (client,f,_):
        owner=current(client,disk);path=owner.store.path(owner.revision);raw=path.read_bytes();mode=path.stat().st_mode
        inspect=normal._inspect;seen=[]
        def change(*a,**kw):
            result=inspect(*a,**kw);path.chmod(0o600);path.write_bytes(bytes([raw[0]^1])+raw[1:]);seen.append(True);return result
        try:
            with patch.object(normal,'_inspect',change),pytest.raises(OperationRefusal,match='changed|identity|manifest'):
                client.call('inspect',expected_revision=client.ready()['revision'],source_offset=12)
        finally:path.write_bytes(raw);path.chmod(mode)
        assert seen and 'Cell' in instruction_text(client,12)


@pytest.mark.parametrize('disk',[False,True])
def test_current_root_snapshot_allows_independent_save_and_requires_next_revision(tmp_path,call_routine,disk):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from amiga_reversing.disasm import restoration_current as normal
    from tests.restore_workflow.cases import OperationRefusal
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,0) as (client,f,_):
        base=client.ready()['revision'];row=client.call('inspect',expected_revision=base,source_offset=12)
        inspect=normal._inspect;entered=threading.Event();release=threading.Event();claimed=[]
        def gate(*a,**kw):
            result=inspect(*a,**kw)
            if not claimed:claimed.append(True);entered.set();assert release.wait(15)
            return result
        with patch.object(normal,'_inspect',gate),ThreadPoolExecutor(max_workers=2) as pool:
            pending=pool.submit(client.call,'inspect',expected_revision=base,source_offset=12)
            try:
                assert entered.wait(15)
                saved=pool.submit(client.call,'interpret',expected_revision=base,command_id='comment.edit',
                    context=row['commands']['context'],parameters={'text':'Concurrent root remains independently editable.'},
                    evidence={'reason':'An unrelated annotation while a prior root snapshot is held.','evidence_refs':[row['locator']['row_key']]}).result(timeout=15)
                assert not release.is_set() and saved['revision']!=base
            finally:release.set()
            old=pending.result(timeout=15)
        assert old['revision']==base
        assert old['locator']['projection_hash']==row['locator']['projection_hash']
        if disk:assert old['canonical_owner']=='main' and old['owner_revision']==row['owner_revision']
        assert 'Concurrent root' not in str(old['instructions'])
        with pytest.raises(OperationRefusal,match='stale'):client.call('inspect',expected_revision=base,source_offset=12)
        latest=client.call('inspect',expected_revision=saved['revision'],source_offset=12)
        assert 'Concurrent root remains' in latest['instructions']['items'][0]['text']
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base


@pytest.mark.parametrize('disk,code',[(False,0),(True,0),(False,64),(True,64)])
def test_normal_binding_builds_only_the_published_owner_root(tmp_path,disk,code,record_property):
    return _publication_binding_sample(tmp_path,disk,code,record_property)


def _publication_binding_sample(tmp_path,disk,code,record_property,*,extent_check=None):
    """Proof derivation borrows a changed-record view; only stage writes a root.

    Actual normal clients/source are the subject. No timing credit from this
    diagnostic observer. The existing strict whole-operation gates still apply.
    """
    import json,os,shutil,tempfile
    from pathlib import Path
    from amiga_reversing.tools import definition_components as cc,definition_group_index as gi
    from tests.test_restore_semantic_composition import subsystem
    from tests.test_restore_caller_session import MemberSession
    from tests.restore_workflow.fixture import ROOT,SOURCE,real_server
    from tests.restore_workflow.concurrency import prepare_owner_jobs
    from tests.restore_workflow.cases import mutate,undo
    from tests.restore_workflow.scope import measured,set_phase
    from tests.test_restore_region_disk import selected
    from amiga_reversing.disasm.restoration_current import open_current
    with contextlib.ExitStack() as fixture:
        raw=fixture.enter_context(subsystem(tmp_path,code));f=raw
        if disk:
            from tests.test_disk_set import fixture as make_disk
            folder=tmp_path/'disk';folder.mkdir()
            root=Path(tempfile.mkdtemp(prefix='restore_publish_',dir=ROOT/'targets'));root.rmdir()
            text=SOURCE.with_name('two-owners.s').read_text()+(' moveq #0,d7\n rts\n'*code)
            _,root,paths,_=make_disk(folder,project_root=ROOT,target_name=root.name,
                main_text=text,main_data=raw['raw'],return_offset=28,
                main_metadata=json.loads((raw['root']/'target_metadata.json').read_bytes()))
            fixture.callback(shutil.rmtree,root,ignore_errors=True)
            f={**raw,'root':root,'target':root.name,'media_paths':paths}
        origin=fixture.enter_context(real_server());client=MemberSession(origin,f)
        setup=time.perf_counter();client.call('state',migrate_current_definitions=True,**({'media_paths':f['media_paths']} if disk else {}))
        prepare_owner_jobs(client,edit=normal_edit);base=client.ready()['revision'];setup=time.perf_counter()-setup
        local=threading.local();builds=[];puts=[];created=[];hash_reads=[];events=Timeline()
        changed=gi.MetadataMap.changed;stage=cc.ScopedComponentUpdate.stage;put=cc._put;replace=os.replace
        from amiga_reversing.tools import definition_project_index as index
        def group_changed(value,*a,**kw):
            if value.groups:builds.append({'phase':getattr(local,'stage',False),'keys':sorted(a[0]),'count':len(a[0])})
            return changed(value,*a,**kw)
        def staged(*a,**kw):
            previous=getattr(local,'stage',False);local.stage=True
            try:
                with events.span('stage'):return stage(*a,**kw)
            finally:local.stage=previous
        def written(*a,**kw):
            result=put(*a,**kw);puts.append({'category':kw.get('category','definition'),'sha256':result['sha256'],'size':result['size'],'stage':getattr(local,'stage',False)})
            return result
        def renamed(a,b,*args,**kw):
            if Path(b).parent.name=='objects':created.append({'sha256':Path(b).stem,'stage':getattr(local,'stage',False)})
            return replace(a,b,*args,**kw)
        with contextlib.ExitStack() as observe:
            work=observe.enter_context(measured(allocation_counts=True));set_phase('publication_workflow')
            from amiga_reversing.tools import definition_resources as resources
            hashed=resources.content_hash
            def observed_hash(raw,path=None,**kw):
                identity=hashed(raw,path,**kw)
                if path is not None and kw.get('category') in ('index','definition','owner-metadata'):
                    hash_reads.append((str(path),len(raw),identity))
                return identity
            observe.enter_context(patch.object(resources,'content_hash',observed_hash))
            for obj,name,fn in [(gi.MetadataMap,'changed',group_changed),(cc.ScopedComponentUpdate,'stage',staged),
                (cc,'_put',written),(index,'_store',written),(os,'replace',renamed)]:observe.enter_context(patch.object(obj,name,fn))
            for obj,name,label in [(cc.ScopedComponentUpdate,'commit','commit'),(cc,'_persist_manifest','manifest'),
                                  (cc.CurrentDefinitions,'__init__','owner_open')]:observe.enter_context(events.wrap(obj,name,label))
            start=time.perf_counter()
            saved=normal_edit(client,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
            completed=time.perf_counter()
            assert 'Pair_second(a0)' in client.call('inspect',source_offset=24,expected_revision=saved['revision'])['instructions']['items'][0]['text']
            assert 'Pair_second' in str(client.call('query',kind='references',source_offset=24,direction='outgoing',expected_revision=saved['revision'])['items'])
            usable=time.perf_counter()
        current=selected(f)[1] if disk else open_current(f['root'],project_root=ROOT)
        assert current.revision==saved.get('owner_revision',saved['revision'])
        undo(client,saved['action']);assert client.ready()['revision']==base
        record_property('publication_owner_roots',{'disk':disk,'unrelated_code':code,'setup_seconds':setup,
            'diagnostic_save_seconds':completed-start,'diagnostic_usable_seconds':usable-start,
            'root_builds':builds,'put_attempts':puts,'created':created,'events':events.finish(),'work':work,
            'requests':[{k:r.get(k) for k in ('operation','seconds','route_timing')} for r in client.requests],
            'commit_profile':saved['commit_profile'],'exact_inverse':True})
        assert builds and any(r['phase'] for r in builds),'the actual publisher was not observed'
        assert not [r for r in builds if not r['phase']], 'proof preparation persisted intermediate owner roots instead of borrowing changed records'
        if extent_check is not None:extent_check(current,saved,work,created,hash_reads)


@pytest.mark.parametrize('disk,code',[(False,0),(True,0),(False,64),(True,64)])
def test_normal_saved_root_uses_primary_extent_references(tmp_path,disk,code,record_property):
    """Storage admission must be real, not a faster side write or warm lookup."""
    def check(current,saved,work,created,hash_reads):
        from tests.restore_workflow.extent_feasibility import compare
        comparison=compare(tmp_path/'extent-layouts',current.store.root,{r['sha256'] for r in created})
        record_property('primary_extent_layouts',{'disk':disk,'unrelated_code':code,**comparison})
        root=current.manifest['groups'].descriptor
        storage=current.manifest.get('record_storage')
        record_property('primary_extent_adoption',{'disk':disk,'unrelated_code':code,
            'root_reference':dict(root),'storage':storage,'normal_source_reference_and_inverse':True,
            'scope':'Actual normal save/readback/inverse before checking the required primary encoding; later extent-specific checks remain blocked if absent.'})
        from tests.restore_workflow.extent_feasibility import assert_primary_admission
        assert_primary_admission(root,storage,hash_reads)
    _publication_binding_sample(tmp_path,disk,code,record_property,extent_check=check)


@pytest.mark.parametrize('codec',['canonical','compact'])
def test_primary_reference_candidate_cold_authentication(tmp_path,codec):
    """Discriminating codec controls, not crash/publication acceptance credit."""
    import json
    from tests.restore_workflow.extent_feasibility import canonical,sha,build,ColdReader
    old=tmp_path/'old';(old/'objects').mkdir(parents=True)
    leaf=canonical({'key':'present','value':{'answer':42}})
    child=sha(leaf);run=canonical({'run':'1','next':child});root=sha(run)
    records={child:leaf,root:run};folder=tmp_path/'sets'
    seal,refs,_=build(folder,old,records,codec)
    incoming=refs[root];child_incoming=refs[child];del refs
    cold=ColdReader(folder,old,codec)
    raw,children=cold.read(incoming,set_identity=seal)
    assert raw==run and set(children)=={child}
    assert cold.bytes==incoming[3] and cold.calls==1
    assert cold.read(children[child],set_identity=seal)[0]==leaf
    # A different next generation cannot alter the held root or its extents.
    next_records={sha(canonical({'key':'new','value':7})):canonical({'key':'new','value':7})}
    other=tmp_path/'other';other_seal,_,_=build(other,old,next_records,codec)
    assert ColdReader(folder,old,codec).read(incoming,set_identity=seal)[0]==run
    with pytest.raises(ValueError,match='missing primary extent'):
        ColdReader(folder,old,codec).read(incoming,set_identity=other_seal)
    with pytest.raises(ValueError,match='changed primary extent'):
        ColdReader(folder,old,codec).read((0,incoming[1],incoming[2]+1,incoming[3]),set_identity=seal)
    path=folder/(seal+'.records');original=path.read_bytes()
    with path.open('r+b') as out:out.seek(child_incoming[2]);out.write(bytes([original[child_incoming[2]]^1]))
    with pytest.raises(ValueError,match='changed primary extent'):
        ColdReader(folder,old,codec).read(children[child],set_identity=seal)
    # A good root cannot bless a truncated/missing child; no cached parent or
    # successful read of some other frame substitutes for this actual extent.
    path.write_bytes(original[:child_incoming[2]+child_incoming[3]-1])
    with pytest.raises(ValueError,match='changed primary extent'):
        ColdReader(folder,old,codec).read(children[child],set_identity=seal)
    path.unlink()
    with pytest.raises(ValueError,match='missing primary extent'):
        ColdReader(folder,old,codec).read(children[child],set_identity=seal)


@pytest.mark.parametrize('codec',['canonical','compact'])
def test_existing_file_guard_cannot_certify_a_primary_extent(tmp_path,codec,record_property):
    """Pin the integration obstacle; refusal is safety, not extent acceptance."""
    from tests.restore_workflow.extent_feasibility import canonical,sha,build,ColdReader
    from amiga_reversing.tools import definition_resources as resources
    old=tmp_path/'old';(old/'objects').mkdir(parents=True)
    selected=canonical({'key':'selected','value':3})
    # Distinct public data, deliberately incompressible enough to make the
    # whole-file fallback visible even in the per-record compressed candidate.
    import hashlib
    unrelated=canonical({'key':'unrelated','value':''.join(hashlib.sha256(str(n).encode()).hexdigest() for n in range(4096))})
    seal,refs,_=build(tmp_path/'sets',old,{sha(selected):selected,sha(unrelated):unrelated},codec)
    reference=refs[sha(selected)];reader=ColdReader(tmp_path/'sets',old,codec)
    assert reader.read(reference,set_identity=seal)[0]==selected
    assert reader.bytes==reference[3]
    path=tmp_path/'sets'/(seal+'.records');hashed=[];original=resources.content_hash
    def observed(raw,path=None,**kw):
        hashed.append(len(raw));return original(raw,path,**kw)
    frame=resources.OperationFrame()
    with patch.object(resources,'content_hash',observed):
        # The current final guard's unit is (path, whole-file identity). Passing
        # a valid bounded frame as that identity must fail, not authenticate the
        # wrong bytes or silently widen an ordinary selected verification.
        with pytest.raises(ValueError,match='input bytes do not match identity'):
            frame.read(path,sha256=reference[1],size=reference[3])
    assert hashed==[path.stat().st_size] and hashed[0]>reference[3]
    record_property('primary_extent_guard_blocker',{'codec':codec,'selected_extent_bytes':reference[3],
        'current_guard_hash_bytes':sum(hashed),'whole_file_fallback_refused':True,
        'required_change':'One primary typed reference must survive node/descriptor decoding into extent-qualified OperationFrame and ObjectAccess final checks; no directory/cache translation.',
        'acceptance':'blocked, not a normal-route extent pass'})


@pytest.mark.parametrize('codec',['canonical','compact'])
def test_primary_reference_candidate_refuses_omitted_or_unknown_slots(tmp_path,codec):
    import base64,json,zlib
    from tests.restore_workflow.extent_feasibility import canonical,sha,build,ColdReader,HEADER
    old=tmp_path/'old';(old/'objects').mkdir(parents=True)
    child=canonical({'key':'child','value':1});identity=sha(child)
    parent=canonical({'run':'12','next':identity});parent_id=sha(parent)
    folder=tmp_path/'sets';seal,refs,_=build(folder,old,{identity:child,parent_id:parent},codec)
    reference=refs[parent_id]
    with (folder/(seal+'.records')).open('rb') as source:
        source.seek(reference[2]);encoded=source.read(reference[3])
    if codec=='canonical':
        value=json.loads(encoded);value['references']=[];omitted=canonical(value)
    else:
        body=zlib.decompress(encoded[5:]) if encoded[:1]==b'Z' else encoded[1:]
        magic,size,count=HEADER.unpack_from(body);assert count==1
        omitted=b'R'+HEADER.pack(magic,size,0)+body[HEADER.size:HEADER.size+size]
    # Even a self-consistent per-extent checksum cannot certify a producer
    # which omitted the current schema's real child. This is not just a damaged
    # checksum negative that any byte comparison would detect.
    bad_seal=sha(omitted);(folder/(bad_seal+'.records')).write_bytes(omitted)
    with pytest.raises(ValueError,match='incomplete primary reference slots'):
        ColdReader(folder,old,codec).read((0,bad_seal,0,len(omitted)),set_identity=bad_seal)
    opaque=canonical({'key':'unclassified','value':{'sha256':identity,'size':len(child),'unknown_reference_role':True}})
    with pytest.raises(ValueError,match='unclassified primary reference coverage'):
        build(tmp_path/'unknown',old,{identity:child,sha(opaque):opaque},codec)


def test_primary_reference_admission_marker_is_not_a_read_witness(tmp_path):
    from tests.restore_workflow.extent_feasibility import canonical,sha,build,assert_primary_admission
    old=tmp_path/'old';(old/'objects').mkdir(parents=True)
    raw=canonical({'key':'present','value':9});identity=sha(raw)
    seal,refs,_=build(tmp_path/'sets',old,{identity:raw},'compact')
    _,digest,offset,length=refs[identity]
    storage={'schema':'restore-sealed-record-sets-v1'}
    root={'reference_schema':'restore-primary-extent-v1','address':{'set_identity':seal,'sha256':digest,'offset':offset,'length':length}}
    with pytest.raises(AssertionError,match='did not authenticate its actual primary extent'):
        assert_primary_admission(root,storage,[(str(old/'objects'/(seal+'.json')),length,digest)])
    with pytest.raises(AssertionError,match='did not authenticate its actual primary extent'):
        assert_primary_admission(root,storage,[(str(tmp_path/'sets'/(seal+'.records')),length+1,digest)])
    assert_primary_admission(root,storage,[(str(tmp_path/'sets'/(seal+'.records')),length,digest)])


def test_timeline_cpu_is_thread_local_and_excludes_nested_work():
    from unittest.mock import patch
    t=Timeline()
    with patch.object(time,'perf_counter',side_effect=[1.,2.,4.,8.]),patch.object(time,'thread_time',side_effect=[.1,.2,.5,.9]):
        with t.span('worker'):
            with t.span('native'):pass
    parent,child=t.finish()
    assert parent['inclusive_seconds']==7 and parent['self_seconds']==5
    assert parent['thread_cpu_seconds']==pytest.approx(.8)
    assert child['thread_cpu_seconds']==pytest.approx(.3)
    assert parent['self_thread_cpu_seconds']==pytest.approx(.5)
    assert child['parent']==0 and child['thread']==parent['thread']


def test_timeline_recursion_observer_does_not_multiply_outer_cost():
    import types
    subject=types.SimpleNamespace()
    def recursive(depth):return subject.call(depth-1) if depth else 0
    subject.call=recursive
    ordinary=Timeline()
    with ordinary.wrap(subject,'call',outermost=True):assert subject.call(3)==0
    assert len(ordinary.finish())==1
    negative=Timeline()
    with negative.wrap(subject,'call'):assert subject.call(3)==0
    assert len(negative.finish())==4

class CanonicalWork:
    """One operation's CPU/identity observer; never supplies application data."""
    def __init__(self):
        self.local=threading.local();self.rows=[];self.held=[];self.phase_calls=[]
    @contextlib.contextmanager
    def phase(self,name):
        prior=getattr(self.local,'phase',None);self.local.phase=name;start=time.thread_time()
        try:yield
        finally:
            self.phase_calls.append({'phase':name,'cpu_seconds':time.thread_time()-start})
            self.local.phase=prior
    def function(self,original,name,*,kind):
        @functools.wraps(original)
        def call(*args,**kwargs):
            phase=getattr(self.local,'phase',None)
            if phase is None:return original(*args,**kwargs)
            # Nested JSON/resource parse observations are separate categories,
            # not additional CPU attributed to their enclosing function.
            start=time.thread_time();result=original(*args,**kwargs);cpu=time.thread_time()-start
            import hashlib,sys
            raw=result if kind=='encode' else args[0] if kind in ('parse','hash') else None
            if isinstance(raw,str):raw=raw.encode()
            frame=sys._getframe(1);caller=frame.f_code.co_filename.rsplit('/',1)[-1]+':'+frame.f_code.co_name
            value=args[0] if args else None
            row={'function':name,'phase':phase,'cpu_seconds':cpu,'caller':caller,
                 'object_id':id(value),'result_id':id(result),'value_type':type(value).__name__,
                 'closed':getattr(value,'_proof_frozen',False) is True,
                 'bytes':len(raw) if isinstance(raw,bytes) else None,
                 'content':hashlib.sha256(raw).hexdigest() if isinstance(raw,bytes) else None}
            if kind in ('encode','parse'):self.held.append((value,result)) # Prevent id reuse in this diagnostic only.
            self.rows.append(row)
            return result
        return call
    @contextlib.contextmanager
    def capture(self):
        from amiga_reversing.tools import definition_components as cc,definition_checkpoint as dc,definition_resources as resources
        from amiga_reversing.disasm import restoration_current_semantics as sem,server
        import json
        with contextlib.ExitStack() as stack:
            save=sem._save
            def worker(*a,**kw):
                with self.phase('prepare'):return save(*a,**kw)
            stack.enter_context(patch.object(sem,'_save',worker))
            route=server.route_request
            def request(method,path,query,body=None):
                phase='current_read' if isinstance(body,dict) and body.get('operation')=='inspect' else 'acceptance'
                with self.phase(phase):return route(method,path,query,body)
            stack.enter_context(patch.object(server,'route_request',request))
            def phase_wrapper(original,name):
                @functools.wraps(original)
                def run(*a,**kw):
                    with self.phase(name):return original(*a,**kw)
                return run
            for obj,name,phase in [(cc.ScopedComponentUpdate,'stage','metadata_stage'),(cc._PublicationProof,'binding','exact_parent_proof'),
                 (cc,'_persist_manifest','root_record'),(resources.OperationFrame,'check','fresh_integrity')]:
                stack.enter_context(patch.object(obj,name,phase_wrapper(getattr(obj,name),phase)))
            for obj,name,kind,label in [(dc,'canonical','encode','encode'),(dc,'sha','hash','derive_hash'),
                 (resources,'content_hash','hash','file_hash'),(resources,'parse_object','parse','resource_parse'),(json,'loads','parse','json_parse')]:
                stack.enter_context(patch.object(obj,name,self.function(getattr(obj,name),label,kind=kind)))
            yield
    def result(self):
        import collections,hashlib,json
        grouped=collections.defaultdict(lambda:{'calls':0,'bytes':0,'cpu_seconds':0.,'contents':set(),'objects':set()})
        global_functions=collections.defaultdict(lambda:{'calls':0,'bytes':0,'cpu_seconds':0.,'contents':set(),'inputs':set(),'outputs':set()})
        repeated=collections.defaultdict(list)
        for r in self.rows:
            f=global_functions[r['function']];f['calls']+=1;f['bytes']+=r['bytes'] or 0;f['cpu_seconds']+=r['cpu_seconds']
            if r['content']:f['contents'].add(r['content'])
            if r['function']=='encode':f['inputs'].add(r['object_id'])
            if r['function'] in ('resource_parse','json_parse'):f['outputs'].add(r['result_id'])
            g=grouped[(r['phase'],r['function'],r['caller'])];g['calls']+=1;g['bytes']+=r['bytes'] or 0;g['cpu_seconds']+=r['cpu_seconds']
            if r['content']:g['contents'].add(r['content'])
            g['objects'].add(r['object_id'])
            if r['function']=='encode':repeated[(r['object_id'],r['content'])].append(r)
        repeats=[{'calls':len(rs),'bytes':rs[0]['bytes'],'closed':rs[0]['closed'],'cpu_seconds':sum(r['cpu_seconds'] for r in rs[1:]),
                  'path':[(r['phase'],r['caller']) for r in rs]} for rs in repeated.values() if len(rs)>1]
        return {'functions':{name:{**{k:v for k,v in g.items() if k not in ('contents','inputs','outputs')},'distinct_byte_strings':len(g['contents']),'distinct_encoded_roots':len(g['inputs']) if name=='encode' else None,'distinct_parsed_roots':len(g['outputs']) if name in ('resource_parse','json_parse') else None} for name,g in global_functions.items()},'phase_calls':self.phase_calls,'groups':[{'phase':p,'function':f,'caller':c,**{k:v for k,v in g.items() if k not in ('contents','objects')},'distinct_contents':len(g['contents']),'distinct_objects':len(g['objects'])} for (p,f,c),g in grouped.items()],
                'repeated_object_encodes':sorted(repeats,key=lambda r:r['cpu_seconds'],reverse=True),
                'scope':'original function thread CPU excludes observer bookkeeping; resource_parse includes nested json_parse and is not additive; held encode values are diagnostic-only; fresh_integrity means actual late path reread, never credited as redundant derivation'}


def test_disk64_canonical_publication_work(tmp_path,record_property):
    import asyncio,json
    from tests.restore_workflow.fixture import real_server
    from tests.restore_workflow.persistent_session import fixture_case,usable_session_case
    work=CanonicalWork()
    with fixture_case(tmp_path,True,extra_code=64) as (fixture,route),real_server() as origin:
        result=asyncio.run(usable_session_case(origin,fixture,route,cycles=0,trace=True,trace_authority='pinned',readback='composite',trace_observer=work))
    observed=work.result()
    record_property('canonical_publication_work',{'observed':observed,'trace':result['trace']})
    assert any(g['function']=='encode' and g['calls'] for g in observed['groups'])
    assert any(g['phase']=='fresh_integrity' and g['function']=='file_hash' and g['bytes'] for g in observed['groups'])
    assert result['trace']['observation']['semantic_runs']==1
    assert {'prepare','acceptance','current_read','exact_parent_proof','metadata_stage','root_record','fresh_integrity'} <= {g['phase'] for g in observed['phase_calls']}


def test_canonical_observer_preserves_bytes_and_detects_changed_identity():
    from amiga_reversing.tools import definition_checkpoint as dc,definition_resources as resources
    work=CanonicalWork();closed=resources.freeze({'a':1});mutable={'a':1}
    with work.capture(),work.phase('prepare'):
        assert dc.canonical(closed)==dc.canonical(closed)==b'{"a":1}'
        assert dc.canonical(mutable)==b'{"a":1}'
        mutable['a']=2
        assert dc.canonical(mutable)==b'{"a":2}'
    result=work.result();encoded=result['functions']['encode']
    assert encoded['calls']==4 and encoded['distinct_byte_strings']==2
    assert encoded['distinct_encoded_roots']==2
    assert len(result['repeated_object_encodes'])==1
    assert result['repeated_object_encodes'][0]['closed']
