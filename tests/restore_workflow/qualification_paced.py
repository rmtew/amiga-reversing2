"""Disposable normal-CLI qualification driver; no production monkeypatches.
Physical uses the existing two-owner source-changing fixture; active uses the
existing regional call-effect fixture. Admission/authority/warmup/undo/cold
startup are recorded separately. No work/counter observers run in timed spans.
"""
import argparse,asyncio,contextlib,copy,hashlib,json,statistics,subprocess,tempfile,time,traceback
from pathlib import Path
from unittest.mock import patch
from tests.restore_workflow.fixture import ROOT,SOURCE,fixture_backend,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.persistent_session import connected,request
from tests.test_restore_append_region_frontier import Client,case,contract,withdrawn
from tests.restore_workflow import cases,concurrency,persistent_session as fixtures
from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
from amiga_reversing.disasm import c_backend

@contextlib.contextmanager
def scene(folder,kind,disk,code):
    if kind=='active':
        with case(folder,disk,'code',code) as (f,start):yield f,start
        return
    text=SOURCE.with_name('two-owners.s').read_text().replace('move.w 2(a0),d1','move.w 10(a0),d1')+' moveq #0,d3\n rts\n'*code
    metadata=target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=()))
    metadata['seeded_code_entrypoints']=[{'hunk':0,'addr':46+4*n,'name':'unrelated_'+str(n),'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent code root.'} for n in range(code)]
    from tests import test_disk_set
    disk_fixture=test_disk_set.fixture
    with patch.object(fixtures,'_fixture_source',lambda *a:(text,metadata)),patch.object(test_disk_set,'fixture',lambda *a,**kw:disk_fixture(*a,**{**kw,'return_offset':22})):
        with fixtures.fixture_case(folder,disk) as (f,route):
            yield {**f,'offsets':{'records':30,'candidate':38},**({'media_paths':route['media_paths']} if disk else {})},0

def shape(row):
    refs=row['outgoing_references'];assert refs['revision']==row['revision']
    return {'instructions':[r['text'] for r in row['instructions']['items']],
            'refs':[{k:r.get(k) for k in ('symbol','source_offset','target_offset','section_index','target_section_index','kind')} for r in refs['items']]}

async def timed(origin,f,route,base,entries,offsets,expected,transport,retained_session=None,audit=None,before=None):
    requests=[]
    async with contextlib.AsyncExitStack() as stack:
        if transport=='live':
            if retained_session is None:session,startup=await stack.enter_async_context(connected(origin,normal_cli=True))
            else:session,startup=retained_session,0.0
            async def call(op,**kw):
                if op=='interpret':kw={**{k:v for k,v in kw.items() if k!='evidence'},**kw['evidence']}
                return await request(session,requests,'restoration_'+op,{'project':f['target'],**kw})
        else:
            startup=None;cli=Session(origin,f)
            async def call(op,**kw):
                began=time.perf_counter();v=await asyncio.to_thread(cli.call,op,**kw);requests.append({'tool':op,'seconds':time.perf_counter()-began});return v
        # Live persistent client startup is outside edit clock. Each call is
        # still a fresh independently authenticated server request.
        begin=time.perf_counter()
        pending=(await call('interpret',expected_revision=base,**entries[0],**route) if len(entries)==1 else await call('interpret_batch',expected_revision=base,entries=entries,**route))
        foreground=time.perf_counter()-begin
        assert pending.get('pending') and pending.get('current_evidence') is False
        owner=pending['job']['binding']['canonical_owner']
        ack=await call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=10,**({'member_id':owner} if owner is not None else {}))
        durable=time.perf_counter()-begin;job=ack['job']
        attempt={'transport':transport,'foreground_seconds':foreground,'durable_observed_seconds':durable,'job_status':job['status'],'error':job.get('error')}
        if audit is not None:audit.append(attempt)
        if job['status']!='completed':
            state=await call('state',**route)
            kept=[shape(await call('inspect',expected_revision=base,source_offset=off,include_outgoing_references=True,**route)) for off in offsets]
            attempt['accepted_revision_unchanged']=state['revision']==base
            attempt['accepted_views_unchanged']=kept==before
            assert attempt['accepted_revision_unchanged'] and attempt['accepted_views_unchanged'],attempt
            raise AssertionError('native publication refused: '+str(job.get('error')))

        assert job['discarded_work']==job['retried_work']==0,job
        assert ack.get('current_evidence') is False and 'revision' not in ack
        saved=job['result'];assert saved['semantic_analysis_runs']==1
        profile=job['reconciliation'];native=profile.get('accepted_program_work')
        if native is not None:assert native['semantic_runs']==1 and native['input_preparation']['uses']==1
        else:assert profile['ordinary_work']['native_allocation_calls']>0
        rows=[await call('inspect',expected_revision=saved['revision'],source_offset=off,include_outgoing_references=True,**route) for off in offsets]
        usable=time.perf_counter()-begin
        assert all(r['revision']==saved['revision'] for r in rows)
        views=[shape(r) for r in rows]
        for v in views:assert ('Pair_second' in str(v))==expected,(expected,v)
        sample={'foreground_seconds':foreground,'durable_observed_seconds':durable,'usable_seconds':usable,
            'current_view_seconds':usable-durable,'session_startup_seconds':startup,'transport':transport,'requests':list(requests),
            'semantic_runs':saved['semantic_analysis_runs'],'native_semantic_runs':native.get('semantic_runs') if native else None,
            'native_requests':native.get('native_allocation_calls') if native else profile['ordinary_work'].get('native_allocation_calls'),
            'commit_profile':saved['commit_profile'],'clock_limit':'durability is acknowledgement upper bound; no observer or client CPU attributed to native'}
        started=time.perf_counter()
        undo=await call('rollback',expected_revision=saved['revision'],action_id=(saved['actions'][0] if saved.get('actions') else saved['action'])['action_id'],**route)
        assert undo['revision']==base
        restored=[shape(await call('inspect',expected_revision=base,source_offset=off,include_outgoing_references=True,**route)) for off in offsets]
        sample['undo_and_readback_seconds']=time.perf_counter()-started
        return sample,restored

async def run_samples(origin,f,route,base,kind,start,old,order,cycles,progress):
    results=progress['samples'];setup=progress['setup'];cold=progress['cold'];authority=Session(origin,f);client=Client(origin,f)
    offsets=(24,12) if kind=='physical' else (start+26,start+44)
    def entries(row):
        proof={'question':'Apply the existing public physical or active-effect fixture operation?','reason':'Existing real physical/active acceptance operation, paced qualification.','source_evidence_status':'hypothesis','source_evidence_refs':[row['locator']['row_key']]}
        context=row.get('target_context',{'kind':'target'})
        if kind=='physical':return [{'command_id':'target.data_block.element.set','parameters':{'layout_id':'tail','offset':0,'width':4,'kind':'array','array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},'context':context,'evidence':proof}]
        value=withdrawn(old)
        return [{'command_id':'target.function_summary.remove','parameters':{'function_summary_id':f'catalog-function-summary-entry-h0-{start+38:08X}'},'context':context,'evidence':proof}, {'command_id':'target.function_summary.add','parameters':value,'context':context,'evidence':proof}]
    for mode in order:
        selector=({'input_authority':'sealed_media_tool_v1' if mode=='pinned' else 'mutable'} if route else {'tool_authority':'sealed_native_v1' if mode=='pinned' else 'mutable'})
        t=time.perf_counter();state=authority.call('state',expected_revision=base,**selector,**({'media_paths':route['media_paths']} if route else {}));base=state['revision']
        assert (state.get('tool_authority',{}).get('kind')=='sealed_native_v1')==(mode=='pinned'),state
        setup.append({'mode':mode,'authority_admission_seconds':time.perf_counter()-t,'selector':selector})
        baseline=[shape(client.call('inspect',expected_revision=base,source_offset=off,include_outgoing_references=True)) for off in offsets]
        row=client.call('inspect',expected_revision=base,source_offset=0 if kind=='physical' else start)
        # One persistent normal CLI session for all warm cycles, not one
        # process per edit. timed() accepts an already-owned connection below.
        async with connected(origin,normal_cli=True) as (session,startup):
            setup[-1]['persistent_client_startup_seconds']=startup
            async def call(op,**kw):return await request(session,[],'restoration_'+op,{'project':f['target'],**kw})
            t=time.perf_counter();await call('inspect',expected_revision=base,source_offset=offsets[0],include_outgoing_references=True,**route);setup[-1]['first_authenticated_access_seconds']=time.perf_counter()-t
            # Reuse this actual transport through timed's connection factory.
            for n in range(cycles+1):
                await asyncio.sleep(.05)
                progress['last_stage']={'mode':mode,'iteration':n-1,'transport':'live'}
                value,restored=await timed(origin,f,route,base,entries(row),offsets,kind=='physical','live',session,progress['attempts'],baseline)
                assert restored==baseline,(baseline,restored)
                value.update(mode=mode,iteration=n-1)
                if n:results.append(value)
                else:setup[-1]['warmup']=value
        # Actual new server interpreter, no resident native/lease/snapshot.
        t=time.perf_counter()
        with fresh_server() as (fresh,stats):
            startup=time.perf_counter()-t
            progress['last_stage']={'mode':mode,'transport':'cold-cli'}
            value,restored=await timed(fresh,f,route,base,entries(row),offsets,kind=='physical','cold-cli',audit=progress['attempts'],before=baseline)
            assert restored==baseline
            cold.append({**value,'mode':mode,'fresh_server_startup_seconds':startup,'cold_server_through_current_view_seconds':startup+value['usable_seconds']})
    return {'samples':results,'setup':setup,'cold':cold}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--kind',choices=['physical','active'],required=True);parser.add_argument('--disk',action='store_true');parser.add_argument('--code',type=int,default=0);parser.add_argument('--order',default='mutable,pinned');parser.add_argument('--cycles',type=int,default=3);parser.add_argument('--out',type=Path,required=True);a=parser.parse_args()
    result={'source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'engine':c_backend.native_backend_identity(ROOT),'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'kind':a.kind,'disk':a.disk,'code':a.code,'order':a.order,'status':'blocked','observer':False}
    progress={'samples':[],'setup':[],'cold':[],'attempts':[]};result['runtime']=progress
    try:
        with tempfile.TemporaryDirectory(prefix='restore-qualified-paced-') as folder,fixture_backend('append-first'),scene(Path(folder),a.kind,a.disk,a.code) as (f,start),real_server() as origin:
            route={'member_id':'main','media_paths':f['media_paths']} if a.disk else {}
            c=Client(origin,f);t=time.perf_counter();c.call('state',migrate_current_definitions=True,storage_backend='append-first');result['initial_admission_seconds']=time.perf_counter()-t
            t=time.perf_counter()
            if a.disk:
                from amiga_reversing.disasm.disk_set import DiskSet
                plan=DiskSet.load(f['root'],project_root=ROOT);member=plan.members['main']
                result['raw_sha256']=member['sha256']
                metadata=member['analysis']['metadata'];metadata_path=f['root']/metadata['path']
                result['fixture_initial_metadata_sha256']=hashlib.sha256(metadata_path.read_bytes()).hexdigest()
                assert result['fixture_initial_metadata_sha256']==metadata['sha256']
            else:
                result['raw_sha256']=hashlib.sha256(f['raw']).hexdigest()
                result['fixture_initial_metadata_sha256']=hashlib.sha256((f['root']/'target_metadata.json').read_bytes()).hexdigest()
            result['fixture_pin_observer_seconds']=time.perf_counter()-t
            if a.kind=='physical':
                t=time.perf_counter();concurrency.prepare_owner_jobs(c)
                cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array','array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
                result['fixture_setup_seconds']=time.perf_counter()-t;old=None
            else:old=contract(c,start)
            assert json.loads((f['root']/'.restore-current/HEAD').read_bytes())['schema']=='restore-append-primary-v2'
            result.update(asyncio.run(run_samples(origin,f,route,c.ready()['revision'],a.kind,start,old,a.order.split(','),a.cycles,progress)))
            result['status']='measured'
    except Exception as e:result.update(error=str(e),traceback=traceback.format_exc())
    a.out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'status':result['status'],'kind':a.kind,'disk':a.disk,'error':result.get('error')}))
    return 0 if result['status']=='measured' else 1
if __name__=='__main__':raise SystemExit(main())
