"""Actual repeated warm user session; observers only on the separate trace."""
import asyncio,json,os
import pytest
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.persistent_session import fixture_case,usable_session_case

@pytest.mark.parametrize('disk,code,owners',[(False,0,0),(False,64,0),(True,0,0),(True,64,0),(True,0,64)],
    ids=['raw0','raw-code64','disk0','disk-code64','disk-owner64'])
def test_repeated_normal_save_to_both_current_views(tmp_path,disk,code,owners,record_property):
    order=os.environ.get('RESTORE_RUNTIME_AUTHORITY_ORDER','default')
    if order not in ('default','mutable-first','pinned-first'):raise ValueError('invalid diagnostic authority order')
    readback=os.environ.get('RESTORE_RUNTIME_READBACK','sequential')
    from amiga_reversing.disasm import c_backend
    from tests.restore_workflow.fixture import ROOT
    record_property('runtime_engine',c_backend.native_backend_identity(ROOT))
    with fixture_case(tmp_path,disk,extra_code=code,extra_owners=owners) as (f,route),real_server() as origin:
        record_property('runtime_fixture',{'raw_sha256':__import__('hashlib').sha256(f['raw']).hexdigest()} if not disk else {'canonical_disk':True})
        result=asyncio.run(usable_session_case(origin,f,route,pinned_first=bool(code) if order=='default' else order=='pinned-first',readback=readback))
    record_property('runtime_order',order)
    record_property('warm_usable',json.dumps({'disk':disk,'code':code,'owners':owners,**result},sort_keys=True))
    failures=[(mode,metric,value['median'],value['max']) for mode,summary in result['summary'].items()
        for metric,value in summary.items() if metric in ('foreground_seconds','usable_seconds') and value['max']>.25]
    assert not failures,failures


@pytest.mark.parametrize('disk,code,authority',[(False,0,'pinned'),(True,64,'pinned'),(True,64,'mutable')],ids=['raw0-pinned','disk64-pinned','disk64-mutable'])
def test_one_light_phase_trace(tmp_path,record_property,disk,code,authority):
    with fixture_case(tmp_path,disk,extra_code=code) as (f,route),real_server() as origin:
        result=asyncio.run(usable_session_case(origin,f,route,cycles=0,trace=True,trace_authority=authority,readback='composite'))
    record_property('light_trace',json.dumps(result,sort_keys=True))
    events=result['trace']['events']
    assert events and not result['trace']['cprofile_enabled']
    for name in ('worker_lifetime','semantic_worker','native_ffi','stage','publication','final_guard','file_barrier','server_request'):
        assert any(e['name']==name for e in events),name
    assert all(e['thread_cpu_seconds']>=0 and e['self_thread_cpu_seconds']>=-1e-6 for e in events)
    assert all(e['synced_file_size']>0 for e in events if e['name']=='file_barrier')
    assert result['trace']['observation']['request_count']==3
    assert result['trace']['observation']['semantic_runs']==1


@pytest.mark.parametrize('disk,code',[(False,0),(True,64)],ids=['raw0','disk-code64'])
def test_matched_owned_result_handoff_on_one_admission(tmp_path,disk,code,record_property):
    import ast,subprocess,types
    from unittest.mock import patch
    from amiga_reversing.tools import source_definition_records as records
    from tests.restore_workflow.fixture import ROOT
    text=subprocess.check_output(['git','show','f1ef3ff8:amiga_reversing/tools/source_definition_records.py'],cwd=ROOT,text=True)
    cls=next(n for n in ast.parse(text).body if isinstance(n,ast.ClassDef) and n.name=='AcceptedRegionResult')
    old=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='__init__')
    scope=dict(records.__dict__)
    exec(compile(ast.Module(body=[old],type_ignores=[]),'<parent-result-ownership>','exec'),scope)
    parent=types.FunctionType(scope['__init__'].__code__,records.__dict__,'__init__',scope['__init__'].__defaults__)
    from tests.test_region_result_ownership import candidate_constructor
    current=candidate_constructor();results={}
    with fixture_case(tmp_path,disk,extra_code=code) as (f,route),real_server() as origin:
        for i,mode in enumerate(('new','old') if disk else ('old','new')):
            with patch.object(records.AcceptedRegionResult,'__init__',current if mode=='new' else parent):
                results[mode]=asyncio.run(usable_session_case(origin,f,route,prefix=mode,admit=i==0,pinned_first=bool(code)))
    record_property('matched_result_ownership',json.dumps({'disk':disk,'code':code,'results':results},sort_keys=True))
    # Rejected prototype diagnostic, not a replacement/default operating mode.
    # Full ordinary operations, not a component stopwatch: keep every miss.
    failures=[(version,mode,s['usable_seconds']['median'],s['usable_seconds']['max'])
        for version,result in results.items() for mode,s in result['summary'].items() if version=='new' and s['usable_seconds']['max']>.25]
    assert not failures,failures
