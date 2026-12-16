"""Separate causal work trace; these hooked clocks are not latency samples."""
import json,time,threading
from functools import wraps
import pytest
from amiga_reversing.tools import definition_type_scopes as scopes,definition_append_current as append
from tests.test_restore_propagation_gate import caller_entry_case
from tests.test_restore_append_region_frontier import Client
from tests.test_restore_authored_identity import change
from tests.restore_workflow.fixture import fixture_backend,real_server
from tests.restore_workflow.scope import measured,set_phase

@pytest.mark.parametrize('disk',[False,True])
def test_mutable_caller_stage_trace(tmp_path,disk,monkeypatch,record_property):
    events=[]
    def watch(owner,name,label):
        original=getattr(owner,name)
        @wraps(original)
        def call(*args,**kw):
            began,cpu=time.perf_counter(),time.thread_time();thread=threading.get_ident()
            try:return original(*args,**kw)
            finally:events.append({'stage':label,'thread':thread,'start':began,'end':time.perf_counter(),'thread_cpu_seconds':time.thread_time()-cpu})
        monkeypatch.setattr(owner,name,call)
    with fixture_backend('append-first'),caller_entry_case(tmp_path,disk,64) as (f,s),real_server() as origin:
        c=Client(origin,f);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        view=c.call('inspect',source_offset=s+56+640,expected_revision=base,include_outgoing_references=True)
        watch(scopes,'_save','semantic_save_inclusive')
        watch(scopes,'with_region_generation','native_generation_inclusive')
        watch(scopes,'region_bundle','native_paired_bundle')
        watch(append.AppendCurrent,'publish_batch','publication_inclusive')
        with measured(read_sets=True,allocation_counts=True) as work:
            set_phase('mutable_save');t=time.perf_counter();saved=change(c,s,'target.code.register_seed.add',{'hunk':0,'addr':s+50,'register':'A4','struct_name':'Other'});durable=time.perf_counter()-t
            set_phase('mutable_current');view=c.call('inspect',source_offset=s+56+640,expected_revision=saved['revision'],read_scope='current',include_outgoing_references=True);usable=time.perf_counter()-t
        assert view['revision']==view['outgoing_references']['revision']==saved['revision']
        assert 'Other_other' in view['source_definition_row']['text'] and 'Other_other' in str(view['outgoing_references']['items'])
        record_property('mutable_trace',json.dumps({'disk':disk,'code':64,'hooked_not_latency_qualification':True,'stage_nesting':'semantic_save includes native_generation and publication; native_generation includes bundle; do not sum nested intervals','events':events,'work':work,'job':saved['job'],'requests':c.requests,'durable_seconds':durable,'usable_seconds':usable}))
