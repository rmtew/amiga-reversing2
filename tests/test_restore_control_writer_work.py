"""Normal label/control writers: same touched effect, independent cold growth."""
import json
import os
import time
import tracemalloc
from pathlib import Path

import pytest

from amiga_reversing.tools import definition_type_scopes as scopes
from amiga_reversing.disasm import restoration_current as normal
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server,fresh_server
from tests.restore_workflow.working_session import _fixture_source
from tests.restore_workflow.cases import mutate,undo,source,clean_reopen_agreement,OperationRefusal
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured,set_phase


def workload(labels,routines):
    text,metadata=_fixture_source(0,0)
    # The always-reachable third routine supplies label sites without adding
    # routines. The raw tail supplies independent roots without adding labels.
    text=text.removesuffix(' dc.w 0\n')
    text=text.removesuffix(' rts\n')+' moveq #0,d2\n'*64+' rts\n'
    tail=146
    text+=' moveq #7,d1\n rts\n'*65+' dc.w 0\n'
    metadata['seeded_code_labels']=[{'hunk':0,'addr':12,'name':'Carrier',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Shared public namespace negative.'}]
    metadata['seeded_code_labels'] += [{'hunk':0,'addr':16+2*n,'name':f'unrelated_label_{n}',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent accepted carrier instruction.'} for n in range(labels)]
    metadata['seeded_code_entrypoints'] += [{'hunk':0,'addr':tail+4+4*n,'name':f'unrelated_root_{n}',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent public raw-tail routine.'} for n in range(routines)]
    return text,metadata,tail


def test_normal_label_and_control_writes_do_not_rescan_unrelated_metadata(tmp_path,record_property):
    samples=[];failures=[]
    for labels,routines in ((0,0),(64,0),(0,64)):
        text,metadata,tail=workload(labels,routines);path=tmp_path/f'{labels}-{routines}.s';path.write_text(text)
        with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
            c=Session(origin,fixture);began=time.perf_counter()
            c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
            admission=time.perf_counter()-began;base=c.ready()['revision'];original=source(c)
            rows=[]
            def execute(kind,command,parameters,**where):
                before=c.ready()['revision'];set_phase('writer_'+kind)
                tracemalloc.start();began=time.perf_counter()
                with measured(read_sets=True,allocation_counts=True) as work:
                    changed=mutate(c,command,parameters,**where)
                elapsed=time.perf_counter()-began;live,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
                # Full clean analysis/reopen is an untimed oracle, not an edit precondition.
                oracle_began=time.perf_counter();clean_reopen_agreement(c)
                oracle_seconds=time.perf_counter()-oracle_began
                with pytest.raises(OperationRefusal,match='stale|revision'):
                    c.call('interpret',expected_revision=before,command_id=command,context={'kind':'target'},parameters=parameters,
                        evidence={'reason':'Real stale writer base.','evidence_refs':['stale-public-control']})
                rows.append({'kind':kind,'command':command,'seconds_with_observers':elapsed,'work':work,
                    'python_traced_live_bytes':live,'python_traced_peak_bytes':peak,
                    'oracle_seconds':oracle_seconds,'clean_reopen':True,'stale_refused':True,
                    'reconciliation':changed.get('job',{}).get('reconciliation')})
                return changed
            added=execute('label_add','target.code_label.add',{'hunk':0,'addr':6,'name':'named_helper'})
            added_text=source(c)
            edited=execute('label_edit','target.code_label.add',{'hunk':0,'addr':6,'name':'changed_helper'})
            undo(c,edited['action']);assert source(c)==added_text
            renamed=execute('label_rename','label.rename',{'name':'renamed_helper'},offset=6,row_kind='label')
            undo(c,renamed['action']);assert source(c)==added_text
            removed=execute('label_delete','target.code_label.remove',{'label_id':added['action']['label']['label_id']})
            undo(c,removed['action']);undo(c,added['action']);assert c.ready()['revision']==base and source(c)==original
            seeded=execute('control_add','target.code.seed',{'hunk':0,'addr':tail,'name':'candidate_entry'})
            changed=execute('control_edit','target.code.seed',{'hunk':0,'addr':tail,'name':'candidate_changed'})
            undo(c,changed['action'])
            deleted=execute('control_delete','target.seed.remove',{'seed_id':seeded['action']['seed']['seed_id']})
            undo(c,deleted['action']);undo(c,seeded['action']);assert c.ready()['revision']==base and source(c)==original
            with fresh_server() as (fresh_origin,work):assert source(Session(fresh_origin,fixture))==original
            assert not any(work.values())
            samples.append({'extra_labels':labels,'extra_routines':routines,'admission_seconds':admission,'rows':rows,'exact_inverse':True})
    for index,kind in enumerate([r['kind'] for r in samples[0]['rows']]):
        values=[]
        for s in samples:
            row=s['rows'][index];total=0
            for phase in row['work'].values():
                total+=sum(v['bytes'] for v in phase.get('control_metadata_canonicalization',{}).values())
            values.append(total)
        if len(set(values))>1:failures.append(kind+' primary identity canonicalization grows with unrelated metadata')
    evidence={'samples':samples,'failures':failures,'allocation_limit':'tracemalloc is server+driver Python live/peak, not total allocator calls; excludes CLI child and native allocations. Native TLS counts are measured on the actual semantic worker, qualified only for stable admitted images and enabled counters; no all-process allocator claim.'}
    if dest:=os.environ.get('RESTORE_CONTROL_WRITER_RECEIPT'):
        Path(dest).write_text(json.dumps(evidence,indent=2,sort_keys=True)+'\n')
    record_property('writer_work',{'failures':failures,'samples':len(samples)})
    assert failures==[],failures


def test_writer_worker_allocation_and_json_coverage(tmp_path,record_property):
    """Repair TLS coverage on two real writers, without repeating clean oracles."""
    samples=[]
    for labels,routines in ((0,0),(64,0),(0,64)):
        text,metadata,tail=workload(labels,routines);path=tmp_path/f'alloc-{labels}-{routines}.s';path.write_text(text)
        with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
            c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
            base=c.ready()['revision'];original=source(c);rows=[]
            for kind,command,parameters in (
                ('label_add','target.code_label.add',{'hunk':0,'addr':6,'name':'named_helper'}),
                ('control_add','target.code.seed',{'hunk':0,'addr':tail,'name':'candidate_entry'})):
                set_phase('alloc_'+kind)
                with measured(read_sets=True,allocation_counts=True) as work:
                    changed=mutate(c,command,parameters)
                jobs=[v for k,v in work.items() if k.endswith(':semantic_job')]
                assert len(jobs)==1 and jobs[0].get('native_allocation_counting_qualified')==1
                assert jobs[0]['native_allocation_calls']>0 and jobs[0]['native_allocation_requested_bytes']>0
                assert jobs[0]['stdlib_json_parse_calls']>0 and jobs[0]['canonical_serialization_calls']>0
                if kind=='label_add':assert 'named_helper' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
                else:assert len(c.call('query',kind='instructions',source_offset=tail,end_offset=tail+4)['items'])==2
                undo(c,changed['action']);assert c.ready()['revision']==base and source(c)==original
                rows.append({'kind':kind,'work':work})
            samples.append({'extra_labels':labels,'extra_routines':routines,'rows':rows,'exact_inverse':True})
    if dest:=os.environ.get('RESTORE_CONTROL_ALLOC_RECEIPT'):
        Path(dest).write_text(json.dumps({'samples':samples,'limits':'Native counters cover successful instrumented native requests on the actual worker and stable admitted images. Python/CLI/libc total allocator events are not counted; stdlib JSON and canonical counters overlap.'},indent=2,sort_keys=True)+'\n')
    record_property('worker_allocation_counts',{'qualified_samples':6})


def test_writer_canonicalization_observer_has_positive_canary():
    from amiga_reversing.tools import definition_checkpoint as dc
    value={'path':['source_globals','labels'],'kind':'value','object':{'sha256':'a'*64,'size':2}}
    expected=dc.canonical(value)
    set_phase('writer_canary')
    with measured() as work:assert dc.canonical(value)==expected
    phases=[v for k,v in work.items() if k!='__coverage__']
    assert sum(v.get('canonical_serialization_calls',0) for v in phases)==1
    assert sum(v.get('canonical_serialized_bytes',0) for v in phases)==len(expected)
    assert sum(v.get('control_metadata_canonicalization',{}).get('source_globals/labels',{}).get('bytes',0) for v in phases)==len(expected)


def test_writer_replay_and_real_namespace_collision_refuse(tmp_path):
    from amiga_reversing.disasm.manual_action_catalog import target_action_catalog
    text,metadata,_=workload(0,0);path=tmp_path/'negative.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        row=c.call('inspect',source_offset=0)
        command=next(r for r in target_action_catalog() if r['action_id']=='target.code_label.add')
        args={'expected_revision':base,'command_id':'target.code_label.add','context':command['target_context'],
            'parameters':{'hunk':0,'addr':6,'name':'named_helper'},
            'evidence':{'reason':'Exact normal namespace/stale negative.','evidence_refs':[row['locator']['row_key']]}}
        saved=c.complete(c.call('interpret',**args));current=saved['revision']
        with pytest.raises(OperationRefusal,match='stale|revision'):c.call('interpret',**args)
        # Carrier is a real different authored definition at source12.
        with pytest.raises(OperationRefusal):
            c.complete(c.call('interpret',**{**args,'expected_revision':current,
                'parameters':{'hunk':0,'addr':6,'name':'Carrier'}}))
        assert c.ready()['revision']==current
        assert 'named_helper' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
        undo(c,saved['action']);assert c.ready()['revision']==base
