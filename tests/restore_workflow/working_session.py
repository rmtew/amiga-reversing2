from tests.restore_workflow.fixture import disk_session_fixture
"""One live normal-client session: propagation, local feedback and fixed scope.

Test-only. The full renderer is an untimed oracle, never a scoped-diff fallback.
"""
import contextlib
import copy
import hashlib
import json
import shutil
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

from tests.restore_workflow.cases import ContractFailure, OperationRefusal, check, source
from tests.restore_workflow.fixture import ROOT, fresh_server, nominal_pair_metadata, project_fixture, watch_ordinary_work
from tests.restore_workflow.scope import measured, set_phase


def oracle(before, after):
    """Exact changed symbolic operand/reference cells from full-render facts."""
    def cells(document):
        return {(r.get('source_section_index',0),r.get('source_offset',0),r.get('operand_index',0)):r['expression']
                for r in document['source_globals']['expressions'] if r['kind']==1}
    old,new=cells(before),cells(after)
    operands=[{'section_index':k[0],'source_offset':k[1],'operand_index':k[2],
               'before':old.get(k),'after':new.get(k)} for k in sorted(old.keys()|new.keys()) if old.get(k)!=new.get(k)]
    def refs(key):
        return [{'section_index':r['section_index'],'source_offset':r['source_offset'],
                 'operand_index':r['operand_index'],'symbol':r[key],'physical_target':None}
                for r in operands if r[key] is not None]
    removed=refs('before');added=refs('after')
    changed={r['source_offset'] for r in operands}
    comments=lambda d:{r['addr']:r['comment'] for r in d['policy'].get('entry_comments',[])}
    a,b=comments(before),comments(after)
    changed.update(k for k in a.keys()|b.keys() if a.get(k)!=b.get(k))
    # Fixture routine boundaries are explicit, independently assembled entries.
    routine=lambda offset: 0 if offset<6 else 6 if offset<12 else 12 if offset<18 else 18+4*((offset-18)//4)
    routines=sorted({routine(offset) for offset in changed})
    return {'affected_routines':routines,'operands':operands,'references':{'added':added,'removed':removed}}


def assert_diff(actual, expected, base, revision):
    check(actual.get('base_revision')==base and actual.get('revision')==revision,'diff is not pinned to both immutable revisions')
    for key in ('affected_routines','operands','references'):
        check(actual.get(key)==expected[key], 'scoped diff '+key+' differs from the full-render oracle (missing or unrelated change)')


def _document(fixture,disk):
    from tests.restore_workflow.fixture import accepted_owner
    with accepted_owner(fixture,member_id='main' if disk else None) as owner:return owner.document()


def _fixture_source(code,types):
    text=' SECTION code,code\n ORG $1000\n bsr.w helper\n rts\nhelper:\n move.w 2(a0),d0\n rts\n move.w 2(a1),d1\n rts\n'
    metadata=json.loads(json.dumps(nominal_pair_metadata(entry=6)))
    other=copy.deepcopy(metadata['custom_structs'][0]);other['name']='Other';other['fields'][0]['name']='extra'
    metadata['custom_structs'].append(other)
    for n in range(types):
        row=copy.deepcopy(other);row['name']='Unused'+str(n);metadata['custom_structs'].append(row)
    roots=[12]
    for n in range(code):roots.append(18+4*n);text+=' moveq #0,d2\n rts\n'
    metadata['seeded_code_entrypoints']=[{'hunk':0,'addr':offset,'name':'entry_'+str(offset),
      'seed_origin':'manual_analysis','review_status':'seeded','citation':'Public independent routine entry.'} for offset in roots]
    return text+' dc.w 0\n',metadata


def _sample(parent,fixture,*,disk,overlap,freeze,source_routing=None):
    from amiga_reversing.tools import definition_checkpoint as dc,definition_components as cc,definition_routine_inputs as routines,definition_type_scopes as scopes
    bindings={'member_id':'main'} if disk else {}
    session=type(parent)(parent.origin,fixture);session.requests=parent.requests
    request_start=len(session.requests)
    failures=[];result={'disk':disk,'overlapping_control':overlap,'failures':failures}
    def require(condition,message):
        if not condition:failures.append(message)
    def call(operation,**params):return session.call(operation,**bindings,**params)
    started=time.perf_counter()
    if source_routing is not None:
        check(not disk,'source routing candidate is qualified only for raw admission')
    admitted=call('state',migrate_current_definitions=True,
        **({'media_paths':fixture['media_paths']} if disk else {}),
        **({'source_routing':source_routing} if source_routing else {}))
    if source_routing:
        check(admitted['admission']['source_routing']==source_routing,'explicit routing profile was not admitted')
    result['source_routing']=source_routing or 'default'
    result['admission_seconds']=time.perf_counter()-started
    before=_document(fixture,disk);base=call('state')['revision']
    # Follow a real caller -> callee reference through normal query and browse.
    try:
        links=call('query',kind='references',source_offset=0,direction='outgoing')
        require(any(r.get('target_offset')==6 for r in links['items']),'normal reference query does not expose the real helper call')
    except OperationRefusal as error:
        failures.append('normal reference route unavailable: '+str(error))
    helper=call('inspect',source_offset=6);independent=call('inspect',source_offset=12)
    check('Pair_second' in helper['instructions']['items'][0]['text'],'baseline typed helper missing')
    check('Other_extra' not in independent['instructions']['items'][0]['text'],'independent input was already installed')
    entered,release=threading.Event(),threading.Event();invocations=[];guard=threading.Lock();clocks={}
    real=dc.reconcile_artifact;batch=None;foreground=None;completed=None
    def gate(*args,_real=real,**kwargs):
        with guard:invocations.append(1);first=len(invocations)==1
        if first:
            clocks['entered']=time.perf_counter();entered.set();check(release.wait(45),'working-session native gate watchdog expired')
        return _real(*args,**kwargs)
    local_native=routines._native;regional_native=scopes.region_bundle
    def local_gate(*args,**kwargs):return gate(*args,_real=local_native,**kwargs)
    with measured() as work,patch.object(dc,'reconcile_artifact',gate),patch.object(routines,'_native',local_gate), \
         patch.object(scopes,'region_bundle',lambda *a,**kw:gate(*a,_real=regional_native,**kw)):
        try:
            set_phase('live_batch');begin=time.perf_counter()
            proof={'reason':'Atomic field and reader note in one live session.','evidence_refs':[helper['locator']['row_key']]}
            batch=call('interpret_batch',expected_revision=base,entries=[
              {'command_id':'target.custom_struct_field.rename','context':helper.get('target_context',{'kind':'target'}),
               'parameters':{'struct_name':'Pair','offset':2,'name':'updated'},'evidence':proof},
              {'command_id':'comment.edit','context':helper['commands']['context'],
               'parameters':{'text':'Atomic reader observation.'},'evidence':proof}])
            result['batch_dispatch_seconds']=time.perf_counter()-begin
            check(entered.wait(30),'combined batch never reached genuine native propagation')
            set_phase('live_foreground');start=time.perf_counter()
            row=call('inspect',source_offset=12)
            result['foreground_browse_seconds']=time.perf_counter()-start
            target=6 if overlap else 12
            foreground=call('interpret',expected_revision=row['revision'],command_id='target.code.register_seed.add',
                context=row.get('target_context',{'kind':'target'}),parameters={'hunk':0,'addr':target,'register':'A0' if overlap else 'A1','struct_name':'Other'},
                evidence={'reason':'Overlapping input control.' if overlap else 'Independent nominal reader input.',
                          'evidence_refs':[row['locator']['row_key']]})
            foreground=session.complete(foreground,**bindings)
            result['foreground_completed_before_release']=not release.is_set()
            result['foreground_durable_seconds']=time.perf_counter()-start
            result['useful_overlap_seconds']=time.perf_counter()-start
            result['foreground_work']=foreground.get('job',{}).get('reconciliation')
        except (OperationRefusal,AssertionError) as error:
            failures.append('live propagation/foreground: '+str(error))
        finally:
            clocks['released']=time.perf_counter();release.set()
            if batch is not None:
                try:
                    completed=session.complete(batch,**bindings)
                    job=completed['job'];result['background_outcome']=job.get('outcome')
                    result['discarded_work']=job.get('discarded_work');result['retried_work']=job.get('retried_work')
                    result['batch_completed_seconds']=time.perf_counter()-begin
                    result['gate_held_seconds']=clocks['released']-clocks.get('entered',clocks['released'])
                    result['batch_ungated_seconds']=result['batch_completed_seconds']-result['gate_held_seconds']
                    result['batch_work']=job.get('reconciliation')
                except OperationRefusal as error:
                    result['background_outcome']=error.payload.get('outcome')
                    result['discarded_work']=error.payload.get('discarded_work');result['retried_work']=error.payload.get('retried_work')
                    result['background_refusal']=str(error)
                    result['batch_work']=error.payload.get('reconciliation')
            result['native_jobs']=len(invocations)
    result['actual_work']=work
    require(result.get('foreground_completed_before_release') is True,'foreground did not complete while propagation was gated')
    if overlap:
        require(result.get('background_outcome') in ('conflict','recomputed'),'true overlap lacks explicit dependency conflict/recompute')
    else:
        require(completed is not None,'independent edit prevented the atomic batch from saving')
        require(result.get('discarded_work')==result.get('retried_work')==0,'unrelated save discarded/retried the original job')
        for name in ('foreground_work','batch_work'):
            profile=result.get(name) or {}
            require(profile.get('ordinary_work',{}).get('whole_owner_document_materialized') is False,
                    name+' still materializes/reconciles the whole owner')
            for counter in ('decoded_instruction_visits','dependency_nodes_visited','copied_definition_bytes'):
                value=profile.get('ordinary_work',{}).get(counter)
                require(type(value) is int and value>=0,name+' lacks actual '+counter)
    state=call('state');revision=state['revision']
    # A fresh interpreter must see actual semantics, not just a pending result.
    with fresh_server() as (origin,_):
        reopened=type(parent)(origin,fixture)
        a=reopened.call('inspect',source_offset=6,**bindings)
        b=reopened.call('inspect',source_offset=12,**bindings)
        require(('Other_extra' if overlap else 'Pair_updated') in a['instructions']['items'][0]['text'],
                'fresh reopen lost the required helper operand')
        if not overlap:
            require('Other_extra' in b['instructions']['items'][0]['text'],'fresh reopen lost the independent operand')
            require('Atomic reader observation.' in str(a),'fresh reopen lost the atomic reader comment')
        session.requests.extend(reopened.requests)
    # No fallback render is allowed on the measured diff request.
    diff=None;snapshot=cc.CurrentDefinitions._source_snapshot;full=[]
    def snapshot_used(*args,**kwargs):full.append(1);return snapshot(*args,**kwargs)
    set_phase('live_diff')
    with measured(read_sets=True) as diff_actual,watch_ordinary_work() as diff_work,patch.object(cc.CurrentDefinitions,'_source_snapshot',snapshot_used):
        start=time.perf_counter()
        try:diff=call('query',kind='source_diff',base_revision=base,revision=revision)
        except OperationRefusal as error:failures.append('scoped diff unavailable: '+str(error))
        result['diff_seconds']=time.perf_counter()-start
    result['diff_work']=diff_work;result['diff_actual_work']=diff_actual;result['diff_full_snapshot_calls']=len(full)
    from tests.restore_workflow.scope import authenticated_read_set_failures
    failures.extend(authenticated_read_set_failures(diff_actual))
    require(not any(diff_work.values()) and not full,'scoped diff performed full analysis/render/rebuild')
    require(not any(row.get('document_calls',0) for row in diff_actual.values()),'scoped diff materialized the whole current document')
    # Full independent source construction is deliberately after the timed path.
    start=time.perf_counter();after=_document(fixture,disk)
    clean,artifact,_=dc.migrate(fixture['original'],after['policy'],member=after['member'],
       source_revision='working-session-clean-oracle',load_address=after['context']['load_address'],entry_address=after['context']['entry_address'],capture_source_definitions=True,
       **({'disk_owner_binding':after['disk_owner_binding']} if 'disk_owner_binding' in after else {}))
    with contextlib.closing(artifact):text=artifact.inline_source_text_with_profile()[0]
    require(all(clean[k]==after[k] for k in ('source_globals','source_selections','source_presentation')),
            'saved definitions differ from full analysis')
    require(source(session).replace('\r\n','\n').endswith(text.replace('\r\n','\n')),'saved full render differs from clean native source')
    expected=oracle(before,clean);result['full_oracle_seconds']=time.perf_counter()-start;result['oracle']=expected
    if overlap or completed is not None:
        intended=[6] if overlap else [6,12]
        require(expected['affected_routines']==intended,'full render contains unrelated or missing routine changes')
        require([row['source_offset'] for row in expected['operands']]==intended,
                'full render contains unrelated or missing operand changes')
    if expected['operands']:
        omitted={'base_revision':base,'revision':revision,**copy.deepcopy(expected)}
        omitted['operands'].pop()
        try:assert_diff(omitted,expected,base,revision)
        except AssertionError:result['missing_change_negative_control']=True
        else:failures.append('full-render oracle accepted a missing actual operand change')
    else:failures.append('missing-change control has no actual changed operand')
    if diff is not None:
        result['scoped_diff']=diff
        try:assert_diff(diff,expected,base,revision)
        except AssertionError as error:failures.append(str(error))
    if freeze:
        start=time.perf_counter();proof=session.call('verify',expected_revision=revision)
        result['frozen_verification_seconds']=time.perf_counter()-start
        require(proof.get('subject_revision')==revision and proof.get('exact') is True,'frozen rebuild did not certify the exact working revision')
        require(proof.get('coverage',{}).get('complete') is True,'frozen byte/placement coverage is incomplete')
        built={name:row for name,row in proof.get('members',{}).items() if row.get('kind')=='independent_assembly'}
        require({'main','overlay'}<=built.keys() and all(row.get('native_exact') and row.get('vasm_exact') for row in built.values()),
                'frozen proof did not independently assemble the actual code owners')
        require({name:row['sha256'] for name,row in proof.get('media',{}).items()}=={
                name:hashlib.sha256(Path(path).read_bytes()).hexdigest() for name,path in fixture['media_paths'].items()},
                'frozen rebuilt media or opaque tail differs from authenticated original inputs')
        result['frozen_native_vasm_media_exact']=not any('frozen' in failure for failure in failures)
    result['requests']=len(session.requests)-request_start
    return result


def working_session(parent,*,source_routing=None,raw_only=False):
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    from tests.test_disk_set import fixture as disk_fixture
    samples=[]
    with tempfile.TemporaryDirectory() as folder:
        variants=[('raw',0,0,0,False),('raw',64,0,0,False),('raw',0,16,0,False),
                  ('disk',0,0,0,False),('disk',0,0,8,False),('raw',0,0,0,True)]
        if raw_only:variants=[row for row in variants if row[0]=='raw']
        check(source_routing is None or raw_only,'explicit raw routing must not silently change the disk cohort')
        for n,(mode,code,types,owners,overlap) in enumerate(variants):
            text,metadata=_fixture_source(code,types);path=Path(folder)/('fixture'+str(n)+'.s');path.write_text(text)
            if mode=='raw':
                with project_fixture(source_path=path,metadata_fields=metadata) as fixture:
                    sample=_sample(parent,fixture,disk=False,overlap=overlap,freeze=False,source_routing=source_routing)
            else:
                directory=Path(tempfile.mkdtemp(prefix='restore_live_session_',dir=ROOT/'targets'));directory.rmdir()
                private=Path(folder)/str(n);private.mkdir()
                try:
                    raw,_=assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
                    _,target,paths,_=disk_fixture(private,project_root=ROOT,target_name=directory.name,
                        main_text=text,main_data=raw,return_offset=4,main_metadata=metadata,extra_owners=owners)
                    original=private/'main.bin';original.write_bytes(raw)
                    fixture=disk_session_fixture(target,paths,original=original)
                    sample=_sample(parent,fixture,disk=True,overlap=False,freeze=owners==0)
                finally:shutil.rmtree(directory)
            sample.update(mode=mode,unrelated_code=code,unrelated_types=types,unrelated_owners=owners,
                fixture_source_sha256=hashlib.sha256(text.encode()).hexdigest(),
                fixture_metadata_sha256=hashlib.sha256(json.dumps(metadata,sort_keys=True).encode()).hexdigest())
            samples.append(sample)
    failures=[failure for sample in samples for failure in sample['failures']]
    # Do not confuse a prompt dispatch with bounded completed analysis. The
    # exact native/copy work must stay fixed within each input mode.
    for mode in ('raw','disk'):
        for job in ('foreground_work','batch_work'):
            for metric in ('decoded_instruction_visits','dependency_nodes_visited','copied_definition_bytes'):
                values=[(s.get(job) or {}).get('ordinary_work',{}).get(metric) for s in samples
                        if s['mode']==mode and not s['overlapping_control']]
                if all(type(v) is int for v in values) and len(set(values))>1:
                    failures.append(mode+' '+job+' '+metric+' grows with unrelated state')
        for metric in ('object_hash_bytes','object_json_bytes_parsed','project_owner_revision_checks'):
            values=[sum(row.get(metric,0) for row in s['diff_actual_work'].values()) for s in samples
                    if s['mode']==mode and not s['overlapping_control']]
            if len(set(values))>1:failures.append(mode+' scoped diff '+metric+' grows with unrelated state')
    evidence={'samples':samples,'failures':failures,
      'foreground_max_seconds':max(s['foreground_browse_seconds'] for s in samples) if all('foreground_browse_seconds' in s for s in samples) else None,
      'completed_save_max_seconds':max(s['batch_ungated_seconds'] for s in samples if not s['overlapping_control']) if all('batch_ungated_seconds' in s for s in samples if not s['overlapping_control']) else None,
      'diff_max_seconds':max(s['diff_seconds'] for s in samples),
      'timing_limit':'A missing completion is not a zero-valued success; correctness remains red.',
      'frozen_rebuild_count':sum('frozen_verification_seconds' in s for s in samples)}
    if failures:raise ContractFailure('combined live working session remains unqualified',evidence)
    return evidence
