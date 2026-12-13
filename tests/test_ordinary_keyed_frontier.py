"""Normal shared-producer frontier, not an opt-in source encoding witness."""
import contextlib
import json
import time
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_components as cc,definition_type_scopes as scopes,definition_group_index as indexes
from tests.restore_workflow.fixture import real_server,fresh_server,ROOT,watch_ordinary_work
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured,set_phase


def totals(work):
    result={}
    for phase,values in work.items():
        if phase.startswith('__'):continue
        for key,value in values.items():
            if type(value) in (int,float):
                result[key]=max(result.get(key,0),value) if key.startswith('budget_max_') else result.get(key,0)+value
    return result


def ordinary_frontier_sample(folder,disk,axis,count,*,details=None,inject_payload=False,inject_index=False,composite=False):
    """Shared normal-route witness; assertions on gates stay in the test.

    The same witness is usable against the frozen parent without crediting
    its missing frontier as a pass. No dispatch/result/authority substitution.
    """
    from amiga_reversing.tools import source_definition_records as sr
    classes=[];classifier=getattr(sr,'nominal_frontier_coverage',None)
    def classify(*args,**kwargs):
        record,work=classifier(*args,**kwargs);classes.append({'state':record['state'],'work':work});return record,work
    with fixture_case(folder,disk,**({'extra_'+axis:count} if axis!='history' else {})) as (f,route),real_server() as origin:
        c=Session(origin,f)
        with (patch.object(sr,'nominal_frontier_coverage',classify) if classifier else contextlib.nullcontext()),measured(allocation_counts=True) as admission:
            set_phase('frontier_admission');began=time.perf_counter()
            base=c.call('state',migrate_current_definitions=True,**route)['revision'];admission_seconds=time.perf_counter()-began
        history_setup=None
        if axis=='history':
            from tests.restore_workflow.cases import mutate
            history_start=time.perf_counter();history_requests=len(c.requests)
            for n in range(count):mutate(c,'comment.edit',{'text':f'Independent retained revision {n}.'},offset=0)
            base=c.call('state',**route)['revision']
            history_setup={'accepted_saves':count,'requests':len(c.requests)-history_requests,'seconds':time.perf_counter()-history_start}
        row=c.call('inspect',source_offset=6,**route);families=[];guards=[]
        logical=indexes.logical_identity;factory=scopes._dependency_guard
        def identity(group):families.append('/'.join(group['path']));return logical(group)
        def guard(*args,**kw):value=factory(*args,**kw);guards.append(value);return value
        def no_document(*args,**kw):raise AssertionError('ordinary save/readback hydrated the owner')
        from amiga_reversing.tools import definition_region_storage as region_storage,definition_owned_program as primary
        evaluate=region_storage.evaluate
        def consume_unrelated(*args,**kw):
            subject=args[0] if isinstance(args[0],cc.CurrentDefinitions) else kw['accepted_subject']
            if inject_payload:primary.at(subject,12)
            if inject_index:
                from tests.restore_workflow.index_budget import BUDGET
                index=subject.manifest['groups'][primary.GROUP]['chunks'].index
                for _ in range(BUDGET.routes+1):index[primary.key(0,6)]
            return evaluate(*args,**kw)
        with patch.object(indexes,'logical_identity',identity),patch.object(scopes,'_dependency_guard',guard), \
             patch.object(cc.CurrentDefinitions,'document',no_document),patch.object(region_storage,'evaluate',consume_unrelated),watch_ordinary_work() as ordinary,measured(read_sets=True,allocation_counts=True) as work:
            set_phase('frontier_save');began=time.perf_counter()
            pending=c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'keyed',comment='One atomic frontier note.'),**route)
            foreground=time.perf_counter()-began
            saved=c.complete(pending,**({'member_id':route['member_id']} if disk else {}));durable=time.perf_counter()-began
            set_phase('frontier_readback')
            seen=c.call('inspect',expected_revision=saved['revision'],source_offset=6,
                **({'include_outgoing_references':True} if composite else {}),**route)
            refs=(seen['outgoing_references'] if composite else
                c.call('query',kind='references',expected_revision=saved['revision'],source_offset=6,direction='outgoing',**route))
            usable=time.perf_counter()-began
        if details is not None:
            details.update(work)
            # Offline shape attribution after measured requests, before fixture
            # removal. Never omit these bytes from the ordinary work counters.
            shapes={}
            for phase in work.values():
                if not isinstance(phase,dict):continue
                for path,record in phase.get('object_read_set',{}).items():
                    if path in shapes:continue
                    from pathlib import Path
                    value=json.loads(Path(path).read_bytes())
                    shape={'size':record['size'],'keys':sorted(value) if isinstance(value,dict) else [],'category':record['category']}
                    if isinstance(value,dict) and set(value)=={'key','value'}:shape['route_key']=value['key']
                    if isinstance(value,dict) and set(value)=={'run','next'}:shape['run_nibbles']=len(value['run'])
                    if isinstance(value,dict) and set(value)=={'children'}:
                        import base64
                        from amiga_reversing.tools.definition_key_encoding import EMPTY
                        raw=base64.b64decode(value['children']);shape['present_children']=sum(raw[n:n+32]!=bytes.fromhex(EMPTY) for n in range(0,512,32))
                    if record['category']=='definition' and isinstance(value,list) and len(value)==7 and all(type(v) is int for v in value[:4]):
                        shape['owned_source_site']=[value[0],value[1],value[2]]
                    shapes[path]=shape
            details['__wire_shapes__']=shapes
        assert 'Pair_keyed' in str(seen) and 'One atomic frontier note.' in str(seen)
        assert 'Pair_keyed' in str(refs)
        assert saved['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
        with fresh_server() as (fresh,_):
            r=Session(fresh,f);assert 'Pair_keyed' in str(r.call('inspect',source_offset=6,**route))
            assert r.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)['revision']==base
        return {'unrelated':count,'axis':axis,'disk':disk,'admission':totals(admission),'class_producers':classes,
            'admission_seconds':admission_seconds,'history_setup':history_setup,'ordinary_entry_counts':ordinary,'operation':totals(work),'logical_families':families,
            'guards':[{'policy':g.primary_policy_reads,'labels':g.primary_label_reads,'strict':list(g.strict_names)} for g in guards],
            'clocks':{'foreground':foreground,'durable':durable,'usable':usable,'instrumented':True},
            'reconciliation':saved['job']['reconciliation']}


@pytest.mark.parametrize('disk,axis',[(False,'code'),(True,'code'),(True,'owners')])
def test_normal_frontier_consumes_keyed_claims_and_reports_total_growth(tmp_path,disk,axis,record_property):
    samples=[]
    for count in (0,64):
        folder=tmp_path/str(count);folder.mkdir();samples.append(ordinary_frontier_sample(folder,disk,axis,count))
    record_property('ordinary_frontier',json.dumps(samples,sort_keys=True))
    for sample in samples:
        assert sample['guards'] and all(g['policy'] and g['labels'] for g in sample['guards'])
        assert not [p for p in sample['logical_families'] if p.startswith('definitions/') or p in (
            'source_globals/labels','policy/seeded_code_labels','policy/function_summaries','policy/seeded_code_entrypoints')],sample['logical_families']
    # Exact total work remains separate and red if ancestry still grows.
    failures=[]
    for key in ('object_hash_bytes','object_hash_bytes_under_lock','object_json_bytes_parsed','index_node_lookups'):
        values=[s['operation'].get(key) for s in samples]
        assert all(type(v) is int and v>0 for v in values),('instrumentation missing',key,values)
        if values[0]!=values[1]:failures.append((key,values))
    assert not failures,failures


@pytest.mark.parametrize('damage',['unknown','missing_policy','missing_labels'])
def test_frontier_missing_claim_retains_wider_refusal(tmp_path,damage):
    from amiga_reversing.disasm.restoration_current import open_current
    from amiga_reversing.tools import definition_checkpoint as dc
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (f,route),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        current=open_current(f['root'],project_root=ROOT);key=scopes.PREFIX+'Pair';record=current.value(key)
        assert scopes.complete_frontier(record)
        if damage=='unknown':record['input_frontier']={**record['input_frontier'],'state':'unknown'}
        else:record.pop('policy_reads' if damage=='missing_policy' else 'label_reads')
        with current.store._lock(exclusive=True):
            root=cc._publish(current.store,{**current.manifest,'groups':current.manifest['groups'].changed(
                {key:cc._group(current.store.root,['source_type_inputs','Pair'],record)})})
        row=c.call('inspect',source_offset=6);widened=[]
        def wider(*a,**kw):widened.append(True);raise ValueError('frontier is unknown; wider producer required')
        with patch.object(dc,'reconcile_artifact',wider),pytest.raises(OperationRefusal,match='frontier is unknown'):
            c.complete(c.call('interpret_batch',expected_revision=root['revision'],entries=field_batch(row,'must_refuse')))
        assert widened and c.call('state')['revision']==root['revision']


@pytest.mark.parametrize('damage',['globals','storage','opaque'])
def test_native_source_generation_is_a_publication_input(tmp_path,damage):
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        row=c.call('inspect',source_offset=6);head=(f['root']/'.restore-current/HEAD').read_bytes()
        stage=cc.ScopedComponentUpdate.stage;changed=[]
        def omit(update,*args,**kwargs):
            result=stage(update,*args,**kwargs)
            if not changed:
                assert update.source_results,'normal writer did not retain its native producer claim'
                native=update.source_results[0].native
                assert 'candidate_globals' in native
                if damage=='globals':native.pop('candidate_globals')
                elif damage=='storage':native['storage']['complete']=False
                else:update.source_results[0].retained_opaque=True
                changed.append(True)
            return result
        with patch.object(cc.ScopedComponentUpdate,'stage',omit),pytest.raises(OperationRefusal,match='prepared publication inputs changed'):
            c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'must_not_land')))
        assert changed and (f['root']/'.restore-current/HEAD').read_bytes()==head
        with fresh_server() as (fresh,_):assert 'Pair_second' in str(Session(fresh,f).call('inspect',source_offset=6))


@pytest.mark.parametrize('damage',['unknown_provider','wrong_source_identity'])
def test_frontier_provider_does_not_borrow_completeness_from_saved_proof(tmp_path,damage):
    from amiga_reversing.disasm.restoration_current import open_current
    from amiga_reversing.tools import definition_physical_policy as physical
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (f,route),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        current=open_current(f['root'],project_root=ROOT)
        assert scopes.complete_frontier(current.value(scopes.PREFIX+'Pair'))
        authority=dict(current.manifest['groups'][physical.GROUP]);coverage=dict(authority['nominal_coverage'])
        assert coverage['state']=='complete'
        if damage=='unknown_provider':coverage['state']='unknown'
        else:coverage['source_identity']='0'*64
        authority['nominal_coverage']=coverage
        with current.store._lock(exclusive=True):
            root=cc._publish(current.store,{**current.manifest,'groups':current.manifest['groups'].changed({physical.GROUP:authority})})
        head=(f['root']/'.restore-current/HEAD').read_bytes()
        row=c.call('inspect',source_offset=6)
        from amiga_reversing.tools import definition_checkpoint as dc
        widened=[]
        def wider(*args,**kwargs):
            widened.append(True);raise ValueError('unknown provider requires wider native generation')
        with patch.object(dc,'reconcile_artifact',wider),pytest.raises(OperationRefusal):
            c.complete(c.call('interpret_batch',expected_revision=root['revision'],entries=field_batch(row,'unsupported')))
        if damage=='unknown_provider':assert widened,'unknown provider silently borrowed bounded permission'
        assert (f['root']/'.restore-current/HEAD').read_bytes()==head


@pytest.mark.parametrize('disk',[False,True])
def test_unrelated_namespace_contribution_composes_with_pending_nominal_save(tmp_path,disk):
    import threading
    entered,release=threading.Event(),threading.Event();stage=cc.ScopedComponentUpdate.stage
    def gate(update,*args,**kwargs):
        result=stage(update,*args,**kwargs)
        if not entered.is_set():entered.set();assert release.wait(20),'publication watchdog'
        return result
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',source_offset=6,**route);completion={'member_id':route['member_id']} if disk else {}
        with patch.object(cc.ScopedComponentUpdate,'stage',gate):
            pending=c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'composed'),**route)
            try:
                assert entered.wait(15),'normal result did not reach publication'
                label=c.call('inspect',source_offset=12,row_kind='label',**route)
                command=next(r for r in label['commands']['commands'] if r['command_id']=='label.rename')
                named=c.complete(c.call('interpret',expected_revision=base,command_id='label.rename',
                    context=command['target_context'],parameters={'name':'unrelated_namespace'},
                    evidence={'reason':'Independent naming outside the typed reader.',
                              'evidence_refs':[label['locator']['row_key']]},**route),**completion)
            finally:release.set()
            saved=c.complete(pending,**completion)
        job=c.call('state',job_id=pending['job']['job_id'],**completion)['job']
        assert job['discarded_work']==0 and job['retried_work']==0
        with fresh_server() as (fresh,_):
            r=Session(fresh,f)
            assert 'Pair_composed' in str(r.call('inspect',source_offset=6,**route))
            assert 'unrelated_namespace' in str(r.call('inspect',source_offset=12,row_kind='label',**route))
            undone=r.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)
            assert 'Pair_second' in str(r.call('inspect',source_offset=6,**route))
            assert 'unrelated_namespace' in str(r.call('inspect',source_offset=12,row_kind='label',**route))
            action=named.get('action') or named['actions'][0]
            assert r.call('rollback',expected_revision=undone['revision'],action_id=action['action_id'],**route)['revision']==base
