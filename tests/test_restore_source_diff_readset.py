"""Normal read-set safety and a reproducible compressed-index bound failure.

These controls qualify the existing reader. A passing counterexample test does
not turn the frozen live-session fixed-work assertion green.
"""
import collections
import contextlib
import copy
import json
import shutil
from pathlib import Path
from unittest.mock import patch

import pytest

from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_project_index import OwnerIndex
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.fixture import ROOT,real_server,fresh_server,watch_ordinary_work
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured,set_phase
from tests.restore_workflow.working_session import _document,oracle,assert_diff
from tests.test_definition_group_index import owner


def records(work):
    return [record for row in work.values() for record in row.get('object_read_set',{}).values()]


def totals(work):
    rs=records(work)
    return {'objects':len(rs),
        'initial_bytes':sum(r['size']*r['initial_calls'] for r in rs),
        'guard_bytes':sum(r['size']*r['recheck_calls'] for r in rs),
        'parsed_bytes':sum(r['parse_bytes'] for r in rs),
        'duplicate_initial_calls':sum(max(0,r['initial_calls']-1) for r in rs),
        'duplicate_parse_calls':sum(max(0,r['parse_calls']-1) for r in rs)}


def test_source_routing_history_comparison_is_explicit_compatibility(tmp_path,record_property):
    with fixture_case(tmp_path,False,extra_code=8) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True)['revision']
        before=_document(fixture,False)
        admitted=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=base)['revision']
        assert _document(fixture,False)==before
        set_phase('history_compatibility')
        with measured() as work:
            diff=c.call('query',kind='source_diff',base_revision=base,revision=admitted)
        assert_diff(diff,oracle(before,before),base,admitted)
        for field in ('comments','source_decisions','global_definitions'):
            assert not diff[field]
        assert not any(diff['source_expression_decisions'].values())
        assert diff['comparison_scope']=='encoding_compatibility_scan'
        assert diff['bounded_work_qualified'] is False
        assert sum(row.get('index_keys_enumerated',0) for row in work.values())>0
        same=c.call('query',kind='source_diff',base_revision=admitted,revision=admitted)
        assert same['comparison_scope']=='admitted_source_routes_v2'
        record_property('history_compatibility',{'authored_delta_empty':True,
            'scope':diff['comparison_scope'],'index_keys_enumerated':sum(row.get('index_keys_enumerated',0) for row in work.values())})


def test_diff_different_unique_before_after_extents_remain_unassigned(tmp_path,record_property):
    from tests.restore_workflow.fixture import project_fixture
    from amiga_reversing.tools import definition_type_scopes as scopes,definition_checkpoint as dc
    path=tmp_path/'suffix.s'
    path.write_text(' SECTION code,code\n ORG $1000\n moveq #0,d0\n moveq #1,d1\n moveq #2,d2\n rts\n')
    with project_fixture(source_path=path) as fixture,real_server() as origin:
        c=Session(origin,fixture)
        base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        current,_=owner(fixture,False,{})
        before=current.document();raw=current.raw
        units=before['source_selections'];dll=dc.cb._platform_file_dll(ROOT)
        # Both starts are real decoded instruction boundaries with independently
        # checked closed control extents; no alias/range guess supplies a root.
        records={start:scopes.control_boundary(before,raw,[u for u in units if u['source_offset']>=start],dll)
            for start in (0,2)}
        assert all(r['closed'] and r['end']==8 for r in records.values())
        row=c.call('inspect',source_offset=4)
        note=c.call('interpret',command_id='comment.edit',expected_revision=base,
            context=row['commands']['context'],parameters={'text':'Visible delta across changed extent ownership.'},
            evidence={'reason':'Public suffix control.','evidence_refs':[row['locator']['row_key']]})
        changed,_=owner(fixture,False,{})
        groups=changed.manifest['groups']
        replacements={scopes.ROUTINES+f'{2:08x}':cc._group(changed.store.root,['source_routine_boundaries',f'{2:08x}'],records[2])}
        removed=[name for name in groups if name.startswith(scopes.ROUTINES)]
        with changed.store._lock(exclusive=True):
            final=cc._publish(changed.store,{**changed.manifest,'groups':groups.changed(replacements,removed)})
        after=_document(fixture,False)
        # Full accepted extent scan is deliberately independent of the index.
        candidates=lambda doc:{r['start'] for r in doc['source_routine_boundaries'].values()
            if r['closed'] and r['start']<=4<r['end']}
        assert candidates(before)=={0} and candidates(after)=={2}
        clean,artifact,_=dc.migrate(current.original,after['policy'],member=after['member'],source_revision='extent-full-oracle',
            load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
        with contextlib.closing(artifact):
            assert all(clean[k]==after[k] for k in ('source_globals','source_selections','source_presentation'))
            assert 'Visible delta across changed extent ownership.' in artifact.inline_source_text_with_profile()[0]
        diff=c.call('query',kind='source_diff',base_revision=base,revision=final['revision'])
        assert diff['affected_routines']==[] and diff['routine_details']==[]
        assert diff['unassigned']==[{'section_index':0,'source_offset':4,'reason':'no unique admitted routine boundary'}]
        assert diff['comments']==[{'section_index':0,'source_offset':4,'before':None,'after':after['policy']['entry_comments'][0]['comment']}]
        assert diff['operands']==[] and diff['source_decisions']==[]
        record_property('unique_extent_union',{'before':[0],'after':[2],'actual_delta_visible':True,'assigned':False,'full_oracle':True})


@pytest.fixture(scope='module')
def source_route_cost_matrix():return {}


@pytest.mark.parametrize('routing',[None,'source-routes-v2'],ids=['current','candidate'])
def test_normal_diff_fixed_touch_total_work(tmp_path,record_property,routing,source_route_cost_matrix):
    """Existing live-session edit, exact authenticated work at 0/64 routines."""
    samples=[]
    for code in (0,64):
        folder=tmp_path/str(code);folder.mkdir()
        with fixture_case(folder,False,extra_code=code) as (fixture,route),real_server() as origin:
            c=Session(origin,fixture)
            import time
            set_phase('route_admission');began=time.perf_counter()
            with measured() as admission:
                opened=c.call('state',migrate_current_definitions=True,
                    **({'source_routing':routing} if routing else {}))
                if routing:assert opened['admission']['source_routing']==routing
                base=opened['revision']
            admission_seconds=time.perf_counter()-began
            before=_document(fixture,False)
            prior,_=owner(fixture,False,{})
            if routing:assert prior.manifest.get('source_routing')==routing
            admitted_files=list((prior.store.root/'objects').glob('*.json'))
            admitted_storage={'objects':len(admitted_files),'bytes':sum(p.stat().st_size for p in admitted_files)}
            row=c.call('inspect',source_offset=6)
            set_phase('route_save');began=time.perf_counter()
            with measured(read_sets=True) as save:
                changed=c.complete(c.call('interpret_batch',expected_revision=base,
                    entries=field_batch(row,'fixed_touch_field',comment='Fixed touched field and note.')))
            save_seconds=time.perf_counter()-began
            query={'kind':'source_diff','base_revision':base,'revision':changed['revision']}
            pool_before_diff=resources.POOL.counters()
            set_phase('fixed_diff')
            with measured(read_sets=True) as work:actual=c.call('query',**query)
            from tests.restore_workflow.scope import authenticated_read_set_failures
            assert not authenticated_read_set_failures(work)
            current,_=owner(fixture,False,{})
            roles=collections.defaultdict(set);roots=[]
            for view in (prior,current):
                roots.append(('owner/group-routing',view.manifest['groups'].descriptor['sha256']))
                roots.append(('routine-attribution',view.manifest['routine_attribution_index']['index']['sha256']))
                for name,group in view.manifest['groups'].items():
                    for identity in (cc.order_object(group),group.get('object')):
                        if identity:roles[identity['sha256']].add(name)
                    chunks=group.get('chunks',{})
                    if hasattr(chunks,'descriptor'):roots.append((name+'/routing',chunks.descriptor['sha256']))
                    for key,d in chunks.items():roles[d['sha256']].add(name+':'+key)
            wire={rec['sha256']:json.loads(Path(path).read_bytes()) for phase in list(work.values())+list(save.values())
                for path,rec in phase.get('object_read_set',{}).items()}
            def assign(role,identity,visited):
                if identity in visited or identity not in wire:return
                visited.add(identity);roles[identity].add(role);value=wire[identity]
                if not isinstance(value,dict):return
                if set(value)=={'page'}:
                    for n in range(0,len(value['page']),64):assign(role,value['page'][n:n+64],visited)
                elif set(value)=={'children'}:
                    import base64
                    raw=base64.b64decode(value['children'])
                    for n in range(0,len(raw),32):assign(role,raw[n:n+32].hex(),visited)
                elif set(value)=={'run','next'}:assign(role,value['next'],visited)
            for role,identity in roots:assign(role,identity,set())
            shape=collections.Counter();details=[]
            # Attribute only already observed bytes, outside timed work.
            for phase in work.values():
                for path,rec in phase.get('object_read_set',{}).items():
                    value=json.loads(Path(path).read_bytes())
                    if isinstance(value,dict) and 'path' in value:kind='header:'+('/'.join(value['path']))
                    elif isinstance(value,dict) and set(value)=={'run','next'}:kind='index/run'
                    elif isinstance(value,dict) and set(value) in ({'page'},{'children'}):kind='index/page'
                    elif isinstance(value,dict) and set(value)=={'key','value'}:kind='index/leaf'
                    else:kind='payload:'+','.join(sorted(roles[rec['sha256']])) if roles[rec['sha256']] else rec['category']
                    if kind.startswith('index/'):kind+=':'+','.join(sorted(roles[rec['sha256']]))
                    shape[kind]+=rec['size']*(rec['initial_calls']+rec['recheck_calls'])
                    details.append({'kind':kind,'size':rec['size'],'initial':rec['initial_calls'],
                        'guard':rec['recheck_calls'],'parsed':rec['parse_bytes']})
            document=current.document()
            from amiga_reversing.tools import definition_checkpoint as dc
            clean,artifact,_=dc.migrate(current.original,document['policy'],member=document['member'],
                source_revision='fixed-diff-oracle',load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
            with contextlib.closing(artifact):
                assert all(clean[k]==document[k] for k in ('source_globals','source_selections','source_presentation'))
            assert_diff(actual,oracle(before,clean),base,changed['revision'])
            with fresh_server() as (fresh_origin,_):
                assert Session(fresh_origin,fixture).call('query',**query)==actual
            inverse=c.call('rollback',expected_revision=changed['revision'],action_id=changed['actions'][0]['action_id'])
            assert inverse['revision']==base and c.call('query',**query)==actual
            set_phase('route_annotation_browse')
            with measured() as browse:
                note=c.call('inspect',source_offset=4)
            browse_seconds=c.requests[-1]['seconds']
            set_phase('route_annotation_save')
            with measured() as annotation:
                annotated=c.call('interpret',expected_revision=base,command_id='comment.edit',
                    context=note['commands']['context'],parameters={'text':'Independent ordinary annotation.'},
                    evidence={'reason':'Public return instruction.','evidence_refs':[note['locator']['row_key']]})
            assert not annotated.get('pending')
            annotation_seconds=c.requests[-1]['seconds']
            assert c.call('rollback',expected_revision=annotated['revision'],action_id=annotated['action']['action_id'])['revision']==base
            samples.append({'unrelated_routines':code,'totals':totals(work),'shape_bytes':dict(shape),
                'records':details,'actual_work':{key:sum(row.get(key,0) for row in work.values())
                    for key in ('object_hash_bytes','object_json_bytes_parsed','index_node_lookups','index_keys_enumerated')},
                'routing':routing,'admission_seconds':admission_seconds,'save_seconds':save_seconds,
                'semantic_scope':changed.get('job',{}).get('reconciliation',{}).get('scope'),
                'semantic_work':changed.get('job',{}).get('reconciliation',{}).get('ordinary_work',{}),
                'admitted_storage':admitted_storage,'pool_before_diff':pool_before_diff,
                'annotation_seconds':annotation_seconds,'browse_seconds':browse_seconds,
                'annotation_work':{key:sum(row.get(key,0) for row in annotation.values()) for key in (
                    'object_hash_bytes','object_json_bytes_parsed','index_node_lookups','immutable_object_written_bytes',
                    'filesystem_file_syncs','exclusive_lock_held_seconds')},
                'browse_work':{key:sum(row.get(key,0) for row in browse.values()) for key in (
                    'object_hash_bytes','object_json_bytes_parsed','index_node_lookups')},
                'save_work':{key:sum(row.get(key,0) for row in save.values()) for key in (
                    'object_hash_bytes','object_json_bytes_parsed','index_node_lookups','index_serialized_bytes',
                    'immutable_objects_created','immutable_object_written_bytes','filesystem_file_syncs',
                    'filesystem_fsync_seconds','exclusive_lock_held_seconds','object_hash_bytes_under_lock',
                    'logical_label_metadata_serialization_calls','logical_label_metadata_serialized_bytes')},
                'save_coverage':save['__coverage__'],
                'save_label_index_auth_bytes':sum(rec['size']*(rec['initial_calls']+rec['recheck_calls'])
                    for rec in records(save) if 'source_globals/labels/routing' in roles[rec['sha256']]),
                'save_phases':{phase:{key:value for key,value in values.items() if isinstance(value,(int,float))}
                    for phase,values in save.items() if phase!='__coverage__'},
                'admission_work':{key:sum(row.get(key,0) for row in admission.values()) for key in (
                    'immutable_objects_created','immutable_object_written_bytes','filesystem_file_syncs',
                    'logical_label_metadata_serialization_calls','logical_label_metadata_serialized_bytes')},
                'normal_cli_seconds':next(r['seconds'] for r in c.requests if r['operation']=='query')})
    source_route_cost_matrix[routing]=samples
    record_property('current_diff_work_gate',samples)
    for metric in ('object_hash_bytes','object_json_bytes_parsed'):
        assert samples[0]['actual_work'][metric]==samples[1]['actual_work'][metric],metric+' grows with unrelated routines'


def source_route_cost_regressions(before,after):
    problems=[]
    assert [s['unrelated_routines'] for s in before]==[s['unrelated_routines'] for s in after]
    for a,b in zip(before,after):
        for phase in ('save_work','annotation_work','browse_work'):
            for key in ('object_hash_bytes','index_node_lookups'):
                assert type(a[phase].get(key)) is type(b[phase].get(key)) is int,'missing actual cost counter'
                if b[phase][key]>a[phase][key]:problems.append((a['unrelated_routines'],phase,key,a[phase][key],b[phase][key]))
    return problems


def test_source_routing_candidate_ordinary_cost_gate(source_route_cost_matrix,record_property):
    assert set(source_route_cost_matrix)=={None,'source-routes-v2'},'run both normal-route variants before cost qualification'
    old,new=source_route_cost_matrix[None],source_route_cost_matrix['source-routes-v2']
    regressions=source_route_cost_regressions(old,new)
    record_property('source_route_ordinary_cost_regressions',regressions)
    assert not regressions,'candidate increases ordinary authenticated or lookup work'


def test_source_routing_semantic_verifier_fixed_touch(source_route_cost_matrix,record_property):
    assert 'source-routes-v2' in source_route_cost_matrix,'run candidate normal workflow first'
    samples=source_route_cost_matrix['source-routes-v2']
    record_property('semantic_verifier_work',[{'unrelated_routines':s['unrelated_routines'],
        'work':s['save_work'],'phases':s['save_phases'],'native':s['semantic_work']} for s in samples])
    assert samples[0]['semantic_work']==samples[1]['semantic_work']
    for sample in samples:
        phase=sample['save_phases']['route_save:semantic_job']
        assert phase['phase_entries']==1 and phase['object_hash_bytes_under_lock']>0
        assert phase['exclusive_lock_held_seconds']>0
        for metric in ('object_hash_bytes','object_hash_bytes_under_lock'):
            assert type(sample['save_work'][metric]) is int and sample['save_work'][metric]>0
    growth=[metric for metric in ('object_hash_bytes','object_hash_bytes_under_lock')
            if samples[0]['save_work'][metric]!=samples[1]['save_work'][metric]]
    assert not growth,'fixed semantic dependencies grow: '+', '.join(growth)


def test_admitted_label_fingerprint_does_not_walk_label_index(source_route_cost_matrix,record_property):
    assert 'source-routes-v2' in source_route_cost_matrix
    samples=source_route_cost_matrix['source-routes-v2']
    actual=[s['save_label_index_auth_bytes'] for s in samples]
    record_property('label_index_save_auth_bytes',actual)
    # Content-addressed nodes can also belong to other consumed indexes. Keep
    # their actual bytes visible; zero is not a valid expectation for shared
    # nodes. The serialization counter distinguishes the old complete logical
    # fingerprint, with a real old-header positive control below.
    assert actual[0]==actual[1], 'label-related authenticated work grows'
    for sample in samples:
        assert sample['save_coverage']['logical_label_metadata_serialization'] is True
        assert sample['save_work']['logical_label_metadata_serialized_bytes']==0


def test_source_route_cost_gate_missing_and_growth_controls():
    baseline=[{'unrelated_routines':0,**{phase:{'object_hash_bytes':10,'index_node_lookups':2}
        for phase in ('save_work','annotation_work','browse_work')}}]
    assert source_route_cost_regressions(baseline,copy.deepcopy(baseline))==[]
    growth=copy.deepcopy(baseline);growth[0]['save_work']['object_hash_bytes']=11
    assert source_route_cost_regressions(baseline,growth)
    del growth[0]['save_work']['object_hash_bytes']
    with pytest.raises(AssertionError,match='missing actual cost'):source_route_cost_regressions(baseline,growth)


def test_source_routing_v2_field_and_absence_contract(tmp_path):
    from amiga_reversing.tools.definition_source_routing import FAMILIES
    contract=json.loads((ROOT/'docs/contracts/restore-source-routing-v2.json').read_text())
    assert list(FAMILIES)==contract['domains']['source-families-v2']['family_ids']
    from amiga_reversing.tools.definition_source_routing import route,FAMILY_DOMAIN
    from amiga_reversing.tools.definition_key_encoding import _route
    assert route(FAMILY_DOMAIN,'source_type_inputs/deadbeef',_route)[2]==2, 'type names are literal identifiers, not source coordinates'
    from amiga_reversing.tools.definition_group_index import MetadataMap
    from amiga_reversing.tools.definition_routine_index import cells
    fields={'source_globals/expressions':{'path':['source_globals','expressions'],'kind':'value',
        'object':{'sha256':'1'*64,'size':17},'future':{'size':'literal','flag':False,'signed':-7,'ratio':0.25}},
        'source_routine_boundaries/00000006':{'path':['source_routine_boundaries','00000006'],
            'kind':'value','object':{'sha256':'2'*64,'size':2**32},'start':6,'end':12,'closed':True},
        'extension/é':{'path':['extension','é'],'kind':'value','object':{'sha256':'3'*64,'size':1}}}
    with resources.operation():
        group=MetadataMap.create(tmp_path,fields,groups=True,domain='source-families-v2')
        assert dict(group)==fields and list(group)==sorted(fields)
        assert group.get('source_routine_boundaries/00000007') is None
        assert group.get('source_globals/runtime_aliases') is None
        assert group.get('extension/missing') is None
        changed=group.changed({'source_routine_boundaries/00000006':{**fields['source_routine_boundaries/00000006'],'end':14}})
        assert group.changed_keys(changed)==['source_routine_boundaries/00000006']
        assert changed.changed({'source_routine_boundaries/00000006':fields['source_routine_boundaries/00000006']}).descriptor==group.descriptor
        intervals={key:[{'name':'source_routine_boundaries/00000006','start':6,'end':12}] for key in cells(6,12)}
        index=OwnerIndex.create(tmp_path,intervals,domain='source-intervals-v2')
        assert dict(index)==intervals and index.get('32:00000007') is None
        known_empty=index.with_value('32:00000007',[])
        assert '32:00000007' in known_empty and known_empty['32:00000007']==[]
        assert '32:00000008' not in known_empty
        assert known_empty.without_value('32:00000007').descriptor==index.descriptor
        assert index.floor('31:00000004') is not None
        with pytest.raises(ValueError):index['33:00000000']
        with pytest.raises(ValueError):index['01:ffffffff']
        from amiga_reversing.tools.definition_source_routing import encode_header,decode_header
        encoded=encode_header(fields['source_globals/expressions'])
        assert decode_header(encoded)==fields['source_globals/expressions']
        for bad in (17,True,'17','g'*16):
            wrong=copy.deepcopy(encoded);wrong['fields']['object']['size']=bad
            with pytest.raises(ValueError):decode_header(wrong)
        wrong=copy.deepcopy(encoded);wrong['schema']='future'
        with pytest.raises(ValueError):decode_header(wrong)
        from amiga_reversing.tools.definition_group_index import point_policy_group
        point=point_policy_group(tmp_path,cc._group(tmp_path,['policy','seeded_code_entrypoints'],[{'hunk':0,'addr':16}]))
        valid=MetadataMap.create(tmp_path,{'policy/seeded_code_entrypoints':point},groups=True,domain='source-families-v2')
        assert valid['policy/seeded_code_entrypoints']['point_start']==16
        wrong={**point,'point_start':0}
        with pytest.raises(ValueError,match='bounds|extent'):
            valid.changed({'policy/seeded_code_entrypoints':wrong})


def test_source_routing_explicit_admission_old_reader_and_failure(tmp_path,record_property):
    with fixture_case(tmp_path,False,extra_code=8) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture)
        base=c.call('state',migrate_current_definitions=True)['revision']
        old,_=owner(fixture,False,{})
        expected=old.document()
        publish=cc._publish;stages=[]
        def interrupted(store,manifest,**kwargs):
            def fault(stage):
                stages.append(stage)
                if stage=='head_pending_durable':raise OSError('source routing admission interrupted')
            return publish(store,manifest,fault=fault)
        with patch.object(cc,'_publish',interrupted),pytest.raises(OperationRefusal,match='interrupted'):
            c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=base)
        assert 'head_pending_durable' in stages
        assert c.call('state')['revision']==base and old.document()==expected
        with watch_ordinary_work() as work:
            admitted=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=base)
        assert not any(work.values()),work
        assert admitted['revision']!=base
        assert admitted['admission']['source_routing']=='source-routes-v2'
        current,_=owner(fixture,False,{})
        assert current.document()==expected and old.document()==expected
        from amiga_reversing.tools import definition_type_scopes as scopes
        valid_types=[name for name,record in expected['source_type_inputs'].items()
            if record.get('eligible') and record.get('dependencies')==scopes.dependencies(old.manifest['groups'])]
        assert valid_types,'scope-preservation control has no initially valid proof'
        for name in valid_types:
            assert current.value(scopes.PREFIX+name)['dependencies']==scopes.dependencies(current.manifest['groups']), 'encoding admission invalidated an accepted type scope'
        assert current.manifest['groups'].index.domain=='source-families-v2'
        assert old.manifest['groups'].index.domain is None
        wrong={**current.manifest,'routine_attribution_index':{**current.manifest['routine_attribution_index'],
            'index':current.manifest['groups'].descriptor}}
        wrong=cc._persist_manifest(current.store,wrong)
        with pytest.raises(OperationRefusal,match='domain|profile'):
            c.call('query',kind='source_diff',base_revision=base,revision=wrong['revision'])
        assert c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=admitted['revision'])['revision']==admitted['revision']
        with pytest.raises(OperationRefusal,match='stale'):
            c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=base)
        with pytest.raises(OperationRefusal,match='explicit admission'):
            c.call('state',source_routing='source-routes-v2')
        with pytest.raises(OperationRefusal,match='unsupported source routing'):
            c.call('state',migrate_current_definitions=True,source_routing='future',expected_revision=admitted['revision'])
        with fresh_server() as (fresh_origin,_):
            assert Session(fresh_origin,fixture).call('state')['revision']==admitted['revision']
        record_property('source_routing_admission',{'payload_and_definition_document_exact':True,
            'old_reader_held_across_publication':True,'interrupted_head_unchanged':True,
            'fresh_reopen':True,'idempotent_admission':True,'ordinary_analysis_work':work})
        import os
        if os.environ.get('RESTORE_SOURCE_ROUTING_VERIFY')=='1':
            proof=c.call('verify',expected_revision=admitted['revision'])
            assert proof['exact'] is True
            record_property('source_routing_independent_proof',{'exact':proof['exact'],
                'seconds':c.requests[-1]['seconds'],'scope':'Frozen public raw fixture; separate from interactive metrics.'})


def test_source_routing_does_not_readmit_stale_semantic_scope(tmp_path):
    from amiga_reversing.tools import definition_type_scopes as scopes,definition_checkpoint as dc
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True)
        current,_=owner(fixture,False,{})
        name=scopes.PREFIX+'Pair';record=current.value(name)
        assert record['eligible'] and record['dependencies']==scopes.dependencies(current.manifest['groups'])
        # An existing proof can be stale without making the saved source
        # unreadable. Build that state via the same immutable owner publisher.
        stale=copy.deepcopy(record);stale['dependencies']['policy/seeded_entities']='0'*64
        with current.store._lock(exclusive=True):
            group=cc._group(current.store.root,['source_type_inputs','Pair'],stale)
            manifest=cc._publish(current.store,{**current.manifest,
                'groups':current.manifest['groups'].changed({name:group})})
        base=manifest['revision']
        migrated=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=base)
        after,_=owner(fixture,False,{})
        assert after.value(name)==stale and after.value(name)['dependencies']!=scopes.dependencies(after.manifest['groups'])
        row=c.call('inspect',source_offset=6)
        def wider(*args,**kwargs):raise ValueError('test reached required wider analysis')
        with patch.object(dc,'reconcile_artifact',wider):
            pending=c.call('interpret_batch',expected_revision=migrated['revision'],entries=field_batch(row,'stale_control'))
            with pytest.raises(OperationRefusal,match='required wider analysis'):c.complete(pending)
        assert c.call('state')['revision']==migrated['revision']


def test_existing_index_has_an_exact_fixed_work_counterexample(tmp_path,record_property):
    samples=[]
    key='00000000:00000003';missing='00000000:00000004'
    for count in (0,64):
        root=tmp_path/str(count);root.mkdir()
        values={key:'before','00000000:00000006':'anchor'}
        values.update({f'00000000:{16+n:08x}':'unrelated' for n in range(count)})
        before=OwnerIndex.create(root,values);after=before.with_value(key,'after')
        from amiga_reversing.tools import definition_project_index as index_module
        shapes={};leaf_keys=set()
        with measured(read_sets=True) as work:
            node=index_module._node
            def observe_node(root,identity,**kwargs):
                row=node(root,identity,**kwargs);shapes[identity]=row[0]
                if row[0]=='leaf':leaf_keys.add(row[1])
                return row
            set_phase('index_selected')
            with patch.object(index_module,'_node',observe_node),resources.operation():
                assert before.changed_keys(after)==[key]
                for _ in range(3):
                    assert before[key]=='before' and after[key]=='after'
                    assert before.get(missing) is after.get(missing) is None
        rs=records(work);sample=totals(work)
        assert rs and all(r['initial_calls']==r['recheck_calls']==1 for r in rs)
        assert all(r['parse_calls']<=1 for r in rs)
        assert sample['initial_bytes']==sample['guard_bytes']
        assert sum(row.get('object_hash_bytes',0) for row in work.values())==2*sample['initial_bytes']
        # Only selected trie ancestry changes; no leaf enumeration/full scan.
        assert sum(row.get('index_keys_enumerated',0) for row in work.values())==0
        assert leaf_keys<={key,'00000000:00000006'}
        sample.update(unrelated=count,node_shapes=dict(collections.Counter(shapes.values())),
            shape_bytes={kind:sum(r['size'] for r in rs if shapes[r['sha256']]==kind)
                for kind in set(shapes.values())},selected_leaf_keys=sorted(leaf_keys))
        samples.append(sample)
    assert samples[1]['initial_bytes']>samples[0]['initial_bytes'], 'counterexample stopped discriminating'
    assert samples[1]['objects']>samples[0]['objects']
    record_property('fixed_touch_counterexample',samples)


@pytest.mark.parametrize('disk,routing',[(False,None),(True,None),(False,'source-routes-v2')],
    ids=['current-raw','current-disk','candidate-raw'])
def test_normal_diff_authenticated_read_set_safety_and_interchange(tmp_path,disk,record_property,routing):
    with fixture_case(tmp_path,disk,extra_code=8,extra_types=8) as (fixture,route):
        with real_server() as origin:
            c=Session(origin,fixture)
            base=c.call('state',migrate_current_definitions=True,**route,
                **({'source_routing':routing} if routing else {}))['revision']
            before=_document(fixture,disk)
            original_package=c.call('export',binary_assets=True)['package']
            row=c.call('inspect',source_offset=6,**route)
            changed=c.complete(c.call('interpret_batch',expected_revision=base,
                entries=field_batch(row,'readset_field',comment='Atomic read-set note.'),**route),
                member_id=route.get('member_id'))
            revision=changed['revision']
            query={'kind':'source_diff','base_revision':base,'revision':revision,**route}
            def diff():return c.call('query',**query)
            set_phase('readset_diff')
            with measured(read_sets=True) as work:
                actual=diff()
            assert records(work)
            assert all(r['initial_calls']==r['recheck_calls']==1 for r in records(work))
            assert all(r['parse_calls']<=1 for r in records(work))
            total=totals(work)
            assert total['initial_bytes']==total['guard_bytes']
            assert sum(r.get('object_hash_bytes',0) for r in work.values())==2*total['initial_bytes']
            assert not any(r.get('document_calls',0) or r.get('owner_render_calls',0) for phase,r in work.items() if phase!='__coverage__')
            record_property('normal_read_set',{'disk':disk,**total})
            assert diff()==actual  # New operation must freshly authenticate the same paths.
            with pytest.raises(OperationRefusal,match='stale'):
                c.call('query',**query,expected_revision=base)
            current,project=owner(fixture,disk,route)
            # Untimed full oracle and render stay outside the measured query.
            from amiga_reversing.tools import definition_checkpoint as dc
            document=current.document()
            clean,artifact,_=dc.migrate(current.original,document['policy'],member=document['member'],
                source_revision='readset-clean-oracle',load_address=0x1000,entry_address=0x1000,
                capture_source_definitions=True)
            with contextlib.closing(artifact):text=artifact.inline_source_text_with_profile()[0]
            assert all(clean[k]==document[k] for k in ('source_globals','source_selections','source_presentation'))
            expected=oracle(before,clean);assert_diff(actual,expected,base,revision)
            from amiga_reversing.disasm.source_package import validate_source_package
            package=c.call('export',binary_assets=True)['package']
            files=validate_source_package(package)
            assert any(raw.decode().replace('\r\n','\n').endswith(text) for name,raw in files.items() if name.endswith('.s'))
            # Cold order is not part of a source-decision diff. It remains
            # observable and authenticated by the real full exporter.
            cold=cc.order_object(current.manifest['groups']['source_globals/declarations'])
            assert cold is not None
            cold_path=current.store.root/'objects'/(cold['sha256']+'.json')
            queried={Path(p) for row in work.values() for p in row.get('object_read_set',{})}
            assert cold_path not in queried
            cold_raw=cold_path.read_bytes();cold_mode=cold_path.stat().st_mode & 0o777
            try:
                cold_path.chmod(0o600);cold_path.write_bytes(b'X'+cold_raw[1:])
                assert diff()==actual
                with pytest.raises(OperationRefusal,match='identity|component'):
                    c.call('export',binary_assets=True)
            finally:cold_path.write_bytes(cold_raw);cold_path.chmod(cold_mode)
            set_phase('readset_export')
            with measured(read_sets=True) as export_work:
                assert c.call('export',binary_assets=True)['package']==package
            exported=[r for row in export_work.values() for p,r in row.get('object_read_set',{}).items() if Path(p)==cold_path]
            assert exported
            record_property('cold_order_consumption',{'disk':disk,'size':len(cold_raw),'query_reads':0,
                'export_initial_calls':sum(r['initial_calls'] for r in exported),
                'export_recheck_calls':sum(r['recheck_calls'] for r in exported)})
            omitted=copy.deepcopy(actual);omitted['operands'].pop()
            with pytest.raises(AssertionError):assert_diff(omitted,expected,base,revision)
            # Referenced content must be checked even after a warm parse.
            paths=[Path(path) for phase in work.values() for path,rec in phase.get('object_read_set',{}).items()
                   if rec['category']=='index' and Path(path).is_relative_to(current.store.root)]
            assert paths
            from amiga_reversing.tools.definition_routine_index import FIELD
            interval=current.store.root/'objects'/(current.manifest[FIELD]['index']['sha256']+'.json')
            assert interval in paths,'interval proof escaped the measured authenticated set'
            root_ids={current.manifest['groups'].descriptor['sha256'],interval.stem}
            selected=next(p for p in paths if p.stem not in root_ids)
            content=selected.read_bytes();mode=selected.stat().st_mode & 0o777
            def corrupt():selected.chmod(0o600);selected.write_bytes(b'X'+content[1:])
            try:
                corrupt()
                with pytest.raises(OperationRefusal,match='identity|component'):diff()
            finally:selected.write_bytes(content);selected.chmod(mode)
            assert diff()==actual
            # A mutation after the captured read must fail at the final guard.
            real_hash=resources.content_hash;mutated=[];guard_seen=[]
            def mutation(raw,path=None,*,category='definition'):
                value=real_hash(raw,path,category=category)
                if path is not None and Path(path)==selected:
                    frame=resources.current()
                    if frame and frame.checking:guard_seen.append(True)
                    elif not mutated:corrupt();mutated.append(True)
                return value
            try:
                with patch.object(resources,'content_hash',mutation),pytest.raises(OperationRefusal,match='consumed input changed'):
                    diff()
                assert mutated and guard_seen
            finally:selected.write_bytes(content);selected.chmod(mode)
            # Discriminating negative: deleting that guard really permits a
            # result from captured bytes after the backing path changed.
            mutated.clear();guard_seen.clear()
            try:
                with patch.object(resources,'content_hash',mutation),patch.object(resources.OperationFrame,'check',lambda self:None):
                    assert diff()==actual
                assert mutated
            finally:selected.write_bytes(content);selected.chmod(mode)
            # Unconsumed corruption is not a scoped query dependency. Explicit
            # full snapshot verification still must reject it.
            unrelated=current.manifest['groups']['policy/custom_structs']['chunks']['Unused7']
            other=current.store.root/'objects'/(unrelated['sha256']+'.json')
            assert other not in paths
            saved=other.read_bytes();other_mode=other.stat().st_mode & 0o777
            try:
                other.chmod(0o600);other.write_bytes(b'X'+saved[1:])
                assert diff()==actual
                with resources.operation(),pytest.raises(ValueError,match='identity|component'):
                    current.authenticate_objects()
            finally:other.write_bytes(saved);other.chmod(other_mode)
            # Revision/input/engine/canonical owner are not interchangeable.
            wrong={**current.manifest,'header':{**current.manifest['header'],'backend_sha256':'0'*64}}
            wrong=cc._persist_manifest(current.store,wrong)
            if not disk:
                with pytest.raises(OperationRefusal,match='backend'):
                    c.call('query',**{**query,'revision':wrong['revision']})
            else:
                owners=project.manifest['owners'].with_value('main',wrong['revision'])
                bad_project=cc._persist_manifest(project.store,{**project.record,'owners':owners.descriptor})
                with pytest.raises(OperationRefusal,match='backend'):
                    c.call('query',**{**query,'revision':bad_project['revision']})
                with pytest.raises(OperationRefusal,match='member|owner'):
                    c.call('query',**{**query,'member_id':'missing'})
                assert c.call('query',**{**query,'member_id':'overlay'})['operands']==[]
            original_path=(Path(next(iter(route['media_paths'].values()))) if disk else current.original)
            original=original_path.read_bytes()
            try:
                original_path.write_bytes(original[:-1]+bytes([original[-1]^1]))
                with pytest.raises(OperationRefusal,match='original|input|media|identity'):diff()
            finally:original_path.write_bytes(original)
            assert diff()==actual and c.call('state',**route)['revision']==revision
            inverse=c.call('rollback',expected_revision=revision,action_id=changed['actions'][0]['action_id'],**route)
            assert inverse['revision']==base
            assert c.call('export',binary_assets=True)['package']==original_package
        # Restart from a copied saved store, not a resident artifact or journal.
        root=fixture['root']/'.restore-current';interchange=tmp_path/'interchange'
        shutil.copytree(root,interchange);shutil.rmtree(root);shutil.copytree(interchange,root)
        for name in ('target_metadata.json','manual_actions.jsonl','decision_journal.jsonl'):
            (fixture['root']/name).unlink(missing_ok=True)
        with fresh_server() as (origin,ordinary):
            reopened=Session(origin,fixture)
            restored=reopened.call('query',**query)
            assert restored==actual
            assert reopened.call('state',**route)['revision']==base
            assert reopened.call('export',binary_assets=True)['package']==original_package
        assert not any(ordinary.values())


def test_source_routing_disk_admission_refuses_without_installing(tmp_path):
    with fixture_case(tmp_path,True) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        with pytest.raises(OperationRefusal,match='disk admission is unqualified'):
            c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',**route)
        # This is an unsupported-scope control, never disk candidate parity.
        assert not (fixture['root']/'.restore-current'/'HEAD').exists()
        assert c.call('state',migrate_current_definitions=True,**route)['ready'] is True


@pytest.mark.parametrize('routing',[None,'source-routes-v2'],ids=['current','candidate'])
def test_source_routing_new_project_stale_expectation_does_not_publish(tmp_path,routing):
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture)
        with pytest.raises(OperationRefusal,match='stale'):
            c.call('state',migrate_current_definitions=True,expected_revision='0'*64,
                **({'source_routing':routing} if routing else {}))
        assert not (fixture['root']/'.restore-current'/'HEAD').exists()
        opened=c.call('state',migrate_current_definitions=True,**({'source_routing':routing} if routing else {}))
        if routing:assert opened['admission']['source_routing']==routing
        else:assert 'source_routing' not in opened['admission']
        assert owner(fixture,False,{})[0].manifest.get('source_routing')==routing


@pytest.mark.parametrize('damage',['none','instrumentation','missing','guard','duplicate','parse','counter'])
def test_read_set_accounting_detects_missing_and_repeated_work(damage):
    from tests.restore_workflow.scope import authenticated_read_set_failures
    w={'__coverage__':{'authenticated_object_read_sets':True},'query':{
        'object_hash_bytes':20,'object_json_bytes_parsed':10,'object_read_set':{'path':{
            'size':10,'initial_calls':1,'recheck_calls':1,'parse_calls':1,'parse_bytes':10}}}}
    r=w['query']['object_read_set']['path']
    if damage=='instrumentation':w['__coverage__'].clear()
    if damage=='missing':w['query']['object_read_set'].clear()
    if damage=='guard':r['recheck_calls']=0
    if damage=='duplicate':r['initial_calls']=2
    if damage=='parse':r.update(parse_calls=2,parse_bytes=20)
    if damage=='counter':w['query'].pop('object_hash_bytes')
    assert bool(authenticated_read_set_failures(w)) is (damage!='none')


def _geometry_comparison_worker(connection, folder, fixed, code, types):
    """Counterfactual geometry, not a second writer or a supported format.

    Exercise the *existing* codec with its compression boundary moved past all
    keys. All stored pages route real key bits; none are padding/dummy reads.
    Spawn gives every comparison independent resources and native ownership.
    """
    import resource
    import time
    import traceback
    import tracemalloc
    from amiga_reversing.tools import definition_project_index as index
    try:
        folder=Path(folder);folder.mkdir()
        baseline_rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        with contextlib.ExitStack() as geometry:
            geometry.enter_context(patch.object(index,'DIRECTORY_DEPTH',index.MAX_DEPTH if fixed else 3))
            if fixed=='schema':
                from tests.restore_workflow.schema_codec_comparison import combined_codec
                geometry.enter_context(combined_codec())
            if fixed=='binary':
                # Compare the existing compact two-child migration wire
                # records too, through the same current traversal/writer.
                # The test adapter expands only in memory to that traversal's
                # existing 16-slot interface; no empty slots are persisted.
                from amiga_reversing.tools import definition_binary_index as binary
                geometry.enter_context(patch.object(index,'_route',lambda key:bytes(binary._bits(key))))
                def put_binary(root,value):
                    if set(value)=={'page'}:
                        assert value['page'][128:]==index.EMPTY*14
                        value={'branch':[value['page'][:64],value['page'][64:128]]}
                    return cc._put(root,value,category='index')
                def node_binary(root,identity,**kwargs):
                    row=binary._node(root,identity,**kwargs)
                    return ('page',row[1]+row[2]+index.EMPTY*14) if row[0]=='branch' else row
                geometry.enter_context(patch.object(index,'_put',put_binary))
                geometry.enter_context(patch.object(index,'_node',node_binary))
            with fixture_case(folder,False,extra_code=code,extra_types=types) as (fixture,route),real_server() as origin:
                c=Session(origin,fixture)
                with measured() as admission:
                    set_phase('geometry_admission')
                    base=c.call('state',migrate_current_definitions=True)['revision']
                before=_document(fixture,False)
                row=c.call('inspect',source_offset=6)
                began=time.perf_counter()
                with measured() as save_work:
                    set_phase('geometry_save')
                    changed=c.complete(c.call('interpret_batch',expected_revision=base,
                        entries=field_batch(row,'geometry_field',comment='Geometry comparison.')))
                save_seconds=time.perf_counter()-began
                query={'kind':'source_diff','base_revision':base,'revision':changed['revision']}
                began=time.perf_counter()
                with measured(read_sets=True) as reads:
                    set_phase('geometry_diff')
                    actual=c.call('query',**query)
                diff_seconds=time.perf_counter()-began
                current,_=owner(fixture,False,{})
                document=current.document()
                from amiga_reversing.tools import definition_checkpoint as dc
                clean,artifact,_=dc.migrate(current.original,document['policy'],member=document['member'],
                    source_revision='geometry-clean',load_address=0x1000,entry_address=0x1000,
                    capture_source_definitions=True)
                with contextlib.closing(artifact):
                    assert all(clean[k]==document[k] for k in ('source_globals','source_selections','source_presentation'))
                expected=oracle(before,clean);assert_diff(actual,expected,base,changed['revision'])
                rs=records(reads)
                assert rs and all(r['initial_calls']==r['recheck_calls']==1 for r in rs)
                assert all(r['parse_calls']<=1 for r in rs)
                assert sum(r.get('object_hash_bytes',0) for r in reads.values())==2*totals(reads)['initial_bytes']
                # Negative controls consume exactly the same current paths.
                with pytest.raises(OperationRefusal,match='stale'):
                    c.call('query',**query,expected_revision=base)
                selected=next(Path(p) for phase in reads.values() for p,r in phase.get('object_read_set',{}).items()
                    if r['category']=='index' and Path(p).is_relative_to(current.store.root))
                content=selected.read_bytes();mode=selected.stat().st_mode & 0o777
                def corrupt():selected.chmod(0o600);selected.write_bytes(b'X'+content[1:])
                try:
                    corrupt()
                    with pytest.raises(OperationRefusal,match='identity|component'):c.call('query',**query)
                finally:selected.write_bytes(content);selected.chmod(mode)
                real_hash=resources.content_hash;mutated=[];guard=[]
                def mutation(raw,path=None,*,category='definition'):
                    result=real_hash(raw,path,category=category)
                    if path is not None and Path(path)==selected:
                        if resources.current().checking:guard.append(True)
                        elif not mutated:corrupt();mutated.append(True)
                    return result
                try:
                    with patch.object(resources,'content_hash',mutation),pytest.raises(OperationRefusal,match='consumed input changed'):
                        c.call('query',**query)
                    assert mutated and guard
                finally:selected.write_bytes(content);selected.chmod(mode)
                tracemalloc.start()
                assert c.call('query',**query)==actual
                python_live,python_peak=tracemalloc.get_traced_memory();tracemalloc.stop()
                shape_bytes=collections.Counter()
                for phase in reads.values():
                    for path,record in phase.get('object_read_set',{}).items():
                        value=json.loads(Path(path).read_bytes())
                        shape=('page' if isinstance(value,dict) and set(value)=={'page'} else
                            'run' if isinstance(value,dict) and set(value)=={'run','next'} else
                            'binary_branch' if isinstance(value,dict) and set(value)=={'branch'} else
                            'leaf' if isinstance(value,dict) and set(value)=={'key','value'} else record['category'])
                        shape_bytes[shape]+=record['size']
                store_files=list((current.store.root/'objects').glob('*.json'))
                # A format change cannot silently reinterpret the old format's
                # canonical depth rules. This is a deliberate adoption blocker.
                if fixed=='schema':
                    # Explicit wire version: an unmodified legacy JSON reader
                    # cannot silently consume the admitted new header bytes.
                    from json.decoder import JSONDecoder
                    with pytest.raises((ValueError,UnicodeError)):
                        JSONDecoder().decode(current.store.path(current.revision).read_bytes().decode())
                elif fixed:
                    with patch.object(index,'DIRECTORY_DEPTH',3),resources.operation(),pytest.raises(ValueError,match='unary|wrong ownership'):
                        current.manifest['groups'].get('source_globals/expressions')
                inverse=c.call('rollback',expected_revision=changed['revision'],action_id=changed['actions'][0]['action_id'])
                assert inverse['revision']==base
                assert c.call('query',**query)==actual
                def summed(work):
                    keys=('immutable_objects_created','immutable_object_written_bytes','filesystem_file_syncs',
                        'filesystem_directory_syncs','filesystem_fsync_seconds','exclusive_lock_held_seconds',
                        'exclusive_lock_wait_seconds','index_serialized_bytes','index_node_lookups')
                    return {key:sum(v.get(key,0) for k,v in work.items() if k!='__coverage__') for key in keys}
                connection.send({'geometry':'schema_owned' if fixed=='schema' else 'fixed_binary' if fixed=='binary' else 'fixed_nibble' if fixed else 'compressed_runs','unrelated_code':code,
                    'unrelated_types':types,'read_set':totals(reads),'read_shape_bytes':dict(shape_bytes),
                    'save_work':summed(save_work),'admission_work':summed(admission),'save_seconds':save_seconds,
                    'diff_seconds':diff_seconds,'python_query_traced_live_bytes':python_live,
                    'python_query_traced_peak_bytes':python_peak,'process_peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    'baseline_process_peak_rss_kib':baseline_rss,'objects_on_disk':len(store_files),
                    'object_bytes_on_disk':sum(p.stat().st_size for p in store_files),
                    'fresh_process':True,'clean_source_equal':True,'inverse_exact':True,'corrupt_race_stale_refused':True,
                    'adoption':'requires explicit new format/migration; counterfactual is not enabled' if fixed else 'current',
                    'expected_diff':expected})
    except BaseException:
        connection.send({'error':traceback.format_exc()})
    finally:connection.close()


def test_existing_codec_fixed_geometry_tradeoff_on_normal_diff(tmp_path,record_property):
    """Do not adopt stable routing merely because it removes branch growth."""
    import multiprocessing
    samples=[]
    for fixed in (False,True):
        for code,types in ((0,0),(64,0),(0,16)):
            context=multiprocessing.get_context('spawn');parent,child=context.Pipe()
            process=context.Process(target=_geometry_comparison_worker,args=(child,tmp_path/f'{fixed}-{code}-{types}',fixed,code,types))
            process.start();child.close()
            try:
                assert parent.poll(180),'normal geometry comparison watchdog'
                result=parent.recv()
                assert 'error' not in result,result.get('error')
                samples.append(result)
            finally:
                process.join(30)
                if process.is_alive():process.terminate();process.join()
                parent.close()
            assert process.exitcode==0
    record_property('normal_geometry_comparison',samples)
    # This comparison must retain the existing red until *all* consumed bytes,
    # not just branch count, satisfy the unchanged live-session requirement.
    runs=[s for s in samples if s['geometry']=='compressed_runs']
    fixed=[s for s in samples if s['geometry']=='fixed_nibble']
    assert runs[1]['read_set']['initial_bytes']>runs[0]['read_set']['initial_bytes']
    assert fixed[0]['read_set']['initial_bytes']>runs[0]['read_set']['initial_bytes']
    assert fixed[0]['save_work']['immutable_objects_created']>runs[0]['save_work']['immutable_objects_created']
    assert all(s['expected_diff']==samples[0]['expected_diff'] for s in samples)


def test_compact_binary_geometry_tradeoff_on_normal_diff(tmp_path,record_property):
    import multiprocessing
    samples=[]
    for code,types in ((0,0),(64,0),(0,16)):
        context=multiprocessing.get_context('spawn');parent,child=context.Pipe()
        process=context.Process(target=_geometry_comparison_worker,args=(child,tmp_path/f'binary-{code}-{types}','binary',code,types))
        process.start();child.close()
        try:
            assert parent.poll(180),'compact geometry comparison watchdog'
            result=parent.recv()
            assert 'error' not in result,result.get('error')
            samples.append(result)
        finally:
            process.join(30)
            if process.is_alive():process.terminate();process.join()
            parent.close()
        assert process.exitcode==0
    record_property('compact_binary_geometry_comparison',samples)
    assert all(s['read_set']['duplicate_initial_calls']==s['read_set']['duplicate_parse_calls']==0 for s in samples)
    assert all(s['read_shape_bytes']['binary_branch']==samples[0]['read_shape_bytes']['binary_branch'] for s in samples)
    assert all(s['expected_diff']==samples[0]['expected_diff'] for s in samples)


@pytest.mark.parametrize('variant',[False,'schema'],ids=['current','combined'])
def test_combined_schema_codec_compared_before_adoption(tmp_path,record_property,variant):
    import multiprocessing
    samples=[]
    for variant,code,types in ((variant,0,0),):
        context=multiprocessing.get_context('spawn');parent,child=context.Pipe()
        process=context.Process(target=_geometry_comparison_worker,args=(child,tmp_path/f'combined-{variant}-{code}-{types}',variant,code,types))
        process.start();child.close()
        try:
            assert parent.poll(180),'combined codec comparison watchdog'
            result=parent.recv()
            assert 'error' not in result,result.get('error')
            samples.append(result)
        finally:
            process.join(30)
            if process.is_alive():process.terminate();process.join()
            parent.close()
        assert process.exitcode==0
    record_property('combined_schema_codec_comparison',samples)
    assert samples[0]['inverse_exact']


def test_combined_codec_domain_order_absence_and_wire_version(tmp_path):
    from tests.restore_workflow.schema_codec_comparison import combined_codec,encode,decode,MAGIC,DOMAIN
    from amiga_reversing.tools.definition_group_index import MetadataMap
    from amiga_reversing.tools import definition_project_index as index
    values={'none':None,'boolean':True,'negative':-7,'count':2**40,'fraction':1.25,
        'name':'é\0雪','digest':'abcdef01'*8,'cold':['ordered',{'complete':'meaning'}]}
    assert decode(MAGIC+encode(values))==values
    with pytest.raises(ValueError):decode(MAGIC+encode(values)+b'junk')
    with pytest.raises(ValueError):decode((MAGIC+encode(values))[:-1])
    with combined_codec():
        # No type is inferred from an arbitrary mixed-key map. Its existing
        # compressed UTF-8 route retains lexical order and full fallback.
        arbitrary={'00000000:00000003':1,'a':2,'é':3,'\0':4}
        fallback=MetadataMap.create(tmp_path,arbitrary)
        assert fallback.descriptor['key_domain']=='utf8'
        assert list(fallback)==sorted(arbitrary)
        assert fallback.index.floor('b')==('a',2)
        coordinates={f'00000000:{n:08x}':n for n in (0,3,6)}
        scoped=MetadataMap.create(tmp_path,coordinates)
        assert scoped.descriptor['key_domain']=='coordinates'
        assert list(scoped)==sorted(coordinates)
        assert scoped.floor('00000000:00000004')==3
        assert scoped.get('00000000:00000004') is None
        assert scoped.get('value') is None  # Inverse value/list transition.
        # Retained old reader remains exact after creating/removing a child.
        later=scoped.changed({'00000000:00000003':30})
        assert scoped['00000000:00000003']==3 and later['00000000:00000003']==30
        assert scoped.changed_keys(later)==['00000000:00000003']
        restored=later.changed({'00000000:00000003':3})
        assert restored.descriptor==scoped.descriptor
        token=DOMAIN.set('families')
        try:
            names={'source_globals/expressions':1,'source_globals/labels':2,'source_routine_boundaries/00000006':3,'source_type_inputs/é':4}
            families=index.OwnerIndex.create(tmp_path,names)
        finally:DOMAIN.reset(token)
        assert list(families)==sorted(names)
        assert families.get('source_routine_inputs') is None
        assert families.changed_keys(families.with_value('source_globals/labels',20))==['source_globals/labels']
        tagged=scoped.descriptor
    # This is a versioned admission experiment, never automatic migration or
    # a root the unchanged normal reader silently interprets as old-format.
    with pytest.raises(ValueError,match='format'):index.OwnerIndex(tmp_path,tagged)


def _assert_label_identity(current):
    from amiga_reversing.tools import definition_checkpoint as dc
    groups=current.manifest['groups']
    assert hasattr(groups,'dependency_identity'),'primary metadata lacks admitted logical dependency identity'
    actual=groups.dependency_identity('source_globals/labels')
    assert actual==dc.sha(dc.canonical(groups['source_globals/labels']))
    return actual


@pytest.mark.parametrize('mutation',['add','edit','delete','rename'])
def test_normal_label_writers_maintain_primary_dependency_identity(tmp_path,mutation,record_property):
    from tests.restore_workflow.cases import mutate
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        # Exercise retained normal add, replacement and removal, not direct
        # dispatch success or a private label-only writer.
        set_phase('normal_label_write')
        with measured() as first_work:
            added=mutate(c,'target.code_label.add',{'hunk':0,'addr':6,'name':'named_helper'})
        if mutation=='rename':changed=mutate(c,'label.rename',{'name':'renamed_helper'},offset=6,row_kind='label')
        elif mutation=='edit':changed=mutate(c,'target.code_label.add',{'hunk':0,'addr':6,'name':'changed_helper'})
        elif mutation=='delete':changed=mutate(c,'target.code_label.remove',{'label_id':added['action']['label']['label_id']})
        else:changed=added
        current,_=owner(fixture,False,{})
        identity=_assert_label_identity(current)
        with fresh_server() as (fresh_origin,_):
            fresh=Session(fresh_origin,fixture);assert fresh.call('state')['revision']==changed['revision']
            assert _assert_label_identity(owner(fixture,False,{})[0])==identity
        actions=[changed['action']] if mutation=='add' else [changed['action'],added['action']]
        for action in actions:
            c.call('rollback',expected_revision=c.call('state')['revision'],action_id=action['action_id'])
        assert c.call('state')['revision']==base
        record_property('label_writer',{'mutation':mutation,'primary_identity_exact':True,'reopen_and_inverse':True,
            'add_work':{key:sum(r.get(key,0) for r in first_work.values()) for key in ('logical_label_metadata_serialization_calls','logical_label_metadata_serialized_bytes','object_hash_bytes','immutable_object_written_bytes','index_serialized_bytes','filesystem_file_syncs','exclusive_lock_held_seconds')}})


@pytest.mark.parametrize('mutation',['add','edit','delete'])
def test_label_changes_do_not_refresh_accepted_scalar_proof(tmp_path,mutation):
    from amiga_reversing.tools import definition_type_scopes as scopes,definition_checkpoint as dc
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True)
        current,_=owner(fixture,False,{})
        proof=current.value(scopes.PREFIX+'Pair');labels=current.value('source_globals/labels')
        assert proof['dependencies']==scopes.dependencies(current.manifest['groups'])
        labels=copy.deepcopy(labels)
        if mutation=='add':labels.append({**labels[0],'source_offset':4,'name':'new_label'})
        elif mutation=='edit':labels[0]['name']='changed_label'
        else:labels.pop(0)
        # One immutable definition update deliberately leaves the old proof in
        # place. Admission must neither bless it nor restore its old identity.
        group=cc._group(current.store.root,['source_globals','labels'],labels)
        with current.store._lock(exclusive=True):
            manifest=cc._publish(current.store,{**current.manifest,'groups':current.manifest['groups'].changed({'source_globals/labels':group})})
        admitted=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=manifest['revision'])
        after,_=owner(fixture,False,{})
        assert after.value(scopes.PREFIX+'Pair')==proof
        assert _assert_label_identity(after)!=proof['dependencies']['source_globals/labels']
        assert scopes.dependencies(after.manifest['groups'])!=proof['dependencies']
        row=c.call('inspect',source_offset=6)
        def wider(*args,**kwargs):raise ValueError('label change needs wider analysis')
        with patch.object(dc,'reconcile_artifact',wider):
            pending=c.call('interpret_batch',expected_revision=admitted['revision'],entries=field_batch(row,'must_not_reuse'))
            with pytest.raises(OperationRefusal,match='label change needs wider analysis'):c.complete(pending)
        assert c.call('state')['revision']==admitted['revision']


def test_out_of_band_primary_label_metadata_change_refuses_pending_save(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_type_scopes as scopes
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        current,_=owner(fixture,False,{})
        header=current.manifest['groups'].index['source_globals/labels']['source_group']
        path=current.store.root/'objects'/(header['sha256']+'.json');original=path.read_bytes();mode=path.stat().st_mode
        path.chmod(0o600)
        native=scopes.window;fired=[]
        def corrupt(*args,**kwargs):
            result=native(*args,**kwargs);fired.append(True)
            path.write_bytes(original.replace(b'"fields"',b'"fiXlds"',1));assert path.read_bytes()!=original
            return result
        monkeypatch.setattr(scopes,'window',corrupt)
        row=c.call('inspect',source_offset=6)
        try:
            pending=c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'must_not_publish'))
            with pytest.raises(OperationRefusal,match='changed|corrupt|hash|identity|SHA|digest'):c.complete(pending)
        finally:
            path.write_bytes(original);path.chmod(mode)
        assert fired and c.call('state')['revision']==base


def test_label_identity_versioned_admission_and_full_audit(tmp_path,record_property):
    from amiga_reversing.tools import definition_type_scopes as scopes
    from amiga_reversing.tools.definition_group_index import MetadataMap
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
        current,_=owner(fixture,False,{})
        before=current.document();proof=current.value(scopes.PREFIX+'Pair')
        groups=current.manifest['groups'];ref=groups.index['source_globals/labels']['source_group']
        header=copy.deepcopy(cc._read(current.store.root,ref))
        assert header['schema']=='source-group-header-v3'
        header.pop('logical_metadata_sha256');header['schema']='source-group-header-v2'
        # Construct the exact old portable primary header, not a second writer.
        legacy_index=groups.index.changed({'source_globals/labels':{'source_group':cc._put(current.store.root,header)}})
        legacy_groups=MetadataMap(current.store.root,legacy_index.descriptor,groups=True)
        with current.store._lock(exclusive=True):
            legacy=cc._publish(current.store,{**current.manifest,'groups':legacy_groups})
        old,_=owner(fixture,False,{})
        assert old.manifest['groups'].dependency_identity('source_globals/labels') is None
        assert old.document()=={**before,'revision':old.document()['revision']}
        assert old.value(scopes.PREFIX+'Pair')==proof
        # Same supported normal field save on an authentic old header must
        # exercise the compatibility full fingerprint. This is a positive
        # observer control, not another full semantic/render oracle.
        row=c.call('inspect',source_offset=6);set_phase('old_label_identity_save')
        with measured() as old_work:
            saved=c.complete(c.call('interpret_batch',expected_revision=legacy['revision'],entries=field_batch(row,'compatibility_field')))
        assert sum(r.get('logical_label_metadata_serialized_bytes',0) for r in old_work.values())>0
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==legacy['revision']
        set_phase('logical_identity_admission')
        with measured() as work:
            result=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2',expected_revision=legacy['revision'])
        admitted,_=owner(fixture,False,{})
        assert admitted.document()=={**before,'revision':admitted.document()['revision']}
        assert admitted.value(scopes.PREFIX+'Pair')==proof
        assert _assert_label_identity(admitted)==proof['dependencies']['source_globals/labels']
        diff=c.call('query',kind='source_diff',base_revision=legacy['revision'],revision=result['revision'])
        assert diff['comparison_scope']=='encoding_compatibility_scan' and diff['bounded_work_qualified'] is False
        assert not diff['operands'] and not diff['global_definitions'] and not diff['source_decisions']
        # A structurally valid but false asserted relationship isn't admitted by
        # the full snapshot audit. Ordinary writers cannot supply this field;
        # they always compute it from their actual logical metadata.
        bad=copy.deepcopy(cc._read(admitted.store.root,admitted.manifest['groups'].index['source_globals/labels']['source_group']))
        bad['logical_metadata_sha256']='0'*64
        poisoned=admitted.manifest['groups'].index.changed({'source_globals/labels':{'source_group':cc._put(admitted.store.root,bad)}})
        fake=MetadataMap(admitted.store.root,poisoned.descriptor,groups=True)
        with pytest.raises(ValueError,match='logical label metadata identity differs'):
            fake.dependency_identity('source_globals/labels',verify=True)
        record_property('label_identity_admission',{'proof_exact':True,'logical_document_exact':True,'false_binding_full_audit_refuses':True,
            'old_save_label_metadata_serialized_bytes':sum(r.get('logical_label_metadata_serialized_bytes',0) for r in old_work.values()),
            'work':{k:sum(row.get(k,0) for row in work.values()) for k in ('object_hash_bytes','object_json_bytes_parsed','immutable_objects_created','immutable_object_written_bytes','index_serialized_bytes','logical_label_metadata_serialized_bytes','logical_label_metadata_serialization_calls')}})


def test_concurrent_label_change_conflicts_without_losing_foreground_comment(tmp_path,monkeypatch):
    import threading
    from tests.restore_workflow.cases import mutate
    from amiga_reversing.tools import definition_type_scopes as scopes
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        entered,release=threading.Event(),threading.Event();native=scopes.window
        def gate(*args,**kwargs):
            entered.set();assert release.wait(30),'label conflict gate watchdog'
            return native(*args,**kwargs)
        monkeypatch.setattr(scopes,'window',gate)
        row=c.call('inspect',source_offset=6)
        pending=c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'must_refuse'))
        try:
            assert entered.wait(15),'semantic proposal did not reach native gate'
            note=mutate(c,'comment.edit',{'text':'Independent foreground note.'},offset=4)
            label=mutate(c,'target.code_label.add',{'hunk':0,'addr':6,'name':'concurrent_helper'})
        finally:release.set()
        with pytest.raises(OperationRefusal,match='dependency_conflict'):c.complete(pending)
        with fresh_server() as (fresh_origin,_):
            fresh=Session(fresh_origin,fixture)
            assert fresh.call('state')['revision']==label['revision']
            current,_=owner(fixture,False,{})
            assert any(r['name']=='concurrent_helper' for r in current.value('source_globals/labels'))
            assert 'Independent foreground note.' in str(current.value('policy/entry_comments'))
            _assert_label_identity(current)
        c.call('rollback',expected_revision=label['revision'],action_id=label['action']['action_id'])
        assert c.call('rollback',expected_revision=c.call('state')['revision'],action_id=note['action']['action_id'])['revision']==base
