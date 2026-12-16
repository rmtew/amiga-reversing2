"""The installed MCP SDK/stdio adapter, real server, engine and durable writer."""
import asyncio
import json
import pytest
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.persistent_session import fixture_case,live_case,matched_case


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('conflict',[False,True])
def test_persistent_mcp_owns_the_requested_job_and_keeps_foreground_usable(tmp_path,disk,conflict):
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        Session(origin,fixture).call('state',migrate_current_definitions=True,**route)
        result=asyncio.run(live_case(origin,fixture,route,conflict=conflict))
        print(json.dumps(result,sort_keys=True))


@pytest.mark.parametrize('disk',[False,True])
def test_matched_cli_and_persistent_mcp_durable_edits(tmp_path,disk):
    with real_server() as origin:
        print(json.dumps(asyncio.run(matched_case(origin,tmp_path,disk)),sort_keys=True))


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('interrupt',[False,True])
def test_client_restart_and_publication_interruption_preserve_durable_truth(tmp_path,disk,interrupt):
    from tests.restore_workflow.persistent_session import restarted_case
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        Session(origin,fixture).call('state',migrate_current_definitions=True,**route)
        result=asyncio.run(restarted_case(origin,fixture,route,interrupt=interrupt))
        print(json.dumps(result,sort_keys=True))


@pytest.mark.parametrize('unrelated_code',[0,64])
def test_repeated_ordinary_save_has_one_validation_and_stage_evidence(tmp_path,unrelated_code,record_property):
    import time
    from tests.restore_workflow.persistent_session import ordinary_loop_case
    from tests.restore_workflow.scope import measured,set_phase
    start=time.perf_counter()
    with fixture_case(tmp_path,False,extra_code=unrelated_code) as (fixture,_),real_server() as origin:
        fixture_seconds=time.perf_counter()-start
        set_phase('ordinary_admission');start=time.perf_counter()
        with measured() as admission:
            Session(origin,fixture).call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
        admission_seconds=time.perf_counter()-start
        result=asyncio.run(ordinary_loop_case(origin,fixture))
        result.update(unrelated_code=unrelated_code,fixture_seconds=fixture_seconds,admission_seconds=admission_seconds,
            admission_work={k:sum(r.get(k,0) for r in admission.values()) for k in ('object_hash_bytes','native_tool_auth_read_bytes','immutable_objects_created')})
        record_property('ordinary_loop',result)
        assert len(result['samples'])==6
        violations=[]
        for row in result['samples']:
            if len(row['row_resolutions'])!=1:violations.append((row['transport'],row['iteration'],'repeated row validation'))
            assert row['native_work']['producer']=='accepted-region-source-bundle'
            assert row['native_work']['input_instructions']==row['native_work']['nodes']==2 and row['native_work']['total_visits']==4
            for key,limit in (('foreground_seconds',.25),('read_seconds',.25),('current_view_seconds',.25),('durable_seconds',5),('usable_seconds',5)):
                if row[key]>limit:violations.append((row['transport'],row['iteration'],key,row[key],limit))
        record_property('ordinary_loop_gate_violations',violations)
        assert not violations,repr(violations)


@pytest.mark.parametrize('fault',['locator','reference','source_change'])
def test_shared_batch_evidence_still_refuses_mismatch_and_changed_source(tmp_path,monkeypatch,fault):
    import copy,time
    from amiga_reversing.disasm import restoration_current as current,restoration_current_semantics as semantics
    from amiga_reversing.disasm.restoration_client import RestorationClient
    from tests.restore_workflow.persistent_session import field_batch
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        row=c.call('inspect',source_offset=6);entries=field_batch(row,'must_not_land',comment='Must not land.')
        started=[];start=semantics.start
        def observe_start(*a,**kw):
            assert fault=='source_change','invalid batch dispatched partial intents'
            result=start(*a,**kw);started.append(result['job_id']);return result
        monkeypatch.setattr(semantics,'start',observe_start)
        original=fixture['original'];data=original.read_bytes();mode=original.stat().st_mode
        seen=[];resolve=current._row
        def mutate_after_resolve(*a,**kw):
            result=resolve(*a,**kw)
            if not seen:
                seen.append(True);original.chmod(0o600);original.write_bytes(bytes([data[0]^1])+data[1:])
            return result
        if fault=='locator':entries[-1]['context']=copy.deepcopy(entries[-1]['context']);entries[-1]['context']['locator']['start_offset']=12
        elif fault=='reference':entries[-1]['evidence']['evidence_refs']=['s0:0000000C:instruction']
        else:monkeypatch.setattr(current,'_row',mutate_after_resolve)
        try:
            with pytest.raises(OperationRefusal):c.call('interpret_batch',expected_revision=base,entries=entries)
            for job_id in started:
                deadline=time.monotonic()+15
                while True:
                    job=RestorationClient(origin).call(fixture['target'],'state',state_scope='job',job_id=job_id)['job']
                    if job['status']!='running':break
                    assert time.monotonic()<deadline,'changed-source refusal watchdog'
                    time.sleep(.01)
                assert job['status']=='failed','changed original was published'
        finally:
            if fault=='source_change':original.write_bytes(data);original.chmod(mode)
        monkeypatch.setattr(current,'_row',resolve)
        assert c.call('state')['revision']==base


def test_batch_keeps_only_consumed_mutator_contexts(tmp_path,monkeypatch):
    import weakref,gc
    from amiga_reversing.disasm import restoration_current as current,restoration_current_semantics as semantics
    from tests.restore_workflow.persistent_session import field_batch
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        view=c.call('inspect',source_offset=6);entries=field_batch(view,'context_bound',comment='Bound context retained.')
        entries[0]['evidence']={**entries[0]['evidence'],'evidence_refs':[f's0:{n:08X}:instruction' for n in (0,4,6,10,12,16)]}
        refs=[];resolve=current._row;start=semantics.start;counts=[]
        class Row(dict):pass
        def observed(*a,**k):
            row,locator,instructions=resolve(*a,**k);row=Row(row);refs.append(weakref.ref(row))
            return row,locator,instructions
        def dispatch(*a,**k):
            gc.collect();counts.append(sum(r() is not None for r in refs))
            assert counts[-1]<=2,'unconsumed evidence rows retained until dispatch'
            return start(*a,**k)
        monkeypatch.setattr(current,'_row',observed);monkeypatch.setattr(semantics,'start',dispatch)
        saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=entries))
        assert len(refs)==6 and counts
        actual=c.call('inspect',source_offset=6,expected_revision=saved['revision'])
        assert 'Pair_context_bound' in actual['instructions']['items'][0]['text'] and 'Bound context retained.' in actual['instructions']['items'][0]['text']
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base


@pytest.mark.parametrize('unrelated_code',[0,64])
def test_ordinary_publication_accounts_final_reachable_set(tmp_path,unrelated_code,record_property):
    from tests.restore_workflow.persistent_session import field_batch,publication_accounting,publication_reachable
    with fixture_case(tmp_path,False,extra_code=unrelated_code) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        root=fixture['root']/'.restore-current';rows=[]
        for name in ('warmup','audit_00','audit_01','audit_02'):
            row=c.call('inspect',expected_revision=base,source_offset=6)
            with publication_accounting(root) as audit:
                saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,name,comment='Count exact durable publication.')))
            reachable=publication_reachable(root,saved['revision'])
            created=[e for e in audit['events'] if e['kind']=='object' and e['new']]
            assert len(created)==len({e['identity'] for e in created}),'same immutable object newly written twice'
            assert all(e['identity'] in reachable for e in created),'new write is unreachable from final root'
            assert {e['kind'] for e in audit['events']}=={'object','manifest','head','file_sync','directory_sync'}
            assert audit['events'][-1]['kind']=='directory_sync','HEAD name not durable on success'
            rows.append({'iteration':name,'new_objects':len(created),'object_bytes':sum(e['bytes'] for e in created),
                'reachable_new_objects':len(created),'file_syncs':sum(e['kind']=='file_sync' for e in audit['events']),
                'directory_syncs':sum(e['kind']=='directory_sync' for e in audit['events']),
                'file_sync_seconds':sum(e['seconds'] for e in audit['events'] if e['kind']=='file_sync'),
                'directory_sync_seconds':sum(e['seconds'] for e in audit['events'] if e['kind']=='directory_sync'),
                'events':audit['events']})
            actual=c.call('inspect',expected_revision=saved['revision'],source_offset=6)
            assert 'Pair_'+name in actual['instructions']['items'][0]['text']
            assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base
        record_property('publication_accounting',{'unrelated_code':unrelated_code,'iterations':rows})


@pytest.mark.parametrize('stage',['metadata_staged','manifest_durable','head_pending_durable','head_published'])
def test_normal_semantic_publication_process_crash_reopens_exact_root(tmp_path,stage):
    import multiprocessing
    from tests.restore_workflow.persistent_session import field_batch,serve_publication_crash
    from tests.restore_workflow.fixture import fresh_server
    from amiga_reversing.tools.definition_revisions import RevisionStore
    with fixture_case(tmp_path,False) as (fixture,_):
        with real_server() as origin:
            c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        store=RevisionStore(fixture['root']/'.restore-current')
        held=store.open_current(fixture['original'],revision=base).view()
        semantic=lambda result:{k:v for k,v in result.items() if k not in {'query_seconds','freshness_seconds'}}
        frozen=semantic(held.query(6,expected_revision=base,rendered=True))
        context=multiprocessing.get_context('spawn');parent,child=context.Pipe()
        process=context.Process(target=serve_publication_crash,args=(child,stage));process.start();child.close()
        try:
            assert parent.poll(20);kind,origin=parent.recv();assert kind=='origin'
            c=Session(origin,fixture);row=c.call('inspect',expected_revision=base,source_offset=6)
            pending=c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'crashed',comment='Atomic crash note.'))
            assert parent.poll(20);assert parent.recv()==('boundary',stage)
            assert semantic(held.query(6,expected_revision=base,rendered=True))==frozen,'old frozen reader changed while publisher held boundary'
            parent.send('crash');process.join(10);assert process.exitcode==73
            assert semantic(held.query(6,expected_revision=base,rendered=True))==frozen,'old frozen reader changed after process loss'
            with fresh_server() as (origin,work):
                c=Session(origin,fixture);state=c.call('state');actual=c.call('inspect',expected_revision=state['revision'],source_offset=6)
                if stage=='head_published':
                    assert state['revision']!=base
                    assert 'Pair_crashed' in actual['instructions']['items'][0]['text'] and 'Atomic crash note.' in actual['instructions']['items'][0]['text']
                else:
                    assert state['revision']==base and 'Pair_second' in actual['instructions']['items'][0]['text']
                    assert 'Atomic crash note.' not in actual['instructions']['items'][0]['text']
            assert not any(work.values()),work
        finally:
            if process.is_alive():process.terminate();process.join(10)
            parent.close()


@pytest.mark.parametrize('unrelated_code',[0,64])
def test_single_batch_feasibility_rejects_read_amplification(tmp_path,unrelated_code,record_property):
    import hashlib
    from tests.restore_workflow.persistent_session import field_batch,publication_accounting,commit_cost_accounting,BatchFeasibility
    with fixture_case(tmp_path,False,extra_code=unrelated_code) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        root=fixture['root']/'.restore-current'
        def save(name):
            row=c.call('inspect',expected_revision=base,source_offset=6)
            return c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,name,comment='Batch feasibility note.')))
        warm=save('warmup')
        assert c.call('rollback',expected_revision=warm['revision'],action_id=warm['actions'][0]['action_id'])['revision']==base
        with publication_accounting(root) as writes,commit_cost_accounting() as costs:
            saved=save('candidate')
        created={e['identity']:(root/'objects'/(e['identity']+'.json')).read_bytes() for e in writes['events'] if e['kind']=='object' and e['new']}
        assert len(created)==49 and costs['calls']['commit']==1
        assert abs(sum(costs['exclusive_seconds'].values())-costs['inclusive_seconds']['commit'])<1e-6
        from tests.restore_workflow.scope import measured,set_phase
        set_phase('batch_candidate_data_write')
        with measured() as batch_write_work:
            batch=BatchFeasibility(tmp_path/'candidate.batch',created)
        batch_file_syncs=sum(r.get('filesystem_file_syncs',0) for r in batch_write_work.values())
        batch_directory_syncs=sum(r.get('filesystem_directory_syncs',0) for r in batch_write_work.values())
        assert batch_file_syncs==batch_directory_syncs==1
        samples=[]
        for identity,raw in sorted(created.items()):
            before=batch.read_bytes;before_index=batch.index_bytes
            assert batch.read(identity,size=len(raw))==raw
            samples.append({'size':len(raw),'read_bytes':batch.read_bytes-before,'routing_bytes':batch.index_bytes-before_index})
        # Discriminating contract: the old object path is green for selected
        # read bytes but red for one-batch content barriers. This candidate
        # reduces barriers, but cannot pass even an optimistic tiny-read gate.
        baseline_reads=sum(len(raw) for raw in created.values())
        assert batch.payload_bytes==baseline_reads
        assert all(s['read_bytes']>s['size'] for s in samples)
        assert batch.index_bytes>0 and batch.read_bytes>baseline_reads
        baseline_file_syncs=sum(e['kind']=='file_sync' for e in writes['events'])
        baseline_data_syncs=sum(e['kind']=='file_sync' and e['directory']=='objects' for e in writes['events'])
        assert baseline_file_syncs==51 and baseline_data_syncs==len(created)
        identity,raw=next(iter(sorted(created.items())))
        frozen=batch.read(identity,size=len(raw))
        second=BatchFeasibility(tmp_path/'next.batch',created)
        assert batch.read(identity,size=len(raw))==frozen==second.read(identity,size=len(raw))
        # Corrupt only a selected payload. No whole-batch hash is allowed to
        # substitute for independently authenticated selected bytes.
        payload_at=batch.HEADER.size+batch.RECORD.size*len(created)
        with batch.path.open('r+b') as out:
            out.seek(payload_at);first=out.read(1);out.seek(payload_at);out.write(bytes([first[0]^1]))
        with pytest.raises(ValueError,match='changed batch object'):batch.read(identity,size=len(raw))
        with pytest.raises(ValueError,match='missing batch object'):batch.read(hashlib.sha256(b'absent').hexdigest())
        actual=c.call('inspect',expected_revision=saved['revision'],source_offset=6)
        assert 'Pair_candidate' in actual['instructions']['items'][0]['text']
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base
        record_property('batch_feasibility',{'unrelated_code':unrelated_code,'commit_attribution':costs,
            'new_objects':len(created),'payload_bytes':baseline_reads,'candidate_bytes':second.path.stat().st_size,
            'selected_reads':samples,'baseline_file_syncs':baseline_file_syncs,'baseline_data_file_syncs':baseline_data_syncs,'candidate_data_file_syncs':batch_file_syncs,'candidate_directory_syncs':batch_directory_syncs,
            'gates':{'baseline_one_data_barrier':baseline_data_syncs<=1,'baseline_selected_read_bytes':sum(len(v) for v in created.values())<=baseline_reads,
                'candidate_one_data_barrier':batch_file_syncs==1,'candidate_selected_read_bytes':sum(s['read_bytes'] for s in samples)<=baseline_reads},
            'candidate_status':'rejected before normal-store integration: higher tiny-read bytes; global lookup, full publication/recovery and migration are unqualified',
            'limits':'Attribution and candidate I/O are observed diagnostics, not unprofiled end-to-end speed comparisons. Batch routing is optimistically preselected; no cache or whole-batch authentication.'})


def test_current_pinned_publication_can_only_elide_unreachable_content(tmp_path,record_property):
    """Discriminate deferred-write collection before another storage design.

    A whole-graph walk belongs only to this untimed observer. It cannot become
    an ordinary publication scan or infer commitment from object presence.
    """
    from collections import Counter
    from amiga_reversing.tools import definition_components as cc
    from tests.restore_workflow.persistent_session import field_batch,publication_accounting,publication_reachable
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        client=Session(origin,fixture)
        base=client.call('state',migrate_current_definitions=True)['revision']
        base=client.call('state',expected_revision=base,tool_authority='sealed_native_v1')['revision']
        root=fixture['root']/'.restore-current';rows=[]
        for name in ('dag_warmup','dag_changed'):
            view=client.call('inspect',expected_revision=base,source_offset=6)
            with publication_accounting(root) as audit:
                saved=client.complete(client.call('interpret_batch',expected_revision=base,
                    entries=field_batch(view,name,comment='Actual final-root write ownership.')))
            reachable=publication_reachable(root,saved['revision'])
            created=[e for e in audit['events'] if e['kind']=='object' and e['new']]
            assert len(created)==len({e['identity'] for e in created})
            elidable=[e for e in created if e['identity'] not in reachable]
            assert not elidable,'normal writer persisted unused content'
            roles=Counter();phase_roles=Counter()
            for e in created:
                value=json.loads((root/'objects'/(e['identity']+'.json')).read_bytes())
                if isinstance(value,dict) and set(value) in ({'page'},{'children'}):role='index_branch'
                elif isinstance(value,dict) and set(value)=={'run','next'}:role='index_run'
                elif isinstance(value,dict) and set(value)=={'key','value'}:role='index_leaf'
                elif isinstance(value,dict) and 'kind' in value and 'path' in value:role='group_header'
                else:role='payload_or_other_metadata'
                roles[role]+=1;phase_roles[(e['phase'],role)]+=1
            actual=client.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True)
            assert actual['revision']==actual['outgoing_references']['revision']==saved['revision']
            assert 'Pair_'+name in str(actual) and 'Actual final-root write ownership.' in str(actual)
            rows.append({'iteration':name,'new_object_files':len(created),'new_object_bytes':sum(e['bytes'] for e in created),
                'elidable_files_in_current_format':len(elidable),'roles':dict(roles),
                'phase_roles':[{'phase':phase,'role':role,'files':n} for (phase,role),n in sorted(phase_roles.items())],
                'commit_profile':saved['commit_profile'],'events':audit['events']})
            assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base
        # A real unused immutable file must NOT be blessed by the graph oracle.
        with publication_accounting(root) as poison:
            orphan=cc._put(root,{'uncommitted_observer_negative':'not in HEAD or its archive'})
        assert orphan['sha256'] not in publication_reachable(root,base)
        assert any(e['kind']=='object' and e['new'] and e['identity']==orphan['sha256'] for e in poison['events'])
        record_property('current_publication_cut',{'iterations':rows,'actual_unused_file_detected':True,
            'candidate':'defer persistence until final reachable write set','candidate_verdict':'REJECT: zero removable content files in this format',
            'scope':'public pinned raw0; observer and current view outside all production timing'})
