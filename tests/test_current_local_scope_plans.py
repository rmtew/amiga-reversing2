"""A broken accepted definition is not an unclassified instruction candidate."""
import pytest
from tests.restore_workflow.run import Session
from tests.restore_workflow.fixture import project_fixture,real_server
from tests.restore_workflow.local_scope_plans import ASM,FIELDS,request,tree
from tests.restore_workflow.cases import OperationRefusal
from amiga_reversing.disasm import restoration_current_scopes as scopes


def test_planner_propagates_accepted_source_read_failure(tmp_path,monkeypatch):
    path=tmp_path/'source.s';path.write_text(ASM)
    with project_fixture(source_path=path,metadata_fields=FIELDS) as fixture,real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True);args=request(c,c.ready()['revision'])
        original=scopes.accepted_boundary
        def broken(current,offset):
            if offset==6:raise ValueError('controlled accepted-component integrity failure')
            return original(current,offset)
        monkeypatch.setattr(scopes,'accepted_boundary',broken)
        before=tree(fixture['root'])
        with pytest.raises(OperationRefusal,match='accepted-component integrity'):
            c.call('plan_local_scopes',**args)
        assert tree(fixture['root'])==before


def test_normal_local_scope_request_work_and_latency(tmp_path):
    """Unprofiled normal CLI clocks, with real query/read work kept separate."""
    import collections
    import json
    import os
    import time
    from unittest.mock import patch

    from amiga_reversing.tools.definition_components import CurrentDefinitions
    from tests.restore_workflow.cases import mutate, undo
    from tests.restore_workflow.local_scope_plans import inspect_plan, refuse
    from tests.restore_workflow.scope import measured, set_phase

    path = tmp_path / 'scope.s'
    path.write_text(ASM)
    samples = []
    with project_fixture(source_path=path, metadata_fields=FIELDS) as fixture, real_server() as origin:
        c = Session(origin, fixture)
        c.call('state', migrate_current_definitions=True)
        namespace = c.ready()['revision']
        for stage in ('first', 'repeat', 'prior_namespace'):
            note = mutate(c, 'comment.edit', {'text': 'Unrelated scope note.'}, offset=12) if stage == 'prior_namespace' else None
            args = request(c, namespace)
            counts = collections.Counter()
            value = CurrentDefinitions.value
            def observed(current, name):
                counts[name] += 1
                return value(current, name)
            set_phase('local_plan')
            with measured() as work, patch.object(CurrentDefinitions, 'value', observed):
                start = time.perf_counter()
                plan = c.call('plan_local_scopes', **args)
                seconds = time.perf_counter() - start
            inspect_plan(plan)
            sample = {'stage': stage, 'seconds': seconds, 'value_calls': dict(counts), 'work': work,
                      'route_timing': c.requests[-1]['route_timing']}
            samples.append(sample)
            refuse(c, {**args, 'name': 'Other'}, 'real global collision')
            if note: undo(c, note['action'])
        # A cold request must not gain an unreported state/inspect warm-up.
        from tests.restore_workflow.fixture import fresh_server
        control = {}
        args = request(c, namespace)
        with fresh_server(profile_scope=True, scope_control=control) as (fresh, counters):
            cold = Session(fresh, fixture)
            control['mark']('cold_plan')
            start = time.perf_counter()
            plan = cold.call('plan_local_scopes', **args)
            seconds = time.perf_counter() - start
            inspect_plan(plan)
        actual = counters['definition_scope']['cold_plan:plan_local_scopes']
        route = actual['route_elapsed_seconds']
        samples.append({'stage': 'fresh_process', 'seconds': seconds, 'value_calls': None,
                        'work': counters['definition_scope'],
                        'route_timing': {'available': True, 'server_route_seconds': route,
                            'outside_server_seconds': seconds-route,
                            'limit': 'Actual scoped child-server route; remainder includes CLI/transport. Server startup excluded.'}})
    result = {'budget_seconds': .250, 'samples': samples}
    if output := os.environ.get('RESTORE_LOCAL_SCOPE_RECEIPT'):
        from pathlib import Path
        Path(output).write_text(json.dumps(result, sort_keys=True))
    print(json.dumps(result, sort_keys=True))
    assert all(s['value_calls']['source_globals/labels'] <= (4 if s['stage'] == 'prior_namespace' else 3) for s in samples if s['value_calls'] is not None), 'planner reconstructed the same checked owner row'
    assert all(s['seconds'] <= .250 for s in samples), 'normal local-scope foreground budget exceeded'


def test_plan_keeps_declaration_collision_and_consumed_evidence_guards(tmp_path, monkeypatch):
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools.definition_components import CurrentDefinitions
    from tests.restore_workflow.cases import mutate, undo
    from tests.restore_workflow.local_scope_plans import refuse, inspect_plan

    path = tmp_path / 'scope.s'
    path.write_text(ASM)
    with project_fixture(source_path=path, metadata_fields=FIELDS) as fixture, real_server() as origin:
        c = Session(origin, fixture)
        c.call('state', migrate_current_definitions=True)
        namespace = c.ready()['revision']
        declared = mutate(c, 'target.equate.add', {'name': 'ReservedDeclaration', 'value': 17})
        refuse(c, request(c, namespace, name='ReservedDeclaration'), 'global declaration-only collision')
        undo(c, declared['action'])
        args = request(c, namespace)
        held = normal.open_current(fixture['root'], project_root=fixture['root'].parents[1])
        old = held.value('source_globals/labels')
        consumed = []
        chunk = CurrentDefinitions._chunk
        def watch(current, key, descriptor):
            result = chunk(current, key, descriptor)
            if key == 'source_globals/labels':
                consumed.append(current.store.root / 'objects' / (descriptor['sha256'] + '.json'))
            return result
        original = scopes.plan
        damaged = []
        def change_after_consumption(*pos, **kw):
            plan = original(*pos, **kw)
            assert consumed, 'control never consumed actual global namespace evidence'
            path = consumed[0]
            raw = path.read_bytes()
            damaged.append((path, raw, path.stat().st_mode & 0o777))
            path.chmod(0o600)
            # Same-size replacement after successful planning, before the
            # existing operation-frame final authentication.
            path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            return plan
        try:
            with monkeypatch.context() as patches:
                patches.setattr(CurrentDefinitions, '_chunk', watch)
                patches.setattr(scopes, 'plan', change_after_consumption)
                with pytest.raises(OperationRefusal, match='consumed input changed'):
                    c.call('plan_local_scopes', **args)
            assert held.value('source_globals/labels') == old, 'held immutable evidence was modified'
            with pytest.raises(OperationRefusal):
                c.call('plan_local_scopes', **args)
        finally:
            for path, raw, mode in damaged:
                path.write_bytes(raw)
                path.chmod(mode)
        assert c.ready()['revision'] == namespace
        inspect_plan(c.call('plan_local_scopes', **args))


def test_shared_normal_request_cost_boundaries(tmp_path):
    """Causal work comparison, never a replacement latency qualification."""
    import hashlib
    import json
    import os
    import shutil
    import tempfile
    import time
    from pathlib import Path
    from amiga_reversing.disasm.restoration_client import RestorationClient
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    from tests.restore_workflow.fixture import ROOT, SOURCE, fresh_server
    from tests.test_disk_set import fixture as disk_fixture
    from tests.restore_workflow.local_scope_plans import inspect_plan

    samples = []
    variants=[(mode,group) for mode in ('raw_mutable','disk_mutable','disk_sealed') for group in ('local_scope','rename_diff')]
    for mode,group in variants:
        text, fields = (ASM,FIELDS) if group=='local_scope' else (SOURCE.read_text(),{})
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            if mode == 'raw_mutable':
                path = folder / 'scope.s'
                path.write_text(text)
                manager = project_fixture(source_path=path, metadata_fields=fields)
            else:
                import contextlib
                @contextlib.contextmanager
                def disk_project():
                    root = Path(tempfile.mkdtemp(prefix='restore_cost_boundary_', dir=ROOT/'targets'))
                    root.rmdir()
                    raw, _ = assemble_platform_source_text_with_c_backend('amiga-raw', text, project_root=ROOT)
                    from amiga_reversing.disasm.target_metadata import TargetMetadata, target_metadata_json_payload
                    _, root, paths, _ = disk_fixture(folder, project_root=ROOT, target_name=root.name,
                        main_data=raw, main_text=text, return_offset=6 if group=='local_scope' else 4,
                        main_metadata={**target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=())), **fields})
                    try: yield {'root':root,'target':root.name,'media_paths':paths}
                    finally: shutil.rmtree(root, ignore_errors=True)
                manager = disk_project()
            with manager as fixture, real_server() as origin:
                route = {} if mode == 'raw_mutable' else {'member_id':'main'}
                c = Session(origin, fixture)
                started = time.perf_counter()
                state = c.call('state', migrate_current_definitions=True,
                    **({'media_paths':fixture['media_paths']} if route else {}))
                admission = time.perf_counter()-started
                transition = None
                if mode == 'disk_sealed':
                    started = time.perf_counter()
                    state = c.call('state', input_authority='sealed_media_tool_v1', expected_revision=state['revision'])
                    transition = time.perf_counter()-started
                base = state['revision']
                evidence = None
                for transport in ('fresh_cli_requests', 'live_normal_http_client'):
                    control = {}
                    startup = time.perf_counter()
                    with fresh_server(profile_scope=True, scope_control=control) as (fresh, counters):
                        startup = time.perf_counter()-startup
                        cli = Session(fresh, fixture)
                        began = time.perf_counter()
                        client = RestorationClient(fresh)
                        client_construction = time.perf_counter()-began
                        calls = []
                        def invoke(operation, **body):
                            phase='r'+str(len(calls))+'_'+operation
                            control['mark'](phase)
                            began = time.perf_counter()
                            value = (cli.call(operation, **body) if transport == 'fresh_cli_requests'
                                     else client.call(fixture['target'], operation, **body))
                            calls.append({'operation':operation,'seconds':time.perf_counter()-began,'work_phase':phase})
                            return value
                        first = invoke('state', **route)
                        assert first['revision'] == base
                        dispatch = durable = None
                        job = None
                        if group=='local_scope':
                            params = dict(expected_revision=base, namespace_revision=base,
                                canonical_owner='main' if route else fixture['target'], source_offset=0, name='Restored', **route)
                            plan = invoke('plan_local_scopes', **params)
                            inspect_plan(plan)
                            assert invoke('plan_local_scopes', **params) == plan
                        else:
                            row = invoke('inspect', source_offset=28, row_kind='label', **route)
                            began = time.perf_counter()
                            saved = invoke('interpret', expected_revision=base, command_id='label.rename',
                                context=row['commands']['context'], parameters={'name':'record_values'},
                                evidence={'reason':'Matched shared request boundary.','evidence_refs':[row['locator']['row_key']]}, **route)
                            dispatch = calls[-1]['seconds']
                            job = None
                            if saved.get('pending'):
                                binding = saved['job']['binding']
                                job_id = saved['job']['job_id']
                                deadline = time.monotonic()+30
                                while True:
                                    observed = invoke('state', state_scope='job', job_id=job_id,
                                        **({'member_id':binding['canonical_owner']} if route else {}))
                                    assert observed['current_evidence'] is False
                                    job = observed['job']
                                    if job['status']=='completed':
                                        saved=job['result'];break
                                    assert job['status']!='failed', job
                                    assert time.monotonic()<deadline
                                    time.sleep(.02)
                            durable = time.perf_counter()-began
                            branch = invoke('inspect', source_offset=0, **route)
                            assert 'record_values' in branch['instructions']['items'][0]['text']
                            query = dict(kind='source_diff', base_revision=base, revision=saved['revision'], **route)
                            diff = invoke('query', **query)
                            assert invoke('query', **query) == diff
                            assert any(r['source_offset']==0 and 'record_values' in (r.get('after') or '') for r in diff['operands'])
                            observed = {k:diff[k] for k in ('affected_routines','operands','references')}
                            if evidence is None: evidence = observed
                            else: assert observed == evidence
                            restored = invoke('rollback', expected_revision=saved['revision'], action_id=saved['action']['action_id'], **route)
                            assert restored['revision']==base
                    samples.append({'mode':mode,'operation_group':group,'transport':transport,'admission_seconds':admission,
                        'authority_transition_seconds':transition,'server_process_start_seconds':startup,
                        'live_client_construction_seconds':client_construction,'first_state_authority':{
                            'input':first.get('input_authority',{'kind':'mutable'}),'tool':first.get('tool_authority',{'kind':'mutable'})},
                        'calls':calls,'rename_dispatch_seconds':dispatch,'rename_durable_seconds':durable,
                        'rename_work':None if job is None else job.get('reconciliation'),
                        'scope':counters['definition_scope'],'forbidden':{k:v for k,v in counters.items() if k!='definition_scope'},
                        'exact_diff_equal':True,'exact_inverse':True})
                    assert not any(samples[-1]['forbidden'].values())
    result = {'samples':samples,'acceptance_gate_changed':False,'cold_normal_gate':'retained separately'}
    if output := os.environ.get('RESTORE_SHARED_BOUNDARY_RECEIPT'):
        Path(output).write_text(json.dumps(result, sort_keys=True))
    print(json.dumps({'samples':len(samples),'exact_comparisons':True}))
