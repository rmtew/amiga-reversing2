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
