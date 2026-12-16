"""Idle clocks for the actual unresolved caller path; no timing gates hidden."""
import asyncio
import json
import statistics
import time

import pytest

from tests.restore_workflow.fixture import fixture_backend, fresh_server, real_server
from tests.restore_workflow.persistent_session import connected, request, complete
from tests.test_restore_append_region_frontier import Client
from tests.test_restore_propagation_gate import caller_entry_case


@pytest.mark.parametrize('disk', [False, True])
@pytest.mark.parametrize('mode', ['mutable', 'pinned'])
@pytest.mark.parametrize('code',[0,64])
def test_normal_caller_save_to_current_views(tmp_path, disk, mode, code, record_property):
    async def run(origin, fixture, base):
        calls, samples = [], []
        callee=114+10*code
        route = ({'member_id': 'main', 'media_paths': fixture['media_paths']} if disk else {})
        async with connected(origin, normal_cli=True) as (session, startup):
            async def call(operation, **kw):
                return await request(session, calls, 'restoration_' + operation,
                                     {'project': fixture['target'], **route, **kw})
            began = time.perf_counter()
            await call('inspect', source_offset=callee, expected_revision=base,
                       read_scope='current', include_outgoing_references=True)
            first = time.perf_counter() - began
            for iteration in range(-1, 3):
                row = await call('inspect', source_offset=108, expected_revision=base)
                await asyncio.sleep(.1)
                begin_requests = len(calls)
                began, cpu = time.perf_counter(), time.process_time()
                pending = await call('interpret', expected_revision=base,
                    command_id='target.code.register_seed.add', context={'kind': 'target'},
                    parameters={'hunk': 0, 'addr': 108, 'register': 'A4', 'struct_name': 'Other'},
                    question='Bind the actual calling entry?', reason='Public caller propagation timing.',
                    source_evidence_status='analysis_proven', source_evidence_refs=[row['locator']['row_key']])
                foreground = time.perf_counter() - began
                saved, job = await complete(session, calls, fixture['target'], pending)
                durable = time.perf_counter() - began
                assert saved and job['status'] == 'completed'
                assert job['discarded_work'] == job['retried_work'] == 0
                view = await call('inspect', source_offset=callee, expected_revision=saved['revision'],
                                  read_scope='current', include_outgoing_references=True)
                assert view['current_evidence'] is True
                assert view['revision'] == view['outgoing_references']['revision'] == saved['revision']
                assert 'Other_other' in view['source_definition_row']['text']
                assert 'Other_other' in str(view['outgoing_references']['items'])
                usable = time.perf_counter() - began
                samples.append({'iteration': iteration, 'foreground_seconds': foreground,
                    'durable_observed_seconds': durable, 'usable_seconds': usable,
                    'server_fixture_process_cpu_seconds': time.process_time() - cpu,
                    'request_count': len(calls) - begin_requests,
                    'job_seconds': job['seconds'], 'reconciliation': job['reconciliation']})
                inverse = await call('rollback', expected_revision=saved['revision'],
                                     action_id=saved['action']['action_id'])
                assert inverse['revision'] == base
            return {'startup_seconds': startup, 'first_selected_view_seconds': first,
                'warmup': samples[0], 'samples': samples[1:], 'summary': {
                    key: {'median': statistics.median(r[key] for r in samples[1:]),
                          'min': min(r[key] for r in samples[1:]),
                          'max': max(r[key] for r in samples[1:])}
                    for key in ('foreground_seconds', 'durable_observed_seconds', 'usable_seconds',
                                'server_fixture_process_cpu_seconds')}}

    with fixture_backend('append-first'), caller_entry_case(tmp_path, disk,code) as (fixture, start), real_server() as origin:
        client = Client(origin, fixture)
        began = time.perf_counter()
        base = client.call('state', migrate_current_definitions=True, storage_backend='append-first')['revision']
        admission = time.perf_counter() - began
        seal = None
        if mode == 'pinned':
            began = time.perf_counter()
            authority = {'input_authority': 'sealed_media_tool_v1'} if disk else {'tool_authority': 'sealed_native_v1'}
            base = client.call('state', expected_revision=base, **authority)['revision']
            seal = time.perf_counter() - began
        result = asyncio.run(run(origin, fixture, base))
        with fresh_server() as (fresh, replay):
            began = time.perf_counter()
            view = Client(fresh, fixture).call('inspect', source_offset=start + 56 + 10 * code,
                expected_revision=base, read_scope='current', include_outgoing_references=True)
            cold = time.perf_counter() - began
            assert view['revision'] == base and 'Pair_second' in str(view['instructions'])
        assert not any(replay.values())
        record_property('caller_latency', json.dumps({'disk': disk, 'mode': mode,'code':code,
            'admission_seconds': admission, 'seal_seconds': seal,
            'cold_reopen_cli_view_seconds': cold, 'concurrent_timing_status': 'unqualified; idle only',
            'cpu_scope': 'pytest process includes real threaded server/native and async driver; excludes normal stdio subprocess; not solver-only CPU',
            'no_profiler_or_work_hooks_in_samples': True, **result}))
        assert all(s['foreground_seconds'] <= .25 and s['usable_seconds'] <= .25
                   for s in result['samples']), result['summary']
