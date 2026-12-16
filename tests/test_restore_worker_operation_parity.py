"""Actual SDK/stdio worker parity with canonical existing read operations."""
import asyncio
import contextlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path

import pytest

from tests.restore_workflow.run import Session
from tests.restore_workflow.fixture import ROOT, SOURCE, project_fixture, real_server, watch_ordinary_work
from tests.restore_workflow.local_scope_plans import ASM, FIELDS, request as plan_request, inspect_plan
from tests.restore_workflow.persistent_session import connected, request, complete


@contextlib.contextmanager
def subject(tmp_path, mode, group):
    text, fields = (ASM, FIELDS) if group == 'plan' else (SOURCE.read_text(), {})
    if mode == 'raw':
        source = tmp_path / 'source.s'; source.write_text(text)
        with project_fixture(source_path=source, metadata_fields=fields) as fixture:
            yield fixture, {}
        return
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    from amiga_reversing.disasm.target_metadata import TargetMetadata, target_metadata_json_payload
    from tests.test_disk_set import fixture as disk_fixture
    raw, _ = assemble_platform_source_text_with_c_backend('amiga-raw', text, project_root=ROOT)
    root = Path(tempfile.mkdtemp(prefix='restore_worker_parity_', dir=ROOT/'targets')); root.rmdir()
    _, root, paths, _ = disk_fixture(tmp_path, project_root=ROOT, target_name=root.name,
        main_data=raw, main_text=text, return_offset=6 if group == 'plan' else 4,
        main_metadata={**target_metadata_json_payload(TargetMetadata(target_type='raw_binary', entry_register_seeds=())), **fields})
    try: yield {'root':root, 'target':root.name, 'media_paths':paths}, {'member_id':'main'}
    finally: shutil.rmtree(root, ignore_errors=True)


def preserve(mode, group, result):
    if folder := os.environ.get('RESTORE_WORKER_PARITY_RECEIPTS'):
        path = Path(folder); path.mkdir(parents=True, exist_ok=True)
        (path/(mode+'-'+group+'.json')).write_text(json.dumps(result, sort_keys=True))


@pytest.mark.parametrize('mode', ['raw', 'disk_mutable', 'disk_pinned'])
@pytest.mark.parametrize('group', ['plan', 'diff'])
def test_worker_retained_source_operation_parity(tmp_path, mode, group):
    with subject(tmp_path, mode, group) as (fixture, route), real_server() as origin:
        cli = Session(origin, fixture)
        start = time.perf_counter()
        admitted = cli.call('state', migrate_current_definitions=True,
            **({'media_paths':fixture['media_paths']} if route else {}))
        result = {'mode':mode, 'group':group, 'admission_seconds':time.perf_counter()-start,
                  'authority_transition_seconds':None, 'requests':[], 'positive_rename':False}
        if mode == 'disk_pinned':
            start = time.perf_counter()
            admitted = cli.call('state', input_authority='sealed_media_tool_v1', expected_revision=admitted['revision'])
            result['authority_transition_seconds'] = time.perf_counter()-start
        base = admitted['revision']; project = fixture['target']; calls = result['requests']

        async def run():
            async with connected(origin) as (session, startup):
                result['worker_start_seconds'] = startup
                state = await request(session, calls, 'restoration_state', {'project':project, **route})
                assert state['revision'] == base
                if mode == 'disk_pinned': assert state['tool_authority']['kind'] == 'sealed_native_v1'
                if group == 'plan':
                    args = plan_request(cli, base, owner='main' if route else project, member=route.get('member_id'))
                    expected = cli.call('plan_local_scopes', **args)
                    response = await request(session, calls, 'restoration_plan_local_scopes', {'project':project, **args}, allow_error=True)
                    result['missing_interaction'] = None if isinstance(response, dict) else str(response)
                    preserve(mode, group, result)
                    assert isinstance(response, dict), 'worker cannot express canonical local-scope plan: '+str(response)
                    assert response == expected
                    inspect_plan(response)
                    assert response['writes_performed'] is False
                    for wrong in ({'canonical_owner':'not-this-owner'}, {'expected_revision':'0'*64}, {'namespace_revision':'0'*64}, {'name':'Other'}):
                        error = await request(session, calls, 'restoration_plan_local_scopes', {'project':project, **args, **wrong}, allow_error=True)
                        assert not isinstance(error, dict), wrong
                    if route:
                        error = await request(session, calls, 'restoration_plan_local_scopes', {'project':project, **args, 'member_id':'overlay'}, allow_error=True)
                        assert not isinstance(error, dict)
                    # The namespace is independently selected, not silently
                    # replaced by the current root after an unrelated save.
                    row = await request(session, calls, 'restoration_inspect', {'project':project,
                        'expected_revision':base, 'source_offset':12, **route})
                    note = await request(session, calls, 'restoration_interpret', {'project':project,
                        'expected_revision':base, 'command_id':'comment.edit', 'context':row['commands']['context'],
                        'parameters':{'text':'Namespace-independent worker note.'}, 'question':'Independent note?',
                        'reason':'Public scope control.', 'source_evidence_status':'analysis_proven',
                        'source_evidence_refs':[row['locator']['row_key']], **route})
                    assert not note.get('pending')
                    moved_args = {**args, 'expected_revision':note['revision']}
                    moved = await request(session, calls, 'restoration_plan_local_scopes', {'project':project, **moved_args})
                    assert moved == cli.call('plan_local_scopes', **moved_args)
                    assert moved['namespace_revision'] == base and moved['expected_revision'] != base
                    error = await request(session, calls, 'restoration_plan_local_scopes', {'project':project, **args}, allow_error=True)
                    assert not isinstance(error, dict)
                    missing = {**moved_args}; del missing['namespace_revision']
                    error = await request(session, calls, 'restoration_plan_local_scopes', {'project':project, **missing}, allow_error=True)
                    assert not isinstance(error, dict)
                    undone = await request(session, calls, 'restoration_rollback', {'project':project,
                        'expected_revision':note['revision'], 'action_id':note['action']['action_id'], **route})
                    assert undone['revision'] == base
                    result['exact_plan_and_refusals'] = True
                    result['independent_historical_namespace'] = True
                else:
                    row = await request(session, calls, 'restoration_inspect', {'project':project, 'expected_revision':base,
                        'source_offset':28, 'row_kind':'label', **route})
                    start = time.perf_counter()
                    pending = await request(session, calls, 'restoration_interpret', {'project':project, 'expected_revision':base,
                        'command_id':'label.rename', 'context':row['commands']['context'], 'parameters':{'name':'record_values'},
                        'question':'Exact existing data-symbol rename?', 'reason':'Public source consumers.',
                        'source_evidence_status':'analysis_proven', 'source_evidence_refs':[row['locator']['row_key']], **route})
                    result['rename_dispatch_seconds'] = time.perf_counter()-start
                    saved, job = await complete(session, calls, project, pending)
                    result['rename_durable_seconds'] = time.perf_counter()-start
                    assert saved is not None, job
                    revision = saved['revision']
                    actual = await request(session, calls, 'restoration_inspect', {'project':project, 'expected_revision':revision, 'source_offset':0, **route})
                    assert 'record_values' in actual['instructions']['items'][0]['text']
                    result['positive_rename'] = True
                    query = dict(base_revision=base, revision=revision, **route)
                    expected = cli.call('query', kind='source_diff', **query)
                    response = await request(session, calls, 'restoration_source_diff', {'project':project, **query}, allow_error=True)
                    result['missing_interaction'] = None if isinstance(response, dict) else str(response)
                    preserve(mode, group, result)
                    assert isinstance(response, dict), 'worker cannot express canonical pinned source diff: '+str(response)
                    assert response == expected
                    assert [r['source_offset'] for r in response['operands']] == [0]
                    for wrong in ({'base_revision':'0'*64}, {'expected_revision':base}):
                        error = await request(session, calls, 'restoration_source_diff', {'project':project, **query, **wrong}, allow_error=True)
                        assert not isinstance(error, dict), wrong
                    for omitted in ('base_revision', 'revision'):
                        missing = {**query}; del missing[omitted]
                        error = await request(session, calls, 'restoration_source_diff', {'project':project, **missing}, allow_error=True)
                        assert not isinstance(error, dict)
                    if route:
                        isolated = await request(session, calls, 'restoration_source_diff', {'project':project, **query, 'member_id':'overlay'})
                        assert isolated['operands'] == [] and isolated['canonical_owner'] == 'overlay'
                    restored = await request(session, calls, 'restoration_rollback', {'project':project, 'expected_revision':revision,
                        'action_id':saved['action']['action_id'], **route})
                    assert restored['revision'] == base
                    # Historical selected revisions remain usable; a stale claim
                    # about current evidence must still refuse after the inverse.
                    assert await request(session, calls, 'restoration_source_diff', {'project':project, **query}) == expected
                    error = await request(session, calls, 'restoration_source_diff', {'project':project, **query, 'expected_revision':revision}, allow_error=True)
                    assert not isinstance(error, dict)
                    result['exact_diff_historical_selection_and_inverse'] = True
            # A new worker interpreter must read the saved result, not rely on
            # its old tool result or transport state.
            async with connected(origin) as (session, startup):
                result['worker_restart_seconds'] = startup
                state = await request(session, calls, 'restoration_state', {'project':project, **route})
                assert state['revision'] == base
                row = await request(session, calls, 'restoration_inspect', {'project':project, 'expected_revision':base, 'source_offset':0, **route})
                if group == 'diff': assert 'record_values' not in row['instructions']['items'][0]['text']
                result['fresh_worker_readback'] = True
        with watch_ordinary_work() as forbidden:
            asyncio.run(run())
        result['ordinary_replay_discovery_work'] = forbidden
        assert not any(forbidden.values())
        assert cli.ready()['revision'] == base
        preserve(mode, group, result)
