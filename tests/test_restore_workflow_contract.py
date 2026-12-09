"""The acceptance harness must exercise the real normal route and fail closed."""
import hashlib
import json

import pytest

from tests.restore_workflow.cases import CASES, independent_rebuild
from tests.restore_workflow.concurrency import (
    checked_completion,
    checked_original_completion,
)
from tests.restore_workflow.fixture import project_fixture, real_server
from tests.restore_workflow.run import (
    CONTRACT,
    COVERAGE,
    Session,
    case_metrics,
    inventory,
    qualification_inputs,
    replacement_checklist,
    requirement_groups,
)


def test_every_required_interaction_has_executable_assertions():
    contract = json.loads(CONTRACT.read_text())
    ids = [case['id'] for case in contract['required_cases']]
    assert len(ids) == len(set(ids))
    assert set(ids) == set(CASES)
    assert contract['budgets_seconds']['bounded_semantic_save'] == 5
    assert contract['budgets_seconds']['cold_saved_project_open'] == 3


def test_route_timing_requires_one_matching_route_in_the_actual_client_interval(monkeypatch):
    from tests.restore_workflow import fixture
    monkeypatch.setattr(fixture, '_ROUTE_TIMINGS', [(2., 3., 'inspect', 'target')])
    value = fixture.observed_route_time(1., 5., 'inspect', 'target')
    assert value['available'] and value['server_route_seconds'] == 1.
    assert value['outside_server_seconds'] == 3.
    assert not fixture.observed_route_time(1., 5., 'interpret', 'target')['available']
    assert not fixture.observed_route_time(2.5, 5., 'inspect', 'target')['available']
    fixture._ROUTE_TIMINGS.append((3., 4., 'inspect', 'target'))
    assert not fixture.observed_route_time(1., 5., 'inspect', 'target')['available']


def test_candidate_checklist_never_promotes_legacy_mapping_pending_or_failed_dispatch():
    coverage = {'commands': {
        'target.custom_struct.edit': {'kind': 'existing_test', 'nodes': ['legacy_test']},
        'pending': {'kind': 'required_case'}, 'failed': {'kind': 'required_case'},
        'outside': {'kind': 'outside_surface', 'reason': 'Transient presentation gesture.'},
        'retired': {'kind': 'retired', 'reason': 'Explicit migration removed this alias.'}},
        'scoped_commands': {}, 'operations': {'inspect': {'kind': 'required_case'}}}
    request = {'phase': 'case', 'operation': 'interpret', 'exit_code': 0,
               'dispatched_commands': ['target.custom_struct.edit'], 'durable_seconds': .2}
    result = {'implementation': 'current', 'revision': 'pinned', 'implementation_dirty': False,
              'contract_sha256': 'contract', 'native_backend_sha256': 'engine', 'worktree_diff_sha256': 'delta',
              'qualification_inputs': {'files': {'client': 'hash'}}, 'cases': [
                  {'id': 'types', 'correctness': 'pass', 'latency': 'fail', 'requests': [request,
                      {**request, 'dispatched_commands': ['failed'], 'exit_code': 1},
                      {k:v for k,v in {**request, 'dispatched_commands': ['pending']}.items() if k != 'durable_seconds'}]}]}
    table = replacement_checklist(result, coverage)
    states = {e['id']: e['status'] for e in table['entries'] if e['surface'] == 'commands'}
    assert states == {'target.custom_struct.edit': 'proven_on_replacement', 'pending': 'not_yet_proven',
                      'failed': 'not_yet_proven', 'outside': 'out_of_scope', 'retired': 'retired'}
    assert table['candidate']['revision'] == 'pinned'
    result['cases'][0]['correctness'] = 'fail'
    assert not any(e['status'] == 'proven_on_replacement' for e in replacement_checklist(result, coverage)['entries'])
    result['cases'][0]['correctness'] = 'pass'
    result['implementation'] = 'legacy'
    assert not any(e['status'] == 'proven_on_replacement' for e in replacement_checklist(result, coverage)['entries'])


def test_strengthened_contract_keeps_the_frozen_predecessor_bytes():
    for path in (CONTRACT, COVERAGE):
        document = json.loads(path.read_text())
        assert document['schema'].endswith('-v7')
        predecessor = document['predecessor']
        raw = (path.parent/predecessor['path']).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == predecessor['sha256']
        assert json.loads(raw)['schema'].endswith('-v6')


def test_completion_metrics_bind_the_exact_job_and_include_time_since_dispatch(monkeypatch):
    client = Session('unused', {})
    first, second = {'seconds': .1}, {'seconds': .2}
    client._pending_requests = {'first': (10., first), 'second': (11., second)}
    monkeypatch.setattr(client, 'call', lambda operation, **kwargs: {'job': {
        'job_id': kwargs['job_id'], 'status': 'completed', 'result': {'revision': kwargs['job_id']}}})
    monkeypatch.setattr('tests.restore_workflow.run.time.perf_counter', lambda: 13.)
    assert client.complete({'pending': True, 'job': {'job_id': 'first'}})['revision'] == 'first'
    assert first['durable_seconds'] == 3. and 'durable_seconds' not in second
    assert client.complete({'pending': True, 'job': {'job_id': 'second'}})['revision'] == 'second'
    assert second['durable_seconds'] == 2.


def test_candidate_pin_includes_new_normal_provider_and_its_tests():
    files = qualification_inputs()['files']
    assert 'amiga_reversing/disasm/restoration_current.py' in files
    assert 'tests/test_restoration_current_route.py' in files


def test_inventory_reads_actual_normal_surfaces_and_does_not_claim_coverage():
    value = inventory()
    assert {'state', 'inspect', 'interpret_batch', 'export', 'verify'} <= set(value['cli_operations'])
    assert 'verify_member' in value['disk_set_member_operations']
    assert value['service_missing_from_cli'] == sorted(
        (set(value['raw_service_operations']) | set(value['disk_set_member_operations']))-set(value['cli_operations']))
    commands = {row['id']: row for row in value['target_catalog']}
    assert commands['target.custom_struct.add']['coverage']['cases']
    assert value['unmapped_target_commands'] == []
    assert value['coverage_status'] == 'mapped, not execution proof'


def test_public_fixture_roundtrips_through_normal_cli_verify():
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        session.ready()
        evidence = independent_rebuild(session)
        assert evidence['native_byte_exact'] and evidence['vasm_byte_exact']
        assert evidence['size'] == 44
        assert any(r['operation'] == 'verify' for r in session.requests)
        assert all('seconds' in r for r in session.requests)


def test_incidental_request_cannot_qualify_missing_frozen_export_timing():
    contract = json.loads(CONTRACT.read_text())
    requests = [{'exit_code': 0, 'phase': 'case', 'operation': 'export', 'command_id': None,
                 'seconds': .01, 'parameter_keys': []}]
    metrics, verdict = case_metrics('frozen_export', requests, {}, correctness='pass', contract=contract)
    assert metrics[0]['status'] == 'missing' and metrics[0]['samples_seconds'] == []
    assert verdict == 'incomplete'


def test_error_or_incorrect_result_does_not_qualify_latency():
    contract = json.loads(CONTRACT.read_text())
    requests = [{'exit_code': 1, 'phase': 'case', 'operation': 'export', 'command_id': None,
                 'seconds': .01, 'parameter_keys': ['revision']}]
    metrics, verdict = case_metrics('frozen_export', requests, {}, correctness='fail', contract=contract)
    assert metrics[0]['status'] == 'missing'
    assert verdict == 'not_qualified'


def test_rename_dispatch_is_not_save_latency_and_each_retained_edit_needs_its_own_sample():
    contract = json.loads(CONTRACT.read_text())
    requests = [{'exit_code': 0, 'phase': 'case', 'operation': 'interpret', 'command_id': 'label.rename',
                 'seconds': .01, 'parameter_keys': []} for _ in range(3)]
    metrics, verdict = case_metrics('rename', requests, {}, correctness='pass', contract=contract)
    assert metrics[0]['status'] == 'missing' and metrics[1]['status'] == 'within_budget'
    assert verdict == 'incomplete'
    for row in requests:
        row['durable_seconds'] = .4
    metrics, verdict = case_metrics('rename', requests, {}, correctness='pass', contract=contract)
    assert metrics[0]['status'] == 'over_budget' and verdict == 'fail'
    types, _ = case_metrics('types_create_change_remove', [], {}, correctness='pass', contract=contract)
    assert {m['name'] for m in types if m['status'] == 'missing'} >= {
        'retained_type_edit_save', 'retained_field_edit_save'}


def test_identical_foreground_without_explicit_conflict_is_not_green():
    state = {'revision': 'saved', 'job': {'base_revision': 'base', 'result_revision': 'saved',
             'outcome': 'completed', 'discarded_work': 0, 'retried_work': 0}}
    with pytest.raises(AssertionError, match='explicit conflict'):
        checked_completion(state, 'base', conflict=True)
    state['job'].update(outcome='recomputed', retried_work=1)
    assert checked_completion(state, 'base', conflict=True)['retried_work'] == 1
    state['job']['result_revision'] = 'older'
    with pytest.raises(AssertionError, match='revision binding'):
        checked_completion(state, 'base', conflict=True)


def test_busy_safety_and_overlapping_refusal_cannot_qualify_dependency_concurrency_alone():
    contract = json.loads(CONTRACT.read_text())
    group = 'dependency_concurrency'
    cases = [{'id': 'concurrent_conflict', 'correctness': 'pass'},
             {'id': 'concurrent_semantic_independent', 'correctness': 'fail', 'reason': 'busy or coarse read set'}]
    assert requirement_groups(cases, contract)[group]['status'] == 'fail'
    cases[1]['correctness'] = 'pass'
    assert requirement_groups(cases, contract)[group]['status'] == 'pass'
    cases[0]['correctness'] = 'fail'
    assert requirement_groups(cases, contract)[group]['status'] == 'fail'


@pytest.mark.parametrize(('change', 'invocations', 'message'), [
    ({'job_id': 'replacement'}, 1, 'originally gated job'),
    ({'outcome': 'failed'}, 1, 'was not accepted'),
    ({'discarded_work': 1}, 1, 'discarded or reran'),
    ({'retried_work': 1}, 1, 'discarded or reran'),
    ({}, 2, 'discarded or reran'),
    ({'reconciled_components': None}, 1, 'reported separately'),
])
def test_unrelated_success_cannot_hide_discard_or_whole_job_retry(change, invocations, message):
    state = {'revision': 'saved', 'job': {'base_revision': 'base', 'result_revision': 'saved',
             'job_id': 'original', 'outcome': 'completed', 'discarded_work': 0,
             'retried_work': 0, 'reconciled_components': 2}}
    assert checked_original_completion(state, 'base', job_id='original', analysis_invocations=1)
    state['job'].update(change)
    with pytest.raises(AssertionError, match=message):
        checked_original_completion(state, 'base', job_id='original', analysis_invocations=invocations)


def test_scale_gate_requires_measured_work_not_only_fast_fixture_dispatch():
    contract=json.loads(CONTRACT.read_text())
    assert contract['requirement_groups']['ordinary_work_performance']==['ordinary_work_scale']
    metrics,verdict=case_metrics('ordinary_work_scale',[],{},correctness='pass',contract=contract)
    assert verdict=='incomplete' and all(m['status']=='missing' for m in metrics)
    assert requirement_groups([{'id':'ordinary_work_scale','correctness':'fail'}],contract)['ordinary_work_performance']['status']=='fail'
    assert len(contract['case_metrics']['ordinary_work_scale'])==3
