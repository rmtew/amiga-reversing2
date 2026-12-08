"""The acceptance harness must exercise the real normal route and fail closed."""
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
    Session,
    case_metrics,
    inventory,
    qualification_inputs,
)


def test_every_required_interaction_has_executable_assertions():
    contract = json.loads(CONTRACT.read_text())
    ids = [case['id'] for case in contract['required_cases']]
    assert len(ids) == len(set(ids))
    assert set(ids) == set(CASES)
    assert contract['budgets_seconds']['bounded_semantic_save'] == 5
    assert contract['budgets_seconds']['cold_saved_project_open'] == 3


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
