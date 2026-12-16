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
    for path,version,prior in ((CONTRACT,26,25),(COVERAGE,21,20),
            (CONTRACT.parent/'restore-workflow-v25.json',25,24),
            (CONTRACT.parent/'restore-workflow-v24.json',24,23),
            (CONTRACT.parent/'restore-workflow-v23.json',23,22),
            (CONTRACT.parent/'restore-workflow-v20.json',20,19),
            (COVERAGE.parent/'restore-workflow-coverage-v18.json',18,17)):
        document = json.loads(path.read_text())
        assert document['schema'].endswith('-v'+str(version))
        predecessor = document['predecessor']
        raw = (path.parent/predecessor['path']).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == predecessor['sha256']
        assert json.loads(raw)['schema'].endswith('-v'+str(prior))


def test_completion_metrics_bind_the_exact_job_and_include_time_since_dispatch(monkeypatch):
    client = Session('unused', {})
    first, second = {'seconds': .1}, {'seconds': .2}
    client._pending_requests = {'first': (10., first), 'second': (11., second)}
    monkeypatch.setattr(client, 'call', lambda operation, **kwargs: {'state_scope':'job','current_evidence':False,'job': {
        'job_id': kwargs['job_id'], 'status': 'completed', 'result': {'revision': kwargs['job_id']}}})
    monkeypatch.setattr('tests.restore_workflow.run.time.perf_counter', lambda: 13.)
    assert client.complete({'pending': True, 'job': {'job_id': 'first','binding':{'canonical_owner':None}}})['revision'] == 'first'
    assert first['durable_seconds'] == 3. and 'durable_seconds' not in second
    assert client.complete({'pending': True, 'job': {'job_id': 'second','binding':{'canonical_owner':None}}})['revision'] == 'second'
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
    contract['case_metrics']['frozen_verification_overlap']=[m for m in contract['case_metrics']['frozen_verification_overlap'] if m.get('operation')=='export']
    requests = [{'exit_code': 0, 'phase': 'case', 'operation': 'export', 'command_id': None,
                 'seconds': .01, 'parameter_keys': []}]
    metrics, verdict = case_metrics('frozen_verification_overlap', requests, {}, correctness='pass', contract=contract)
    assert metrics[0]['status'] == 'missing' and metrics[0]['samples_seconds'] == []
    assert verdict == 'incomplete'


def test_error_or_incorrect_result_does_not_qualify_latency():
    contract = json.loads(CONTRACT.read_text())
    contract['case_metrics']['frozen_verification_overlap']=[m for m in contract['case_metrics']['frozen_verification_overlap'] if m.get('operation')=='export']
    requests = [{'exit_code': 1, 'phase': 'case', 'operation': 'export', 'command_id': None,
                 'seconds': .01, 'parameter_keys': ['revision']}]
    metrics, verdict = case_metrics('frozen_verification_overlap', requests, {}, correctness='fail', contract=contract)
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
    assert contract['requirement_groups']['ordinary_work_performance']==['ordinary_work_scale','disk_work_scale']
    metrics,verdict=case_metrics('ordinary_work_scale',[],{},correctness='pass',contract=contract)
    assert verdict=='incomplete' and all(m['status']=='missing' for m in metrics)
    assert requirement_groups([{'id':'ordinary_work_scale','correctness':'fail'}],contract)['ordinary_work_performance']['status']=='fail'
    assert len(contract['case_metrics']['ordinary_work_scale'])==5


def test_all_green_representatives_cannot_hide_missing_distinct_retained_capability():
    from tests.restore_workflow.coverage import verdict
    from tests.restore_workflow.run import acceptance_status
    request = {'exit_code': 0, 'phase': 'case', 'operation': 'interpret',
               'dispatched_commands': ['canonical'], 'durable_seconds': .02}
    result = {'implementation': 'current', 'cases': [{'id': 'record', 'correctness': 'pass',
              'evidence': {'actual_operand_and_reopen': True}, 'requests': [request]}],
              **dict.fromkeys(('correctness_status', 'latency_status', 'inventory_status', 'entry_point_status'), 'pass'),
              'compatibility': {'status': 'pass'}, 'inputs_stable': True, 'native_backend_identity_stable': True}
    group = {'id': 'record', 'case': 'record', 'assertions': ['actual_operand_and_reopen'], 'commands': ['canonical']}
    result['retained_coverage_status'] = verdict(result, {'groups': [group]})['status']
    assert acceptance_status(result) == 'pass'  # matching positive
    distinct = {'id': 'distinct', 'case': 'missing_distinct_behavior',
                'assertions': ['actual_effect_and_reopen'], 'commands': ['distinct']}
    result['retained_coverage_status'] = verdict(result, {'groups': [group, distinct]})['status']
    assert result['retained_coverage_status'] == 'fail'
    assert acceptance_status(result) == 'fail'  # all representative cases remain green
    # Merely dispatching the second command is not its behavior witness.
    request['dispatched_commands'].append('distinct')
    assert verdict(result, {'groups': [group, distinct]})['status'] == 'fail'
    alias = {**group, 'id': 'safe_alias', 'commands': ['safe_alias']}
    assert verdict(result, {'groups': [group, alias]})['status'] == 'fail'
    request['dispatched_commands'].append('safe_alias')
    excluded = {'id': 'ui_only', 'disposition': 'excluded', 'reason': 'Transient viewport navigation; no saved source state.'}
    result['retained_coverage_status'] = verdict(result, {'groups': [group, alias, excluded]})['status']
    assert acceptance_status(result) == 'pass'  # behavior shared, actual alias route observed
    for value in (None, False, [], 'true'):
        result['cases'][0]['evidence']['actual_operand_and_reopen'] = value
        assert verdict(result, {'groups': [group]})['status'] == 'fail'
    with pytest.raises(ValueError, match='own observed route'):
        verdict(result, {'groups': [{**group,'operation_aliases':{'canonical':'export'}}]})
    with pytest.raises(ValueError, match='specific reason'):
        verdict(result, {'groups': [{**excluded, 'reason': ''}]})


def test_retained_spec_accounts_for_every_inventory_row_without_legacy_credit():
    from tests.restore_workflow.run import RETAINED
    spec = json.loads(RETAINED.read_text())
    coverage = json.loads(COVERAGE.read_text())
    expected = {family+':'+name for family in ('commands', 'scoped_commands', 'operations') for name in coverage[family]}
    represented=[]
    for g in spec['groups']:
        if g['id'].startswith('family:'):
            assert g['surface'] in ('commands','scoped_commands','operations')
            represented.extend(g['surface']+':'+name for name in g['commands'])
        else:represented.append(g['id'])
    assert len(represented)==len(set(represented))
    assert set(represented)==expected
    for group in spec['groups']:
        if group.get('disposition') == 'excluded':
            assert group['reason'].strip()
        else:
            assert group['case'] in CASES and group['assertions'] and group['commands']
    contract=json.loads(CONTRACT.read_text())
    assert set(contract['case_metrics'])==set(CASES)
    assert all(contract['case_metrics'][case] for case in CASES)


def test_new_recipe_literal_payloads_use_the_existing_codec_before_long_runs():
    import ast

    from amiga_reversing.disasm.manual_action_catalog import (
        target_catalog_manual_payload,
    )
    path=CONTRACT.parents[1]/'../tests/restore_workflow/families.py'
    checked=0
    for node in ast.walk(ast.parse(path.read_text())):
        if not (isinstance(node,ast.Call) and isinstance(node.func,ast.Name)
                and node.func.id in {'act','mutate'} and len(node.args)>=3):continue
        try:command=ast.literal_eval(node.args[1]);parameters=ast.literal_eval(node.args[2])
        except (ValueError,TypeError):continue
        if command.startswith('target.'):
            target_catalog_manual_payload(command,parameters);checked+=1
    assert checked>=10


def test_compact_receipt_keeps_gate_and_measured_work_without_mutating_full_result():
    import copy

    from tests.restore_workflow.run import public_summary
    raw={'qualification_inputs':{'head':'base','tracked_diff_sha256':'diff','files':{'test.py':'sha'}},
         'cases':[{'id':'scale','evidence':{'samples':[{'reconciliation':{'native_profile':{'large':1},'ordinary_work':{'actual':42}},
                    'actual_scope':{'save':{'recoveries':2}}}]},'requests':[{'native_stages':{'large':1},'durable_seconds':1}]}],
         'inventory':{'target_catalog':[],'unmapped_target_commands':['required']},
         'replacement_checklist':{'entries':[]},'retained_coverage_status':'fail','status':'fail'}
    raw['cases'][0]['evidence']['samples'][0]['diff_actual_work']={'query':{
        'object_hash_bytes':22,'object_read_set':{'/home/private/object.json':{
            'size':11,'initial_calls':1,'recheck_calls':1,'parse_bytes':11}}}}
    before=copy.deepcopy(raw);out=public_summary(raw)
    assert raw==before and out['status']==out['retained_coverage_status']=='fail'
    sample=out['cases'][0]['evidence']['samples'][0]
    assert sample['reconciliation']=={'ordinary_work':{'actual':42}}
    assert sample['actual_scope']['save']['recoveries']==2
    diff=sample['diff_actual_work']['query']
    assert diff['object_hash_bytes']==22 and 'object_read_set' not in diff
    assert diff['object_read_set_summary']=={'paths':1,'initial_bytes':11,'recheck_bytes':11,'parsed_bytes':11}
    assert '/home/private' not in json.dumps(out)
    assert out['cases'][0]['requests'][0]['durable_seconds']==1


def test_all_literal_public_assembly_recipes_compile_before_unsupported_routes():
    import ast

    from amiga_reversing.disasm.c_backend import (
        assemble_platform_source_text_with_c_backend,
    )
    from tests.restore_workflow.fixture import ROOT
    module=ast.parse((ROOT/'tests/restore_workflow/families.py').read_text())
    sizes={}
    for function in module.body:
        if not isinstance(function,ast.FunctionDef):continue
        for node in ast.walk(function):
            if (isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='write_text'
                    and node.args and isinstance(node.args[0],ast.Constant) and isinstance(node.args[0].value,str)
                    and ' SECTION' in node.args[0].value):
                raw,_=assemble_platform_source_text_with_c_backend('amiga-raw',node.args[0].value,project_root=ROOT)
                sizes[function.name]=len(raw)
    assert sizes=={'pointer_fixture':20,'hardware_inputs':4,'asset_fixture':514,'view_control_authority':12}


def test_declaration_value_probe_keeps_one_raw_section_and_detects_missing_or_wrong_value():
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend as assemble
    from tests.restore_workflow.families import probe_constant
    from tests.restore_workflow.fixture import ROOT
    text=' SECTION code,code\n ORG $1000\n DC.W $1111\n'
    with pytest.raises(RuntimeError,match='exactly one section'):
        assemble('amiga-raw',text+' SECTION extra,data\n DC.L 17\n',project_root=ROOT)
    class Subject:
        fixture={'raw':bytes.fromhex('1111')}
        def call(self,operation):
            assert operation=='export'
            return {'source_text':text+' contract_rate EQU 17\n'}
    subject=Subject()
    probe_constant(subject,'contract_rate',17)
    with pytest.raises(AssertionError,match='wrong actual value'):
        probe_constant(subject,'contract_rate',19)
    with pytest.raises(RuntimeError):probe_constant(subject,'missing_rate',17)


def test_only_actual_export_transport_can_supply_read_only_command_route():
    from tests.restore_workflow.coverage import verdict
    spec={'groups':[{'id':'family:source-export-transport','case':'export',
      'assertions':['exact_tree'],'commands':['target.source_export'],
      'command_transports':{'target.source_export':'GET source-export'}}]}
    result={'implementation':'current','cases':[{'id':'export','correctness':'pass',
        'evidence':{'exact_tree':True},'requests':[]}]}
    assert verdict(result,spec)['status']=='fail'  # Catalog/effect alone is not routing.
    result['cases'][0]['requests']=[{'exit_code':0,'phase':'case','operation':'source_export_transport',
        'normal_transport':'GET source-export','transport_commands':['target.source_export']}]
    assert verdict(result,spec)['status']=='pass'
    result['cases'][0]['correctness']='fail'
    assert verdict(result,spec)['status']=='fail'
    spec['groups'][0]['commands']=['target.data.seed']
    spec['groups'][0]['command_transports']={'target.data.seed':'GET source-export'}
    with pytest.raises(ValueError,match='unqualified frontend'):verdict(result,spec)


def test_review_note_timing_counts_only_normal_note_saves_at_annotation_budget():
    contract=json.loads(CONTRACT.read_text())
    metric=contract['case_metrics']['portable_review_notes'][0]
    assert metric['budget']==.25 and set(metric['command_ids'])=={
        'review_note.add','review_note.edit','review_note.clear','range.review_note.add'}
    unrelated=[{'operation':'interpret','command_id':'target.code.seed','phase':'case','exit_code':0,'durable_seconds':.001}]*4
    _,state=case_metrics('portable_review_notes',unrelated,{},correctness='pass',contract=contract)
    assert state=='incomplete'
    notes=[{**unrelated[0],'command_id':name,'durable_seconds':.1} for name in metric['command_ids']]
    _,state=case_metrics('portable_review_notes',notes,{},correctness='pass',contract=contract)
    assert state=='pass'
    notes[-1]['durable_seconds']=.3
    _,state=case_metrics('portable_review_notes',notes,{},correctness='pass',contract=contract)
    assert state=='fail'


def test_remaining_operation_review_never_supplies_replacement_credit():
    coverage=json.loads(COVERAGE.read_text())
    review=coverage['remaining_operation_review']['operations']
    assert set(review)=={'allocation_plan','behaviour','build','history','plan_local_scopes','probe','regenerate','review_batch'}
    for op,record in review.items():
        assert record['qualification']=='retained_unqualified'
        assert record['ordinary_workflow_assessment'] and record['source_evidence'] and record['next_boundary']
        prior=json.loads((COVERAGE.parent/'restore-workflow-coverage-v15.json').read_text())
        assert record['legacy_safety_tests']==prior['operations'][op]['nodes']
        if op in {'review_batch','plan_local_scopes','build','allocation_plan','history','regenerate'}:
            assert coverage['operations'][op]['kind']=='required_case'
            assert coverage['operations'][op]['cases']==[{'review_batch':'retained_atomic_reviews','plan_local_scopes':'retained_local_scope_plans','build':'retained_frozen_build','allocation_plan':'retained_allocation_plan','history':'legacy_publication_consumers','regenerate':'legacy_publication_consumers'}[op]]
        else:
            assert op in {'behaviour','probe'}
            assert coverage['operations'][op]['kind']=='required_case'
            assert coverage['operations'][op]['cases']==['native_evidence_operations']


def test_migration_preview_keeps_caller_decisions_and_default_authorization_separate():
    from tests.restore_workflow.coverage import migration_preview
    # A synthetic all-green result is deliberately not user authorization or
    # evidence of a real project migration/pilot. This tests the new diagnostic,
    # not a claim that the old code automatically switched any default.
    result={'status':'pass','implementation':'current','cases':[]}
    contract={'retained_caller_dispositions':[
        {'id':'machine-probe','group':'probe','disposition':'user_review',
         'callers':['amiga_reversing/disasm/restoration_verification.py:run_probe'],
         'decision':'Retain normal machine probes or explicitly retire their wrapper?',
         'exit_condition':'Reviewed decision plus the required actual profile proof.'}]}
    preview=migration_preview(result,contract)
    assert preview['synthetic_acceptance']=='pass'
    assert preview['ready_for_cutover'] is False and preview['default_switch_authorized'] is False
    assert preview['pending_decisions']==['machine-probe']
    assert 'real_media_pilot_and_retirement_not_qualified' in preview['blockers']
    assert result=={'status':'pass','implementation':'current','cases':[]}


def test_caller_proof_cannot_borrow_an_unrelated_green_case():
    from tests.restore_workflow.coverage import migration_preview
    row={'id':'audit','group':'history','disposition':'supported',
         'callers':['amiga_reversing/disasm/restoration_current.py:execute'],
         'case':'audit_case','assertions':['readonly'], 'operation':'history',
         'exit_condition':'Supported only for a frozen audit.'}
    contract={'retained_caller_dispositions':[row]}
    result={'status':'pass','implementation':'current','cases':[
        {'id':'other','correctness':'pass','evidence':{'readonly':True},
         'requests':[{'operation':'history','exit_code':0,'phase':'case'}]}]}
    preview=migration_preview(result,contract)
    assert preview['unproved_callers']==['audit']
    result['cases'][0]['id']='audit_case'
    assert migration_preview(result,contract)['unproved_callers']==[]
    result['cases'][0]['requests'][0]['phase']='migration_legacy'
    assert migration_preview(result,contract)['unproved_callers']==['audit']


def test_history_and_regeneration_need_both_actual_legacy_and_current_consumers():
    from tests.restore_workflow.run import RETAINED
    from tests.restore_workflow.coverage import verdict
    spec=json.loads(RETAINED.read_text())
    for operation,legacy,current in (
        ('history','legacy_raw_history_caller','readonly_legacy_audit'),
        ('regenerate','legacy_file_regenerate_caller','actual_source_asset_consumption')):
        group=next(g for g in spec['groups'] if g['id']=='operations:'+operation)
        assert group['case']=='legacy_publication_consumers'
        assert legacy in group['assertions'] and current in group['assertions']
        evidence={name:True for name in group['assertions']}
        result={'implementation':'current','cases':[{'id':group['case'],'correctness':'pass',
            'evidence':evidence,'requests':[{'operation':operation,'exit_code':0,'phase':'case'}]}]}
        assert verdict(result,{'groups':[group]})['status']=='pass'
        for missing in (legacy,current):
            evidence[missing]=False
            assert verdict(result,{'groups':[group]})['status']=='fail'
            evidence[missing]=True


def test_caller_dispositions_pin_existing_entry_functions_and_preserve_other_groups():
    import ast
    from tests.restore_workflow.run import RETAINED, ROOT
    contract=json.loads(CONTRACT.read_text())
    for row in contract['retained_caller_dispositions']:
        assert row['group'] in {'behaviour','probe','history','regenerate'}
        assert row['exit_condition']
        for reference in row['callers']:
            filename,qualified=reference.split(':')
            tree=ast.parse((ROOT/filename).read_text())
            found=set()
            def walk(node,prefix=''):
                for child in ast.iter_child_nodes(node):
                    if isinstance(child,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef)):
                        name=prefix+child.name;found.add(name);walk(child,name+'.')
                    else:walk(child,prefix)
            walk(tree)
            assert qualified in found,reference
    # This historical caller test pins the v20 history/regenerate change.
    # Later retained-family repairs have their own exact predecessor controls.
    new=json.loads((RETAINED.parent/'restore-retained-capabilities-v20.json').read_text())
    parent=new['predecessor'];raw=(RETAINED.parent/parent['path']).read_bytes()
    assert hashlib.sha256(raw).hexdigest()==parent['sha256']
    old={g['id']:g for g in json.loads(raw)['groups']}
    assert set(old)=={g['id'] for g in new['groups']}
    for group in new['groups']:
        if group['id'] not in {'operations:history','operations:regenerate'}:
            assert group==old[group['id']]
    current_coverage=json.loads(COVERAGE.read_text())
    prior=json.loads((COVERAGE.parent/current_coverage['predecessor']['path']).read_text())
    nodes=lambda d:{node for family in ('commands','scoped_commands','operations')
        for mapping in d[family].values() for node in mapping.get('nodes',[])}
    assert nodes(prior)<=nodes(current_coverage), 'compatibility safety tests were dropped'



def test_specialist_scope_decision_never_qualifies_restore_or_waives_gates():
    from tests.restore_workflow.coverage import migration_preview
    contract=json.loads(CONTRACT.read_text())
    prior=(CONTRACT.parent/contract['predecessor']['path']).read_bytes()
    assert hashlib.sha256(prior).hexdigest()==contract['predecessor']['sha256']
    old=json.loads(prior)
    for key in ('required_cases','budgets_seconds','concurrency','retained_groups','requirement_groups'):
        assert contract.get(key)==old.get(key)
    preview=migration_preview({'status':'fail','implementation':'current','cases':[]},contract)
    assert set(preview['specialist_only_callers'])=={'pandora-volume-profile','pandora-dma-profiles'}
    assert not preview['pending_decisions']
    assert {'authored-semantic-review','machine-probe-owner-binding'}<=set(preview['unproved_callers'])
    assert not preview['ready_for_cutover'] and not preview['default_switch_authorized']
    assert 'synthetic_acceptance_not_green' in preview['blockers']
    for row in preview['caller_dispositions']:
        if row['disposition'] in {'specialist_only','required_unqualified'}:
            assert not row['replacement_credit'] and not row['normal_route_proof']


@pytest.mark.parametrize('damage',['missing_package','missing_file','changed_source'])
def test_scale_export_observer_rejects_broken_requested_package(damage):
    from tests.restore_workflow.scaling import export_tree
    from amiga_reversing.disasm.source_package import build_source_package
    payload={'filename':'main.s','source_text':' dc.w $1234\n','target':'public',
             'assembler_profile':'vasm','metadata_hash':'a'*64,'target_identity_sha256':'b'*64}
    payload['package']=build_source_package(payload,[],256)
    assert export_tree(payload)['main.s']['size']==len(payload['source_text'].encode())
    if damage=='missing_package':payload.pop('package')
    elif damage=='missing_file':payload['package']['files']=[]
    else:payload['source_text']=' dc.w $5678\n'
    with pytest.raises((AssertionError,ValueError)):
        export_tree(payload)
