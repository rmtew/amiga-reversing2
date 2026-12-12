"""Retained effects bind to actual normal routes, not legacy placeholders."""
import copy,json
import pytest
from tests.restore_workflow.run import RETAINED,COVERAGE,run
from tests.restore_workflow.coverage import verdict


def evidence_groups():
    return [g for g in json.loads(RETAINED.read_text())['groups'] if g['id'] in ('operations:behaviour','operations:probe')]


def test_evidence_operation_bindings_name_real_effect_assertions():
    groups=evidence_groups()
    assert len(groups)==2
    for group in groups:
        assert group['case']=='native_evidence_operations'
        assert group['assertions'] and all(not p.startswith('qualified_family_effect.') for p in group['assertions'])
        assert json.loads(COVERAGE.read_text())['operations'][group['commands'][0]]['cases']==['native_evidence_operations']


@pytest.fixture(scope='module')
def actual_result():
    return run(['native_evidence_operations','callers_shared_storage'],implementation='current',run_compatibility=False)


def test_actual_effects_and_normal_requests_qualify_each_operation(actual_result,record_property):
    group_spec={'groups':evidence_groups()}
    assert verdict(actual_result,group_spec)['status']=='pass'
    cases={c['id']:c for c in actual_result['cases']}
    assert cases['callers_shared_storage']['correctness']=='pass',cases['callers_shared_storage'].get('reason')
    case=cases['native_evidence_operations']
    record_property('normal_native_effects',{'case':case['id'],'correctness':case['correctness'],
        'evidence':case['evidence'],'completed_operations':{op:sum(q['operation']==op and q['exit_code']==0 and q['phase']=='case' for q in case['requests']) for op in ('behaviour','probe')},
        'local_summary_positive':cases['callers_shared_storage']['correctness']=='pass',
        'native_backend_sha256':actual_result['native_backend_sha256'],'inputs_stable':actual_result['inputs_stable'],
        'scope':'Native modeled CPU; raw/disk Copperline remain their separately required scenarios; no legacy or specialist credit.'})


@pytest.mark.parametrize('operation',['behaviour','probe'])
def test_missing_positive_request_or_any_effect_keeps_mapping_red(actual_result,operation):
    group=next(g for g in evidence_groups() if g['id']=='operations:'+operation)
    spec={'groups':[group]}
    assert verdict(actual_result,spec)['status']=='pass'
    broken=copy.deepcopy(actual_result);case=next(c for c in broken['cases'] if c['id']==group['case'])
    case['requests']=[r for r in case['requests'] if not(r['operation']==operation and r['exit_code']==0 and r['phase']=='case')]
    assert verdict(broken,spec)['status']=='fail'
    for assertion in group['assertions']:
        broken=copy.deepcopy(actual_result);case=next(c for c in broken['cases'] if c['id']==group['case'])
        assert assertion in case['evidence']
        case['evidence'].pop(assertion)
        assert verdict(broken,spec)['status']=='fail'
    broken=copy.deepcopy(actual_result);case=next(c for c in broken['cases'] if c['id']==group['case'])
    for r in case['requests']:r['phase']='migration_legacy'
    assert verdict(broken,spec)['status']=='fail'


def test_v21_mapping_changes_only_proved_families_and_preserves_frozen_safety():
    import hashlib
    from tests.restore_workflow.run import CONTRACT
    for path in (RETAINED,COVERAGE):
        doc=json.loads(path.read_text());prior=path.parent/doc['predecessor']['path']
        assert hashlib.sha256(prior.read_bytes()).hexdigest()==doc['predecessor']['sha256']
        assert doc['schema'].endswith('-v21') and prior.name.endswith('-v20.json')
    new=json.loads(RETAINED.read_text());old=json.loads((RETAINED.parent/'restore-retained-capabilities-v20.json').read_text())
    a,b=({g['id']:g for g in d['groups']} for d in (old,new))
    assert a.keys()==b.keys()
    assert {k for k in a if a[k]!=b[k]}=={'operations:behaviour','operations:probe'}
    new=json.loads(COVERAGE.read_text());old=json.loads((COVERAGE.parent/'restore-workflow-coverage-v20.json').read_text())
    for family in ('commands','scoped_commands','operations'):
        assert new[family].keys()==old[family].keys()
        changed={k for k in old[family] if old[family][k]!=new[family][k]}
        assert changed==({'target.function_summary.add'} if family=='commands' else {'behaviour','probe'} if family=='operations' else set())
    current=new['commands']['target.function_summary.add'];previous=old['commands']['target.function_summary.add']
    assert {k for k in current if current[k]!=previous[k]}=={'catalog_definition_sha256'}
    nodes=lambda d:{n for f in ('commands','scoped_commands','operations') for m in d[f].values() for n in m.get('nodes',[])}
    assert nodes(new)==nodes(old)
    # Scope records do not alter the scenario/timing/concurrency contract.
    assert json.loads(CONTRACT.read_text())['schema']=='restore-workflow-v26'


def test_catalog_pin_authenticates_local_and_canonical_import_schema():
    import hashlib
    from amiga_reversing.disasm.manual_action_catalog import target_action_catalog
    command=next(r for r in target_action_catalog() if r['action_id']=='target.function_summary.add')
    digest=lambda d:hashlib.sha256(json.dumps(d,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    expected=json.loads(COVERAGE.read_text())['commands']['target.function_summary.add']['catalog_definition_sha256']
    assert digest(command)==expected
    fields=command['parameter_schema']['properties']
    assert {'callable_kind','entry_offset','call_site','callee'}<=fields.keys()
    for field in ('entry_offset','call_site','callee'):
        changed=copy.deepcopy(command);changed['parameter_schema']['properties'][field]['description']='deliberately changed branch'
        assert digest(changed)!=expected
