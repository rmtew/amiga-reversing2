"""The stronger reuse contract must not turn missing evidence into green."""
import json
from pathlib import Path

from tests.restore_workflow.profiling import reuse_violations

ROOT=Path(__file__).resolve().parents[1]
COVERAGE={k:True for k in ('native_tool_auth_read_bytes','current_snapshot_constructions',
                         'component_view_constructions','owner_render_calls')}
REPEAT=dict(native_tool_auth_read_bytes=200,object_json_bytes_parsed=0,
            owner_render_calls=0,current_snapshot_constructions=0)


def test_resource_work_gate_has_matching_positive_and_absence_controls():
    assert reuse_violations(COVERAGE,REPEAT,{'owner_render_calls':1},image_size=100)==[]
    assert reuse_violations({},REPEAT,{'owner_render_calls':1},image_size=100)
    assert reuse_violations(COVERAGE,{}, {'owner_render_calls':1},image_size=100)


def test_resource_work_gate_detects_each_repeated_cost():
    for name,value in [('native_tool_auth_read_bytes',201),('object_json_bytes_parsed',1),
                       ('owner_render_calls',1),('current_snapshot_constructions',1)]:
        assert reuse_violations(COVERAGE,{**REPEAT,name:value},{'owner_render_calls':1},image_size=100)
    assert reuse_violations(COVERAGE,REPEAT,{'owner_render_calls':2},image_size=100)


def test_resource_contract_preserves_frozen_scenarios_and_latency_budgets():
    contract=json.loads((ROOT/'docs/contracts/restore-session-reuse-v1.json').read_text())
    workflow=json.loads((ROOT/'docs/contracts/restore-workflow-v20.json').read_text())
    baseline=json.loads((ROOT/'docs/validation/restore-frozen-build-qualified.json').read_text())
    assert contract['unchanged_gates']['correctness_scenarios']==len(workflow['required_cases'])==46
    assert contract['unchanged_gates']['compatibility_tests']==len(baseline['compatibility']['tests'])==159
    assert contract['budgets_seconds']['foreground']==workflow['budgets_seconds']['foreground_browse_references_rename_comment']==.25
    assert contract['budgets_seconds']['bounded_durable_save']==workflow['budgets_seconds']['bounded_semantic_save']==5
    assert contract['budgets_seconds']['frozen_source_export']==workflow['budgets_seconds']['source_export']==5
    assert len(contract['unchanged_gates']['unproved_operations'])==5
