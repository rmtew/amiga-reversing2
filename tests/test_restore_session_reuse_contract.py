"""The stronger reuse contract must not turn missing evidence into green."""

import copy
import json
from pathlib import Path

from tests.restore_workflow.profiling import reuse_violations

ROOT = Path(__file__).resolve().parents[1]
COVERAGE = {
    k: True
    for k in (
        "native_tool_auth_read_bytes",
        "source_dto_constructions",
        "owner_render_calls",
    )
}


def phases():
    result = {}
    for name in ("first_export", "repeat_export", "changed_export", "annotation"):
        result[name] = {
            "active": True,
            "operations": {
                "interpret" if name == "annotation" else "export": {
                    "phase_entries": 1,
                    "native_tool_auth_read_bytes": 200,
                    "source_dto_constructions": int(name != "repeat_export"),
                    "owner_render_calls": 1,
                    "project_validations": 1,
                    "project_validation_serialized_bytes": 972,
                    "project_validation_serialized_bytes_under_lock": 486,
                }
            },
        }
    return result


def test_resource_work_gate_has_matching_positive_and_absence_controls():
    assert reuse_violations(COVERAGE, phases(), image_size=100) == []
    assert reuse_violations({}, phases(), image_size=100)
    for phase in phases():
        altered = phases()
        altered[phase] = {"active": False, "operations": {}}
        assert reuse_violations(COVERAGE, altered, image_size=100)
    altered = phases()
    save = altered["annotation"]["operations"]["interpret"]
    del save["native_tool_auth_read_bytes"]
    altered["annotation"]["operations"]["inspect"] = copy.deepcopy(
        phases()["first_export"]["operations"]["export"]
    )
    assert reuse_violations(COVERAGE, altered, image_size=100), (
        "an unrelated inspect must not qualify a save"
    )


def test_resource_work_gate_cannot_borrow_save_validation_from_an_inspect():
    altered = phases()
    save = altered["annotation"]["operations"]["interpret"]
    del save["project_validations"]
    altered["annotation"]["operations"]["inspect"] = copy.deepcopy(
        phases()["first_export"]["operations"]["export"]
    )
    assert reuse_violations(COVERAGE, altered, image_size=100)
    for phase in phases():
        altered = phases()
        del next(iter(altered[phase]["operations"].values()))[
            "project_validation_serialized_bytes"
        ]
        assert reuse_violations(COVERAGE, altered, image_size=100)


def test_resource_work_gate_detects_repeated_costs_and_missing_positive():
    for phase in phases():
        for name, value in [
            ("native_tool_auth_read_bytes", 201),
            ("project_validation_serialized_bytes", 6502),
            ("project_validation_serialized_bytes_under_lock", 2049),
        ]:
            altered = phases()
            next(iter(altered[phase]["operations"].values()))[name] = value
            assert reuse_violations(COVERAGE, altered, image_size=100)
    for phase, value in [
        ("first_export", 0),
        ("repeat_export", 1),
        ("changed_export", 2),
    ]:
        altered = phases()
        altered[phase]["operations"]["export"]["source_dto_constructions"] = value
        assert reuse_violations(COVERAGE, altered, image_size=100)


def test_resource_contract_preserves_frozen_scenarios_and_latency_budgets():
    contract = json.loads(
        (ROOT / "docs/contracts/restore-session-reuse-v2.json").read_text()
    )
    workflow = json.loads(
        (ROOT / "docs/contracts/restore-workflow-v20.json").read_text()
    )
    baseline = json.loads(
        (ROOT / "docs/validation/restore-frozen-build-qualified.json").read_text()
    )
    assert (
        contract["unchanged_gates"]["correctness_scenarios"]
        == len(workflow["required_cases"])
        == 46
    )
    assert (
        contract["unchanged_gates"]["compatibility_tests"]
        == len(baseline["compatibility"]["tests"])
        == 159
    )
    assert (
        contract["budgets_seconds"]["foreground"]
        == workflow["budgets_seconds"]["foreground_browse_references_rename_comment"]
        == 0.25
    )
    assert (
        contract["budgets_seconds"]["bounded_durable_save"]
        == workflow["budgets_seconds"]["bounded_semantic_save"]
        == 5
    )
    assert (
        contract["budgets_seconds"]["frozen_source_export"]
        == workflow["budgets_seconds"]["source_export"]
        == 5
    )
    assert len(contract["unchanged_gates"]["unproved_operations"]) == 5


def test_source_free_requests_do_not_replace_current_save_validation():
    coverage={**COVERAGE,'request_claims':True}
    data=phases()
    data['annotation']['operations']['state']={
        'phase_entries':2,'historical_job_requests':2,'native_tool_auth_read_bytes':0}
    data['annotation']['operations']['GET']={
        'phase_entries':1,'protocol_only_requests':1,'native_tool_auth_read_bytes':0}
    assert not reuse_violations(coverage,data,image_size=100)
    assert reuse_violations(COVERAGE,data,image_size=100),'missing claim instrumentation turned green'
    for field in ('native_tool_auth_read_bytes','current_snapshot_constructions','image_read_bytes','object_hash_bytes'):
        bad=copy.deepcopy(data);bad['annotation']['operations']['state'][field]=1
        assert reuse_violations(coverage,bad,image_size=100),'historical scope hid current work'
    bad=copy.deepcopy(data);bad['annotation']['operations']['interpret']['native_tool_auth_read_bytes']=0
    assert reuse_violations(coverage,bad,image_size=100),'metadata query qualified a source save'
    bad=copy.deepcopy(data);bad['annotation']['operations']['state']['phase_entries']=3
    assert reuse_violations(coverage,bad,image_size=100),'mixed claims hid missing per-request proof'
