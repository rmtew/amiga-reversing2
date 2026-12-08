"""The acceptance harness must exercise the real normal route and fail closed."""
import json

from tests.restore_workflow.cases import CASES, independent_rebuild
from tests.restore_workflow.fixture import project_fixture, real_server
from tests.restore_workflow.run import CONTRACT, Session, inventory


def test_every_required_interaction_has_executable_assertions():
    contract = json.loads(CONTRACT.read_text())
    ids = [case['id'] for case in contract['required_cases']]
    assert len(ids) == len(set(ids))
    assert set(ids) == set(CASES)
    assert contract['budgets_seconds']['bounded_semantic_save'] == 5
    assert contract['budgets_seconds']['cold_saved_project_open'] == 3


def test_inventory_reads_actual_normal_surfaces_and_does_not_claim_coverage():
    value = inventory()
    assert {'state', 'inspect', 'interpret_batch', 'export', 'verify'} <= set(value['cli_operations'])
    assert 'verify_member' in value['disk_set_member_operations']
    assert value['service_missing_from_cli'] == sorted(
        (set(value['raw_service_operations']) | set(value['disk_set_member_operations']))-set(value['cli_operations']))
    commands = {row['id']: row for row in value['target_catalog']}
    assert commands['target.custom_struct.add']['coverage']['required_cases']
    assert value['unmapped_target_commands']  # Inventory alone cannot turn green.


def test_public_fixture_roundtrips_through_normal_cli_export():
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        session.ready()
        evidence = independent_rebuild(session)
        assert evidence['native_byte_exact'] and evidence['vasm_byte_exact']
        assert evidence['size'] == 44
        assert any(r['operation'] == 'export' for r in session.requests)
        assert all('seconds' in r for r in session.requests)
