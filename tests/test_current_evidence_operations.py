"""Focused normal-entry witness shared with the qualification harness."""
from tests.restore_workflow.evidence_operations import behaviour_and_probe
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.run import Session


def test_normal_current_behaviour_and_probe(tmp_path):
    with real_server() as origin:
        behaviour_and_probe(Session(origin,{'root':tmp_path,'target':'unused'}))


def test_review_migration_does_not_accept_changed_same_size_original(tmp_path):
    import pytest

    from tests.restore_workflow.cases import OperationRefusal
    from tests.restore_workflow.evidence_operations import legacy_reviewed_contract
    from tests.restore_workflow.fixture import project_fixture
    with project_fixture() as fixture, real_server() as origin:
        c=Session(origin,fixture)
        legacy_reviewed_contract(c)
        changed=bytearray(fixture['original'].read_bytes());changed[32]^=1
        fixture['original'].write_bytes(changed)
        admitted=c.call('state',migrate_current_definitions=True)
        with pytest.raises(OperationRefusal,match='unavailable'):
            c.call('history',mode='legacy_audit',expected_revision=admitted['revision'])
        # Existing source-bound manual replay withdraws the old summary first.
        # Fresh admission is allowed, but cannot inherit its reviewed predicate.
        with pytest.raises(OperationRefusal,match='contract'):
            c.call('behaviour',expected_revision=admitted['revision'],contract_id='synthetic.helper.word.v1')
