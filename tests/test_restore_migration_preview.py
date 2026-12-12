"""The existing normal client, two owners, no global/default transition."""
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.run import Session


def test_explicit_migration_does_not_switch_another_saved_owner(tmp_path):
    from tests.restore_workflow.legacy_compatibility import migration_default_isolation
    with real_server() as origin:
        migration_default_isolation(Session(origin,{'root':tmp_path,'target':'unused'}))
