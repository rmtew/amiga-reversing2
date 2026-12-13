"""Resource audit prerequisites and shared native lifetime evidence."""
from unittest.mock import patch
import pytest
from tests.test_definition_call_inputs import call_routine
from tests.restore_workflow.fixture import real_server
from tests.test_restore_region_call_contracts import call_case
from tests.test_restore_caller_session import MemberSession


def test_sparse_fresh_document_does_not_invent_complete_policy_absence(call_routine):
    from amiga_reversing.tools import definition_physical_policy as physical
    # A validated full source document may omit optional policy families.
    # It is readable, but cannot claim the complete keyed physical frontier.
    assert physical.GROUP not in call_routine.manifest['groups']
    assert 'seeded_entities' not in call_routine.document()['policy']


@pytest.mark.parametrize('disk',[False,True])
def test_normal_resource_fixture_admission_keeps_owned_output_authority(tmp_path,disk):
    from amiga_reversing.tools import definition_region_storage as regions,definition_owned_program as primary
    from tests.test_restore_region_call_contracts import current
    with call_case(tmp_path,disk,0,0) as (fixture,_),real_server() as origin:
        client=MemberSession(origin,fixture)
        def removed(*a,**kw):raise AssertionError('admitted owned cells were sent through retired expression repartition')
        with patch.object(regions,'partition_expressions',removed):
            client.call('state',migrate_current_definitions=True,**({'media_paths':fixture['media_paths']} if disk else {}))
        accepted=current(client,disk)
        assert primary.present(accepted)
        assert not primary.LEGACY & set(accepted.manifest['groups'])
