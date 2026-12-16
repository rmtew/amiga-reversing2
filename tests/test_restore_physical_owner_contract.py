"""Physical layout writers and retained readers share accepted subject owners."""
import copy
import pytest
from tests.restore_workflow import persistent_session as fixtures
from tests.restore_workflow.fixture import SOURCE,ROOT,real_server,fresh_server
from tests.restore_workflow.cases import prepare_record,mutate
from tests.test_restore_append_region_frontier import Client
from amiga_reversing.tools import definition_resources as resources,definition_physical_policy as physical
from amiga_reversing.disasm import restoration_append as append


@pytest.mark.parametrize('disk',[False,True])
def test_normal_physical_owner_binding_retraction_reopen_and_inverse(tmp_path,disk,monkeypatch,record_property):
    import json
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    from tests import test_disk_set
    # Reuse the integrated physical consumer scene; the linked view names its
    # actual RTS boundary, rather than the different nominal fixture's RTS.
    metadata=target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=()))
    monkeypatch.setattr(fixtures,'_fixture_source',lambda *args:(SOURCE.read_text(),metadata))
    disk_fixture=test_disk_set.fixture
    def physical_scene(*args,**kwargs):
        return disk_fixture(*args,**{**kwargs,'return_offset':20})
    monkeypatch.setattr(test_disk_set,'fixture',physical_scene)
    with fixtures.fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        if disk:fixture={**fixture,'media_paths':route['media_paths']}
        client=Client(origin,fixture)
        base=client.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        changes=prepare_record(client)
        saved=client.call('state')['revision']
        view=client.call('inspect',expected_revision=saved,source_offset=22,include_outgoing_references=True)
        assert 'Pair_second(a0)' in str(view) and 'Pair_second' in str(view['outgoing_references'])
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            owner=physical.owner(current,'pairs')
            subject=next(t['authored_subject'] for t in current.value('policy/custom_structs') if t['name']=='Pair')
            assert owner['elements'][0]['authored_references']['type_binding.bound_type_id']==subject
            assert physical.full(current,'policy/data_block_layouts',current.manifest['groups']['policy/data_block_layouts'])==[owner]
            exact_pin=current.root_binding;before=copy.deepcopy(owner)
        with fresh_server() as (fresh,_):
            cold=Client(fresh,fixture)
            assert cold.call('inspect',expected_revision=saved,source_offset=22,include_outgoing_references=True)==view
            removed=mutate(cold,'target.data_block.layout.remove',{'layout_id':'pairs'})
            assert 'Pair_second(a0)' not in str(cold.call('inspect',expected_revision=removed['revision'],source_offset=22))
            restored=cold.call('rollback',expected_revision=removed['revision'],action_id=removed['action']['action_id'])
            assert restored['revision']==saved
            with resources.operation():
                current=append.open_current(fixture['root'],route,ROOT)
                assert physical.owner(current,'pairs')==before
                assert physical.owner(current.store.open_current(revision=exact_pin),'pairs')==before
            # Actual native and vasm all-member frozen consumer, once per lane.
            proof=cold.call('verify',expected_revision=saved,**({} if disk else {'binary_assets':True}))
            assert proof['exact']
            for change in reversed(changes):
                now=cold.call('state')['revision']
                cold.call('rollback',expected_revision=now,action_id=change['action']['action_id'])
            assert cold.call('state')['revision']==base
        record_property('physical_owner_frozen',json.dumps(proof))


def test_layout_transition_refuses_missing_accepted_subject_binding():
    from tests.restore_workflow.fixture import project_fixture
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import definition_append_current as primary
    with project_fixture() as fixture,real_server() as origin:
        client=Client(origin,fixture)
        client.call('state',migrate_current_definitions=True,storage_backend='append-first')
        prepare_record(client)
        with resources.operation():
            current=append.open_current(fixture['root'],{},ROOT)
            before=physical.owner(current,'pairs');after=copy.deepcopy(before)
            after['elements'][0].pop('authored_references')
            invalid=current.store.commit(primary.selected_replacement(current,'policy/data_block_layouts',[before],[after]),expected=current.root_binding)
        with pytest.raises(OperationRefusal,match='authored reference|authored type|stale'):
            mutate(client,'target.data_block.layout.rename',{'layout_id':'pairs','name':'must_not_repair_missing_binding'})
        assert client.call('state')['revision']==invalid.revision
