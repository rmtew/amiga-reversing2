"""One exact admitted input/owner contract through normal disk consumers."""
import json
import pytest
from tests.restore_workflow.run import run,Session
from tests.restore_workflow.fixture import fixture_backend,project_fixture,real_server
from tests.restore_workflow import publication

CASES=('disk_set_replacement','retained_member_input','disk_record_ranges','retained_frozen_build','frozen_verification_overlap')
@pytest.fixture(scope='module')
def report(tmp_path_factory):
    result=run(case_ids=set(CASES),implementation='append')
    path=tmp_path_factory.mktemp('disk-view-evidence')/'receipt.json'
    path.write_text(json.dumps(result,indent=2)+'\n')
    assert result['inputs_stable'] and result['native_backend_identity_stable']
    return result,path

@pytest.mark.parametrize('case_id',CASES)
def test_normal_disk_contract(report,case_id,record_property):
    value,path=report;row=next(r for r in value['cases'] if r['id']==case_id)
    record_property('disk_case',json.dumps(row));record_property('receipt',str(path))
    assert row['correctness']=='pass',row.get('reason')

class SealedSession(Session):
    def call(self,operation,**parameters):
        value=super().call(operation,**parameters)
        if operation=='state' and parameters.get('migrate_current_definitions') and value.get('owners'):
            return super().call('state',expected_revision=value['revision'],input_authority='sealed_media_tool_v1')
        return value

def test_explicit_sealed_frozen_build_uses_same_normal_contract(record_property):
    with fixture_backend('append-first'),project_fixture() as fixture,real_server() as origin:
        evidence=publication.frozen_build(SealedSession(origin,fixture))
        assert evidence['stale_proof_refused_matching_accepted'] and evidence['frozen_overlap']
        record_property('sealed_frozen_build',json.dumps(evidence))

def test_selected_member_reads_never_reconstruct_or_visit_unrelated_plan(tmp_path,monkeypatch):
    from tests.restore_workflow.persistent_session import fixture_case
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools.definition_accepted_inputs import AcceptedInputs,Records
    from amiga_reversing.disasm.disk_set import DiskSet
    with fixture_backend('append-first'),fixture_case(tmp_path,True,extra_owners=64) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,**route)
        with accepted_owner({**fixture,'media_paths':route['media_paths']},member_id='main') as current:
            data=current.raw
        path=tmp_path/'member-only.bin';path.write_bytes(data)
        get=Records.__getitem__
        def selected(plan,name):
            assert not name.startswith('extra_'),'selected read visited an unrelated admitted member'
            return get(plan,name)
        def no_full(*a,**kw):raise AssertionError('ordinary selected read reconstructed a full input plan')
        with monkeypatch.context() as patch:
            patch.setattr(AcceptedInputs,'input_definitions',no_full);patch.setattr(DiskSet,'load',no_full)
            patch.setattr(Records,'__getitem__',selected)
            row=c.call('inspect',member_id='return_view',source_offset=0,media_paths=route['media_paths'])
            assert row['canonical_owner']=='main' and row['owner_source_offset']==4
            assert c.call('query',member_id='return_view',kind='instructions',limit=1,media_paths=route['media_paths'])['items']
            private=c.call('inspect',member_id='return_view',source_offset=0,input_mode='member',member_paths={'main':str(path)})
            assert private['instructions']==row['instructions']
