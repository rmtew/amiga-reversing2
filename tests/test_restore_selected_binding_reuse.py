import copy,pytest
from tests.test_restore_append_region_frontier import case,Client,admit
from tests.test_restore_authored_identity import change,type_rows,subject,nominal_subjects
from tests.restore_workflow.fixture import real_server,fresh_server
from tests.restore_workflow.cases import OperationRefusal

@pytest.mark.parametrize('disk',[False,True])
def test_same_name_edit_keeps_actual_old_reference_subject(tmp_path,disk):
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        first=Client(origin,fixture);second=Client(origin,fixture);base=admit(first)
        old=next(r for r in type_rows(fixture) if r['name']=='Pair');old_id=subject(old)
        renamed=change(first,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair','authored_subject':old_id})
        visible={k:copy.deepcopy(old[k]) for k in ('name','size','fields')}
        visible['fields']=[{k:f[k] for k in ('name','type','size','offset')} for f in visible['fields']]
        created=change(second,start,'target.custom_struct.add',visible)
        new=next(r for r in type_rows(fixture) if r['name']=='Pair');new_id=subject(new);assert new_id!=old_id
        edited=change(second,start,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'new_second','authored_subject':new_id})
        with fresh_server() as (fresh,counts):
            cold=Client(fresh,fixture)
            view=cold.call('inspect',source_offset=start+44,expected_revision=edited['revision'],include_outgoing_references=True)
            assert 'RenamedPair_second' in str(view['instructions']) and 'RenamedPair_second' in str(view['outgoing_references'])
            identities=nominal_subjects(fixture,start+44);assert old_id in identities and new_id not in identities
            assert subject(next(r for r in type_rows(fixture) if r['name']=='Pair'))==new_id
            with pytest.raises(OperationRefusal,match='occupied'):
                cold.call('rollback',expected_revision=edited['revision'],action_id=renamed['action']['action_id'])
            assert cold.call('state')['revision']==edited['revision']
            for action in (edited,created,renamed):
                cold.call('rollback',expected_revision=cold.call('state')['revision'],action_id=action['action']['action_id'])
            assert cold.call('state')['revision']==base
            assert old_id in nominal_subjects(fixture,start+44)
        assert not any(counts.values())
