"""The normal region producer owns physical and nominal source together."""
import copy
from unittest.mock import patch
import pytest
from tests.test_restore_region_call_contracts import call_case,current,replace_contract
from tests.test_restore_caller_session import MemberSession
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.cases import OperationRefusal


@pytest.mark.parametrize('disk',[False,True])
def test_real_physical_expression_is_a_native_before_input_and_output(tmp_path,disk):
    from amiga_reversing.tools import definition_region_storage as regions
    with call_case(tmp_path,disk) as (f,start),real_server() as origin:
        client=MemberSession(origin,f);base=client.call('state',migrate_current_definitions=True,**({'media_paths':f['media_paths']} if disk else {}))['revision']
        doc=current(client,disk).document();contract=copy.deepcopy(next(r for r in doc['policy']['function_summaries'] if r['entry_offset']==start+38))
        for effect in contract['effects']['registers']['locations']:
            if effect['location']['register']=='A0':effect['effect']='clobbered'
        seen=[];evaluate=regions.evaluate
        def observe(*a,**kw):
            result=evaluate(*a,**kw)
            if result.region['start']<=58<result.region['end']:
                before=result.native['baseline_globals']['expressions'];after=result.native['candidate_globals']['expressions']
                assert [r for r in before if r.get('source_offset')==58]==[r for r in doc['source_globals']['expressions'] if r.get('source_offset')==58]
                assert [r for r in after if r.get('source_offset')==58]==[r for r in before if r.get('source_offset')==58]
                seen.append(True)
            return result
        with patch.object(regions,'evaluate',observe):saved=replace_contract(client,start,contract)
        assert seen
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base
