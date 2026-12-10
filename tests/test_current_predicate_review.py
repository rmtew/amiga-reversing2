"""Explicit bounded acceptance, separate from evaluation and exact source proof."""
import pytest
from tests.restore_workflow.fixture import project_fixture, real_server, fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate, source, OperationRefusal
from tests.restore_workflow.evidence_operations import cpu_contract
from amiga_reversing.disasm.behaviour_validation import CONTRACT_PREFIX
import json


def test_authored_predicate_needs_explicit_bounded_review_and_can_be_withdrawn():
    with project_fixture() as fixture, real_server() as origin:
        c=Session(origin,fixture)
        c.call('state',migrate_current_definitions=True)
        mutate(c,'target.function_summary.add',{'hunk':0,'callable_kind':'direct','entry_offset':22,
            'inputs':[],'note':CONTRACT_PREFIX+json.dumps(cpu_contract(),sort_keys=True)})
        head=c.ready()['revision'];baseline=source(c)
        with pytest.raises(OperationRefusal) as not_reviewed:
            c.call('behaviour',expected_revision=head,contract_id=cpu_contract()['contract_id'])
        evaluated=not_reviewed.value.payload
        assert evaluated['evaluation_outcome']['status']=='pass'
        proof=c.call('verify',expected_revision=head)
        request=dict(review_scope='bounded_predicate',action_id='predicate:'+cpu_contract()['contract_id'],
                     decision='accept',reason='Observed this explicit modeled context only; not an ABI or all-input claim.',
                     verification_id=proof['receipt_id'],evaluation_id=evaluated['receipt_id'])
        with pytest.raises(OperationRefusal):
            c.call('review',expected_revision=head,**{k:v for k,v in request.items() if k!='evaluation_id'})
        assert c.ready()['revision']==head
        accepted=c.call('review',expected_revision=head,**request)
        saved=accepted['revision'];assert saved!=head
        assert accepted['decision']['scope']=='bounded_predicate'
        assert source(c)==baseline
        with fresh_server() as (new_origin,work):
            fresh=Session(new_origin,fixture)
            observed=fresh.call('behaviour',expected_revision=saved,contract_id=cpu_contract()['contract_id'])
            assert observed['status']=='pass' and observed['contract']['authority']=='current_bounded_predicate_review'
            note=mutate(fresh,'comment.edit',{'text':'Independent source annotation.'},offset=12)
            current=fresh.ready()['revision']
            assert fresh.call('behaviour',expected_revision=current,contract_id=cpu_contract()['contract_id'])['status']=='pass'
            withdrawn=fresh.call('review',expected_revision=current,review_scope='bounded_predicate',
                action_id=request['action_id'],decision='defer',reason='Withdraw this bounded acceptance.')
            with pytest.raises(OperationRefusal) as unaccepted:
                fresh.call('behaviour',expected_revision=withdrawn['revision'],contract_id=cpu_contract()['contract_id'])
            assert unaccepted.value.payload['contract']['review_status']=='unassessed'
            with pytest.raises(OperationRefusal):
                fresh.call('review',expected_revision=saved,**request)
            fresh.call('review',expected_revision=withdrawn['revision'],**request)
            assert fresh.call('inspect',source_offset=12)['comment']=='Independent source annotation.'
        assert not any(work.values()),work
