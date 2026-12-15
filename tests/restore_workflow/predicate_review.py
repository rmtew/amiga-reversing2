"""Explicit bounded acceptance, separate from evaluation and exact source proof."""
import pytest
from tests.restore_workflow.fixture import project_fixture, real_server, fresh_server
from tests.restore_workflow.cases import mutate, source, OperationRefusal
from tests.restore_workflow.evidence_operations import cpu_contract
from amiga_reversing.disasm.behaviour_validation import CONTRACT_PREFIX
import json


def authored_predicate_review(parent):
    with project_fixture() as fixture:
        c=type(parent)(parent.origin,fixture);c.requests=parent.requests
        c.call('state',migrate_current_definitions=True)
        mutate(c,'target.function_summary.add',{'hunk':0,'callable_kind':'direct','entry_offset':22,
            'inputs':[],'note':CONTRACT_PREFIX+json.dumps(cpu_contract(),sort_keys=True)})
        head=c.ready()['revision'];baseline=source(c)
        with pytest.raises(OperationRefusal) as not_reviewed:
            c.call('behaviour',expected_revision=head,contract_id=cpu_contract()['contract_id'])
        evaluated=not_reviewed.value.payload
        assert isinstance(evaluated.get('evaluation_outcome'),dict), ('normal behaviour endpoint must return an actual evaluation receipt before authored review: '+str(evaluated))
        assert evaluated['evaluation_outcome']['status']=='pass'
        proof=c.call('verify',expected_revision=head)
        assert evaluated['definition_root_pin']==proof['definition_root_pin'], 'evaluation lost its exact admitted generation'
        request=dict(review_scope='bounded_predicate',action_id='predicate:'+cpu_contract()['contract_id'],
                     decision='accept',reason='Observed this explicit modeled context only; not an ABI or all-input claim.',
                     verification_id=proof['receipt_id'],evaluation_id=evaluated['receipt_id'])
        with pytest.raises(OperationRefusal):
            c.call('review',expected_revision=head,**{k:v for k,v in request.items() if k!='evaluation_id'})
        assert c.ready()['revision']==head
        # Persisted receipts are content addressed, but a perfectly valid
        # receipt for a different/nonpassing model is not review authority.
        from amiga_reversing.disasm import restoration_verification as rv
        for changed in (
                {'evaluation_outcome':{'status':'mismatch'}},
                {'identities':{**evaluated['identities'],'profile':'0'*64}},
                {'result':{**evaluated['result'],'predicate_matches':False}}):
            other=rv._persist(fixture['target'],{k:v for k,v in {**evaluated,**changed,'target_id':fixture['target']}.items() if k!='receipt_id'})
            with pytest.raises(OperationRefusal,match='positive matching'):
                c.call('review',expected_revision=head,**{**request,'evaluation_id':other['receipt_id']})
            assert c.ready()['revision']==head
        for field,receipt in (('evaluation_id',evaluated),('verification_id',proof)):
            without_pin={k:v for k,v in receipt.items() if k not in ('receipt_id','definition_root_pin')}
            without_pin['target_id']=fixture['target']
            other=rv._persist(fixture['target'],without_pin)
            with pytest.raises(OperationRefusal,match='root pin'):
                c.call('review',expected_revision=head,**{**request,field:other['receipt_id']})
            assert c.ready()['revision']==head
        accepted=c.call('review',expected_revision=head,**request)
        saved=accepted['revision'];assert saved!=head
        assert accepted['decision']['scope']=='bounded_predicate'
        assert source(c)==baseline
        with fresh_server() as (new_origin,work):
            fresh=type(parent)(new_origin,fixture);fresh.requests=parent.requests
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
            # A newly authored predicate cannot inherit this selected review.
            changed_contract={**cpu_contract(),'expected_registers':{'d1':0x2223}}
            edit=mutate(fresh,'target.function_summary.add',{'hunk':0,'callable_kind':'direct','entry_offset':22,
                'inputs':[],'note':CONTRACT_PREFIX+json.dumps(changed_contract,sort_keys=True)})
            with pytest.raises(OperationRefusal) as mismatch:
                fresh.call('behaviour',expected_revision=fresh.ready()['revision'],contract_id=cpu_contract()['contract_id'])
            assert mismatch.value.payload['status']=='mismatch'
            assert mismatch.value.payload['contract']['review_status']=='unassessed'
            with pytest.raises(OperationRefusal,match='positive matching'):
                fresh.call('review',expected_revision=fresh.ready()['revision'],**request)
            from tests.restore_workflow.cases import undo
            undo(fresh,edit['action'])
            assert fresh.call('behaviour',expected_revision=fresh.ready()['revision'],contract_id=cpu_contract()['contract_id'])['status']=='pass'
            assert 'Independent source annotation.' in source(fresh)
        assert not any(work.values()),work
        return {'authored_review_and_withdrawal':True,'positive_evaluation_cannot_self_accept':True,
            'mismatched_model_or_nonpass_refused':True,'changed_predicate_drops_acceptance':True,
            'unrelated_annotation_preserved':True,'fresh_reopen':True,'ordinary_work':dict(work)}
