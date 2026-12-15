"""Normal evidence operations: original native CPU, never machine equivalence."""
import json

from amiga_reversing.disasm.decision_journal import decision_journal_path
from amiga_reversing.disasm.manual_actions import manual_action_log_path
from tests.restore_workflow.fixture import ROOT, fresh_server, project_fixture


def cpu_contract():
    return {'contract_id':'synthetic.helper.word.v1','execution_kind':'native_cpu_v1',
            'entry_source':22,'stop_source':20,'instruction_budget':8,
            'registers':{'a0':0x101c},'expected_registers':{'d1':0x2222}}



def legacy_reviewed_contract(c):
    from tests.restore_workflow.cases import mutate
    from amiga_reversing.disasm.behaviour_validation import CONTRACT_PREFIX
    phase=c.phase;c.phase='migration_legacy'
    try:
        c.ready()
        added=mutate(c,'target.function_summary.add',{'hunk':0,'callable_kind':'direct','entry_offset':22,
            'inputs':[],'note':CONTRACT_PREFIX+json.dumps(cpu_contract(),sort_keys=True)})
        before=c.ready()['revision'];proof=c.call('verify',expected_revision=before)
        c.call('review',expected_revision=before,action_id=added['action']['action_id'],decision='accept',
               reason='Public bounded CPU predicate; no machine/IRQ claim.',verification_id=proof['receipt_id'])
        return proof
    finally:c.phase=phase

def behaviour_and_probe(parent,*,reviewed_setup=legacy_reviewed_contract,review_authority='current_definition_migrated_review',already_admitted=False):
    from tests.restore_workflow.cases import OperationRefusal, check, mutate, source, undo
    from amiga_reversing.disasm.behaviour_validation import CONTRACT_PREFIX
    with project_fixture() as fixture:
        c=type(parent)(parent.origin,fixture);c.requests=parent.requests
        # Genuine legacy author/review is a one-time migration input. It is
        # never used to read, execute or save the admitted current revision.
        proof=reviewed_setup(c)
        admitted=c.ready() if already_admitted else c.call('state',migrate_current_definitions=True);head=admitted['revision']
        baseline=source(c)
        r=c.call('behaviour',expected_revision=head,contract_id='synthetic.helper.word.v1',manifest=None,capture=None,previous_receipt_id=None)
        check(r['status']=='pass' and r['evaluation_outcome']['status']=='pass','reviewed bounded predicate did not pass')
        check(r['result']['registers']['d1']==0x2222 and r['result']['stop_source']==20,'CPU did not execute helper return and read original second word')
        check(r['contract']['review_status']=='accepted' and r['contract']['authority']==review_authority,'legacy acceptance not carried as exact current facts')
        check(r['source_definitions_changed'] is False and c.ready()['revision']==head,'evaluation mutated source')
        for path in (manual_action_log_path(fixture['root']),decision_journal_path(fixture['root'])):
            if path.exists():path.unlink()
        exact=c.call('verify',expected_revision=head)
        scenario=ROOT/'runtime/scenarios'/('restore-native-'+fixture['target']+'.json')
        scenario.parent.mkdir(exist_ok=True,parents=True)
        scenario.write_text(json.dumps({'execution_kind':'native_cpu_v1','target_id':fixture['target'],
            'contract_id':'synthetic.helper.word.v1'}))
        try:
            probe=c.call('probe',expected_revision=head,verification_id=exact['receipt_id'],
                question='Does the modeled helper return with the original second word?',scenario=scenario.name)
            check(probe['status']=='observed' and probe['result']['registers']['d1']==0x2222,'actual native CPU probe absent')
            check(probe['verification_receipt_id']==exact['receipt_id'] and probe['conditions']['profile']=='native_cpu_v1','probe lost frozen source/native profile identity')
            with fresh_server() as (origin,work):
                fresh=type(c)(origin,fixture);fresh.requests=c.requests
                again=fresh.call('behaviour',expected_revision=head,contract_id='synthetic.helper.word.v1')
                check(again['result']==r['result'] and again['contract']==r['contract'],'fresh execution depends on old history or resident state')
                fresh_probe=fresh.call('probe',expected_revision=head,verification_id=exact['receipt_id'],question='Fresh CPU witness?',scenario=scenario.name)
                check(fresh_probe['result']==probe['result'],'probe depends on a resident artifact or old source')
            check(not any(work.values()),'evidence operation replayed history or rebuilt whole analysis')
            try:c.call('probe',expected_revision=head,verification_id=proof['receipt_id'],question='Stale proof?',scenario=scenario.name)
            except OperationRefusal:pass
            else:raise AssertionError('old proof certified current definitions')
            changed=mutate(c,'comment.edit',{'text':'Independent current annotation.'},offset=12)
            current=c.ready()['revision']
            kept=c.call('behaviour',expected_revision=current,contract_id='synthetic.helper.word.v1')
            check(kept['status']=='pass' and kept['contract']==r['contract'],'unrelated annotation invalidated semantic contract review')
            try:c.call('behaviour',expected_revision=head,contract_id='synthetic.helper.word.v1')
            except OperationRefusal:pass
            else:raise AssertionError('stale current behaviour request accepted')
            def replace_contract(value):
                return mutate(c,'target.function_summary.add',{'hunk':0,'callable_kind':'direct','entry_offset':22,
                    'inputs':[],'note':CONTRACT_PREFIX+json.dumps(value,sort_keys=True)})
            for variant,expected in (({'expected_registers':{'d1':0x2223}},'mismatch'),
                                     ({'registers':{'a0':0x2800}},'missing_prerequisite'),
                                     ({'instruction_budget':1},'timeout_not_observed_within_bounds'),
                                     ({'registers':{'a0':0x101a},'expected_registers':{'d1':0x1111}},'missing_prerequisite')):
                edit=replace_contract({**cpu_contract(),**variant})
                try:c.call('behaviour',expected_revision=c.ready()['revision'],contract_id='synthetic.helper.word.v1')
                except OperationRefusal as refused:
                    check(refused.payload.get('status')==expected,'nonpass receipt or changed-contract review boundary lost: '+repr(refused.payload))
                    if variant.get('expected_registers')=={'d1':0x1111}:
                        check(refused.payload['evaluation_outcome']['status']=='pass' and refused.payload['contract']['review_status']=='unassessed','new predicate borrowed old acceptance')
                else:raise AssertionError('negative CPU/authority control passed')
                undo(c,edit['action'])
            for profile in ('pandora_volume_cpu','pandora_shared_scratch_dma','pandora_renderer_dma'):
                unsupported=replace_contract({**cpu_contract(),'execution_kind':profile})
                try:c.call('behaviour',expected_revision=c.ready()['revision'],contract_id='synthetic.helper.word.v1')
                except OperationRefusal as refusal:check('no legacy artifact fallback' in str(refusal),'legacy profile fallback was not explicit')
                else:raise AssertionError('unqualified legacy profile executed on current state: '+profile)
                undo(c,unsupported['action'])
            undo(c,changed['action'])
            scenario.write_text(json.dumps({'direct_payload_contract':'unqualified','phases':[]}))
            try:c.call('probe',expected_revision=head,verification_id=exact['receipt_id'],question='Machine profile?',scenario=scenario.name)
            except OperationRefusal as refusal:check('no legacy scenario compilation fallback' in str(refusal),'unqualified machine profile not explicitly refused')
            else:raise AssertionError('native proof laundered into a machine observation')
            check(source(c)==baseline and c.ready()['revision']==head,'mixed annotation/contract exact undo failed')
        finally:scenario.unlink()

        return {'reviewed_native_predicate':True,'original_word_and_return':True,'fresh_no_history':True,
                'readonly':True,'probe_verified_bytes':True,'negative_predicates':True,'contract_review_invalidation':True,'annotation_composition':True,'exact_undo':True,'scope':'Native modeled CPU fixture; no machine, audible, IRQ, DMA or all-input equivalence.'}


def authored_reviewed_contract(c):
    """Explicit actual evaluation + frozen proof + bounded authored acceptance."""
    from tests.restore_workflow.cases import mutate,OperationRefusal,check
    from amiga_reversing.disasm.behaviour_validation import CONTRACT_PREFIX
    c.call('state',migrate_current_definitions=True)
    mutate(c,'target.function_summary.add',{'hunk':0,'callable_kind':'direct','entry_offset':22,
        'inputs':[],'note':CONTRACT_PREFIX+json.dumps(cpu_contract(),sort_keys=True)})
    head=c.ready()['revision']
    try:c.call('behaviour',expected_revision=head,contract_id=cpu_contract()['contract_id'])
    except OperationRefusal as refusal:evaluated=refusal.payload
    else:raise AssertionError('evaluation self-accepted')
    check(evaluated['evaluation_outcome']['status']=='pass','actual evaluation did not pass')
    proof=c.call('verify',expected_revision=head)
    c.call('review',expected_revision=head,review_scope='bounded_predicate',
        action_id='predicate:'+cpu_contract()['contract_id'],decision='accept',reason='This modeled CPU context only.',
        evaluation_id=evaluated['receipt_id'],verification_id=proof['receipt_id'])
    return proof
