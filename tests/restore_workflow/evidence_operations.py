"""Normal evidence operations: original native CPU, never machine equivalence."""
import json
from pathlib import Path

from tests.restore_workflow.cases import check, mutate
from tests.restore_workflow.fixture import ROOT, fresh_server, project_fixture
from amiga_reversing.disasm.decision_journal import decision_journal_path


def cpu_contract():
    return {'contract_id':'synthetic.helper.word.v1','execution_kind':'native_cpu_v1',
            'entry_source':22,'stop_source':20,'instruction_budget':8,
            'registers':{'a0':0x101c},'expected_registers':{'d1':0x2222}}


def behaviour_and_probe(parent):
    from amiga_reversing.disasm.behaviour_validation import CONTRACT_PREFIX
    with project_fixture() as fixture:
        c=type(parent)(parent.origin,fixture);c.requests=parent.requests
        # Genuine legacy author/review is a one-time migration input. It is
        # never used to read, execute or save the admitted current revision.
        c.ready()
        added=mutate(c,'target.function_summary.add',{'hunk':0,'callable_kind':'direct','entry_offset':22,
            'inputs':[],'note':CONTRACT_PREFIX+json.dumps(cpu_contract(),sort_keys=True)})
        before=c.ready()['revision'];proof=c.call('verify',expected_revision=before)
        c.call('review',expected_revision=before,action_id=added['action']['action_id'],decision='accept',
               reason='Public bounded CPU predicate; no machine/IRQ claim.',verification_id=proof['receipt_id'])
        admitted=c.call('state',migrate_current_definitions=True);head=admitted['revision']
        r=c.call('behaviour',expected_revision=head,contract_id='synthetic.helper.word.v1')
        check(r['status']=='pass' and r['evaluation_outcome']['status']=='pass','reviewed bounded predicate did not pass')
        check(r['result']['registers']['d1']==0x2222 and r['result']['stop_source']==20,'CPU did not execute helper return and read original second word')
        check(r['contract']['review_status']=='accepted' and r['contract']['authority']=='current_definition_migrated_review','legacy acceptance not carried as exact current facts')
        check(r['source_definitions_changed'] is False and c.ready()['revision']==head,'evaluation mutated source')
        for path in (fixture['root']/'manual_actions.jsonl',decision_journal_path(fixture['root'])):
            if path.exists():path.unlink()
        with fresh_server() as (origin,work):
            fresh=type(c)(origin,fixture);fresh.requests=c.requests
            again=fresh.call('behaviour',expected_revision=head,contract_id='synthetic.helper.word.v1')
            check(again['result']==r['result'] and again['contract']==r['contract'],'fresh execution depends on old history or resident state')
        check(not any(work.values()),'behaviour replayed history or rebuilt whole analysis')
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
        finally:scenario.unlink()

        return {'reviewed_native_predicate':True,'original_word_and_return':True,'fresh_no_history':True,
                'readonly':True,'scope':'Native modeled CPU fixture; no machine, audible, IRQ, DMA or all-input equivalence.'}
