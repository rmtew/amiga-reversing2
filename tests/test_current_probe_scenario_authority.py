"""A captured-scenario success must not turn into a post-publication refusal."""
import hashlib
import json
from unittest.mock import patch

from tests.restore_workflow.fixture import ROOT, project_fixture, real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.evidence_operations import legacy_reviewed_contract


def test_probe_mutation_after_persist_is_explicitly_bound_to_captured_bytes():
    from amiga_reversing.disasm import restoration_current_evidence as evidence
    from amiga_reversing.disasm.restoration_verification import load_receipt
    with project_fixture() as fixture, real_server() as origin:
        c=Session(origin,fixture)
        legacy_reviewed_contract(c)
        head=c.call('state',migrate_current_definitions=True)['revision']
        proof=c.call('verify',expected_revision=head)
        scenario=ROOT/'runtime/scenarios'/('restore-captured-'+fixture['target']+'.json')
        captured=json.dumps({'execution_kind':'native_cpu_v1','target_id':fixture['target'],
                             'contract_id':'synthetic.helper.word.v1'}).encode()
        scenario.write_bytes(captured)
        published=[];original=evidence.probe
        def mutate_after_publication(*args,**kwargs):
            result=original(*args,**kwargs);published.append(result)
            scenario.write_text('{"changed_after_receipt":true}')
            return result
        try:
            with patch.object(evidence,'probe',mutate_after_publication):
                result=c.call('probe',expected_revision=head,verification_id=proof['receipt_id'],
                    question='Which immutable scenario was executed?',scenario=scenario.name)
            assert len(published)==1 and result['status']=='observed'
            assert result['scenario_authority']=='captured_exact_definition_bytes'
            assert result['scenario_sha256']==hashlib.sha256(captured).hexdigest()
            assert result['scenario_sha256']!=hashlib.sha256(scenario.read_bytes()).hexdigest()
            saved=load_receipt(fixture['target'],result['receipt_id'])
            assert saved['status']=='observed' and saved['scenario_sha256']==result['scenario_sha256']
            assert saved['result']==result['result']
        finally:scenario.unlink()
