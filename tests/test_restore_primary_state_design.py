"""Whole-state architecture gates; no alternate codec or scoring waiver."""
import ast,json
from pathlib import Path
import pytest
from tests.restore_workflow.fixture import ROOT,real_server
from tests.test_restore_append_region_frontier import case,Client,admit
from amiga_reversing.tools import definition_append_current as primary
from tests.restore_workflow.index_budget import BUDGET

CONTRACT=ROOT/'docs/contracts/restore-primary-state-v1.json'


def verdict(matrix,observed):
    # Retained controls never qualify an unimplemented primary, and missing
    # multi-owner scenes cannot disappear behind all-green existing tests.
    return {g['id']:'pass' if g['new_primary_status']=='qualified' and
            observed.get(g['id'])=='pass' else 'red' for g in matrix['gates']}


def test_whole_primary_acceptance_matrix_keeps_all_scope_and_budgets():
    matrix=json.loads(CONTRACT.read_text())
    assert matrix['schema']=='restore-primary-state-v1'
    assert matrix['index_caps']=={'nodes':BUDGET.nodes,'routes':BUDGET.routes,
        'locked_hash_bytes':BUDGET.write_bytes,'total_hash_bytes':BUDGET.hash_bytes,
        'total_parse_bytes':BUDGET.parse_bytes,'written_bytes':BUDGET.write_bytes}
    assert matrix['authored_identity_contract']['status']=='decided'
    assert matrix['authored_identity_contract']['selected_rule']=='preserve_on_rename'
    assert matrix['usable_seconds']==0.25
    assert matrix['native_call_reference']=={'requests':350,'requested_bytes':2768552}
    domains={x for g in matrix['gates'] for x in g['domains']}
    assert {'source','policy','observations','declarations','closure','ownership','identity',
            'pins','durability','concurrency','cold','resources','multi_owner','authority'}<=domains
    assert len({g['id'] for g in matrix['gates']})==len(matrix['gates'])
    for gate in matrix['gates']:
        assert gate['falsifiers'] and gate['new_primary_status'] in ('red','blocked')
        assert gate['entry']=='normal_restore' or gate['id'] in ('matrix_integrity','logical_physical_codec')
        for selector in gate['selectors']:
            path,name=selector.split('::',1);name=name.split('[',1)[0]
            tree=ast.parse((ROOT/path).read_text())
            assert any(isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name==name for n in tree.body),selector
    assert set(verdict(matrix,{g['id']:'pass' for g in matrix['gates']}).values())=={'red'}
    assert matrix['canonical_multi_owner']['positive_probe']=='focused_normal_scene_pass'
    assert matrix['project_primary_cut']['status']=='connected_normal_correctness_pass; routes/nodes red; integrated sweep blocked'
    assert matrix['canonical_multi_owner']['counts_as_pass'] is False


@pytest.mark.parametrize('disk',[False,True])
def test_whole_primary_type_identity_handoff(tmp_path,disk,monkeypatch,record_property):
    """Require the approved continuing-subject contract at the real handoff.

    Output coverage and exact inverse are still checked. The approved rule must be carried by the existing producer; no new format
    is used.
    """
    publish=primary.AppendCurrent.publish_batch;seen=[]
    def captured(current,batch):
        by_name={g.path:g for g in batch.groups}
        types=by_name['policy/custom_structs']
        changes=[{'key':key,'before':pair['before'].get('name') if pair['before'] else None,
                  'after':pair['after'].get('name') if pair['after'] else None,
                  'before_subject':pair['before'].get('authored_subject') if pair['before'] else None,
                  'after_subject':pair['after'].get('authored_subject') if pair['after'] else None} for key,pair in types.records.items()]
        seen.append({'owner':current.owner,'type_changes':changes,
            'output_groups':{g.path:len(g.records) for g in batch.groups},
            'declaration_before':len(batch.semantic['declarations']['before']),
            'declaration_after':len(batch.semantic['declarations']['after']),
            'native_regions':len(batch.native_results),
            'claims':sorted(batch.claims),'generation_marker':dict(batch.affected_proof.marker)})
        return publish(current,batch)
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        row=client.call('inspect',source_offset=start+44,expected_revision=base)
        with monkeypatch.context() as patch:
            patch.setattr(primary.AppendCurrent,'publish_batch',captured)
            saved=client.complete(client.call('interpret',expected_revision=base,
                command_id='target.custom_struct.rename',context={'kind':'target'},
                parameters={'previous_name':'Pair','name':'RenamedPair'},
                evidence={'reason':'Whole accepted-program subject identity contract.',
                          'evidence_refs':[row['locator']['row_key']]}))
        assert 'RenamedPair_second' in str(client.call('inspect',source_offset=start+44,
            expected_revision=saved['revision'],include_outgoing_references=True))
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base
        assert len(seen)==1
        record_property('whole_primary_handoff',json.dumps({'disk':disk,**seen[0]}))
        actual=seen[0]
        assert {'policy/custom_structs','accepted_source_program','accepted_source_dependencies'}<=set(actual['output_groups'])
        assert actual['declaration_before']==actual['declaration_after']==2 and actual['native_regions']==4
        before=[c['before_subject'] for c in actual['type_changes'] if c['before']=='Pair']
        after=[c['after_subject'] for c in actual['type_changes'] if c['after']=='RenamedPair']
        decision=json.loads(CONTRACT.read_text())['authored_identity_contract']
        assert decision['status']=='decided' and decision['selected_rule']=='preserve_on_rename'
        assert len(before)==len(after)==1
        expected_producer={'owner':actual['owner'],'family':'custom_structs'}
        assert isinstance(before[0],dict) and before[0].get('producer')==expected_producer and before[0].get('id'),(
            'WHOLE_PRIMARY_IDENTITY: full/selected handoff lacks producer-qualified authored subject',actual['type_changes'])
        assert after[0]==before[0],('WHOLE_PRIMARY_IDENTITY: rename replaced authored subject',actual['type_changes'])
