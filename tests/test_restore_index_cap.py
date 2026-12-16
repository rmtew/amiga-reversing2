"""User-authorized v27 hard cap; v26 equality stays separately diagnostic."""
import json
import pytest
from tests.restore_workflow.index_budget import BUDGET,violations
from tests.test_ordinary_keyed_frontier import ordinary_frontier_sample


def unrelated_payloads(details):
    # This fixture's actual dependency-closed Pair reader is [6,12). Another
    # routine at 12 is deliberately independent; index proofs may mention it,
    # but consuming its hot instruction/body is not allowed.
    return [s['owned_source_site'] for s in details.get('__wire_shapes__',{}).values()
        if 'owned_source_site' in s and not (s['owned_source_site'][0]==0 and 6<=s['owned_source_site'][1]<12)]


@pytest.mark.parametrize('disk,axis',[(False,'code'),(True,'code'),(True,'owners'),(False,'history')])
def test_normal_edit_current_views_obey_index_cap_and_payload_locality(tmp_path,disk,axis,record_property):
    samples=[];failures=[]
    for count in (0,64):
        folder=tmp_path/str(count);folder.mkdir();details={}
        sample=ordinary_frontier_sample(folder,disk,axis,count,details=details)
        errors=violations(details);foreign=unrelated_payloads(details)
        samples.append({'sample':sample,'violations':errors,'unrelated_payloads':foreign,
            'budget_phases':{phase:{k:v for k,v in row.items() if k.startswith('budget_') or k in ('index_node_lookups','filesystem_file_syncs','filesystem_directory_syncs')}
                for phase,row in details.items() if not phase.startswith('__')}})
        failures.extend(errors+[f'unrelated payload {s}' for s in foreign])
        if any(sample['ordinary_entry_counts'].values()):failures.append('full build/discovery/history entry: '+str(sample['ordinary_entry_counts']))
        ordinary=sample['reconciliation']['ordinary_work']
        assert ordinary['decoded_instruction_visits']==2 and ordinary['dependency_nodes_visited']==4
        assert ordinary['whole_owner_document_materialized'] is False
    record_property('bounded_index_v27',json.dumps({'contract':BUDGET.__dict__,'samples':samples},sort_keys=True))
    assert not failures,failures


def test_cap_is_not_an_automatic_pass():
    phase={'budget_index_hash_bytes':1,'budget_index_parse_bytes':1,'budget_index_written_bytes':1,
        'budget_point_routes':1,'index_node_lookups':1}
    work={'__coverage__':{'bounded_index_budget':True},'sample':phase}
    assert violations(work)==[]
    for key,value in [('budget_index_hash_bytes',BUDGET.hash_bytes+1),('index_node_lookups',BUDGET.nodes+1),
                      ('filesystem_file_syncs',BUDGET.file_barriers+1),('budget_index_written_bytes_under_lock',1),('budget_index_parse_bytes',BUDGET.parse_bytes+1),('budget_max_route_pages',BUDGET.branch_pages+1),('budget_max_route_key_bytes',BUDGET.key_bytes+1),('filesystem_directory_syncs',BUDGET.mutation_paths+4),('budget_index_hash_bytes_under_lock',BUDGET.write_bytes+1)]:
        changed={**work,'sample':{**phase,key:value}}
        assert violations(changed),key
    assert violations({'sample':phase})


def test_real_unrelated_payload_read_breaks_locality(tmp_path):
    details={}
    ordinary_frontier_sample(tmp_path,False,'code',0,details=details,inject_payload=True)
    assert any(s[1]==12 for s in unrelated_payloads(details)),'negative did not consume an unrelated native source cell'


def test_real_excess_index_work_fails_even_without_unrelated_payload(tmp_path):
    details={}
    ordinary_frontier_sample(tmp_path,False,'code',0,details=details,inject_index=True)
    failures=violations(details)
    assert any('budget_point_routes' in f or 'index_node_lookups' in f for f in failures),failures
    assert unrelated_payloads(details)==[],'pressure control accidentally relied on a payload violation'
