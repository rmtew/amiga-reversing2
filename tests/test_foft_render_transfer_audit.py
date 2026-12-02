"""Native CFG envelope checks keep tail flow and internal branches distinct."""
import pytest

from tools.foft_render_transfer_audit import envelope


def fixture():
    rows=[{'source_offset':pc,'mnemonic':mnemonic,'operand_facts':[{'absolute_address':0x806 if mnemonic=='jsr'else(0x802 if mnemonic=='bra'else None),'pc_relative':False}]}for pc,mnemonic in((0,'bra'),(2,'jsr'),(4,'rts'),(6,'jmp'),(8,'rts'))]
    edges=[{'source_offset': 0,'target_offset': 2,'kind': 4},{'source_offset': 2,'target_offset': 6,'kind': 3},{'source_offset': 2,'target_offset': 4,'kind': 1},{'source_offset': 6,'target_offset': 8,'kind': 4}]
    blocks=[{'start_offset': 0,'end_offset': 2,'edge_start': 0,'edge_count': 1},{'start_offset': 2,'end_offset': 4,'edge_start': 1,'edge_count': 2},{'start_offset': 4,'end_offset': 6,'edge_start': 3,'edge_count': 0},{'start_offset': 6,'end_offset': 8,'edge_start': 3,'edge_count': 1},{'start_offset': 8,'end_offset': 10,'edge_start': 4,'edge_count': 0}]
    return rows,{'blocks': blocks,'edges': edges}


def test_jump_flow_is_followed_without_making_unconditional_branch_a_function():
    rows,a=fixture();r=envelope(rows,a,[0],{2,6,8})
    assert r['accepted_graph_instructions']==5
    assert r['anonymous_called_or_jmp_targets']==[{'runtime':0x806,'callers':[0x802]},{'runtime':0x808,'callers':[0x806]}]
    assert r['register_or_index_carried_transfer_sites']==[{'runtime':0x806,'mnemonic':'jmp','native_accepted_targets':[0x808],'current_runtime_target_closure':False}]
    assert not r['function_ownership_path_feasibility_or_runtime_completeness_proved']


def test_missing_transfer_destination_remains_explicit():
    rows,a=fixture();a['edges'][-1]['target_offset']=0xFFFFFFFF
    r=envelope(rows,a,[0],set())
    assert r['accepted_graph_instructions']==4
    assert r['unresolved_native_transfers']==[{'runtime':0x806,'mnemonic':'jmp','native_target_offset':0xFFFFFFFF}]


def test_later_lower_entry_into_same_block_does_not_lose_prefix():
    rows,a=fixture();rows[0]['mnemonic']='move';a['blocks'][0].update(end_offset=4,edge_start=1,edge_count=2);a['blocks'].pop(1)
    r=envelope(rows,a,[2,0],set())
    assert r['accepted_graph_instructions']==5


def test_accepted_row_outside_native_blocks_is_not_silently_dropped():
    rows,a=fixture();rows.append({'source_offset': 100,'mnemonic': 'rts','operand_facts': []})
    with pytest.raises(ValueError,match='no native block'):envelope(rows,a,[0],set())
