"""Reuse the existing exact direct-vector producer proof independently of IRQ effects."""
import copy

import pytest

from tools.foft_interrupt_frame_audit import direct_vector_installations


def vector_rows():
    result=[]
    for pc,address,target in[(0x1079A,0x6C,0x10880),(0x107A2,0x68,0x10AE4),(0x4F580,0x70,0x4F458),(0x58B30,0x70,0x584DE)]:
        source={'immediate_value':target}if pc!=0x58B30 else{'direct_register':'A0','memory':False,'width_bytes':4}
        receiver={'absolute_address':address,'access':'memory_write','width_bytes':4,'indexed':False,'base_register':None,'bulk_transfer':False}
        result.append({'source_offset': pc-0x800,'mnemonic': 'move','size': 4,'provenance': 'accepted_instruction','operand_facts': [source,receiver]})
    result.insert(-1,{'source_offset': 0x58B2C-0x800,'mnemonic': 'lea','size': 4,'provenance': 'accepted_instruction','operand_facts': [{'pc_relative': True,'displacement_known': True,'displacement': 0x584DE-0x58B2E},{'direct_register': 'A0','memory': False,'width_bytes': 4}]})
    return result


def test_four_original_direct_producers_keep_distinct_audio_replacements():
    result=direct_vector_installations(vector_rows())
    assert [(r['vector'],r['target'])for r in result]==[(0x6C,0x10880),(0x68,0x10AE4),(0x70,0x4F458),(0x70,0x584DE)]


@pytest.mark.parametrize(('change','value'),[('width_bytes',2),('indexed',True),('base_register','A1'),('bulk_transfer',True)])
def test_vector_receiver_contract_is_not_widened(change,value):
    rows=vector_rows();rows[0]['operand_facts'][1][change]=value
    with pytest.raises(ValueError,match='vector writer'):direct_vector_installations(rows)


def test_source_value_pc_producer_and_non_move_cannot_be_reused_as_installation():
    original=vector_rows()
    rows=copy.deepcopy(original);rows[0]['operand_facts'][0]['immediate_value']+=2
    with pytest.raises(ValueError,match='vector value'):direct_vector_installations(rows)
    rows=copy.deepcopy(original);rows[-2]['operand_facts'][0]['displacement']+=2
    with pytest.raises(ValueError,match='bank vector'):direct_vector_installations(rows)
    rows=copy.deepcopy(original);rows[0]['mnemonic']='add'
    with pytest.raises(ValueError,match='not MOVE'):direct_vector_installations(rows)
    with pytest.raises(ValueError,match='missing'):direct_vector_installations(original[1:])
