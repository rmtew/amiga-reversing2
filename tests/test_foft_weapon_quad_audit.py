"""The record recipe uses declared table bytes, not candidate-pointer scanning."""
import copy
import struct

import pytest

from tools.foft_weapon_quad_audit import copy_quad, initial_quad_targets


def table_bytes():
    data=bytearray(0x2E61C-0x800)
    for i in range(8):struct.pack_into('>2I',data,0x2E4DC-0x800+8*i,0x2E51C+16*i,0x2E59C+16*i)
    return data


def test_both_columns_cover_distinct_contiguous_records_without_scanning_neighbors():
    data=table_bytes();receipt=initial_quad_targets(data)
    assert receipt['record_count']==16 and receipt['record_size']==16
    assert receipt['initial_pointer_pairs'][0]==[0x2E51C,0x2E59C]
    assert receipt['initial_pointer_pairs'][-1]==[0x2E58C,0x2E60C]
    struct.pack_into('>I',data,0x2E4D8-0x800,0x2E51C)
    assert initial_quad_targets(data)==receipt
    assert not receipt['current_pointer_constness_or_frame_bound']


@pytest.mark.parametrize(('offset', 'value'),[(0,0),(4,0x2E61C),(8,0x2E51C),(12,0x2E59D)])
def test_table_relation_rejects_null_outside_duplicate_and_interior_changes(offset,value):
    data=table_bytes();struct.pack_into('>I',data,0x2E4DC-0x800+offset,value)
    with pytest.raises(ValueError,match='two-column'):initial_quad_targets(data)


def test_table_requires_complete_source_span():
    with pytest.raises(ValueError,match='span missing'):initial_quad_targets(table_bytes()[:-1])


def copy_rows(post):
    result={}
    for i in range(4):
        src={'access': 'memory_read','width_bytes': 4,'base_register': 'A0','ea_update': 1,'displacement': 0,'indexed': False}
        dst={'access': 'memory_write','width_bytes': 4,'base_register': 'A6','ea_update': int(post),'displacement': 0 if post else 4*i,'indexed': False}
        result[i]={'mnemonic': 'move','operand_facts': [src,dst]}
    return result


@pytest.mark.parametrize('post',[False,True])
def test_copy_accepts_the_two_proved_four_long_shapes(post):
    rows=copy_rows(post);copy_quad(rows,list(range(4)),post)
    for operand,field,value in [(0,'width_bytes',2),(0,'ea_update',0),(1,'base_register','A5'),(1,'displacement',2),(1,'indexed',True)]:
        changed=copy.deepcopy(rows);changed[2]['operand_facts'][operand][field]=value
        with pytest.raises(ValueError,match='quad (source|destination)'):copy_quad(changed,list(range(4)),post)
