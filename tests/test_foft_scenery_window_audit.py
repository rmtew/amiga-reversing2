"""Bounded copy and plane algebra; no guest run or live selector inference."""
import pytest

from tools.foft_scenery_window_audit import (
    bitmap_cells,
    byte_planes,
    shifted_window_copy,
)


def test_row_copy_keeps_fourth_row_and_copies_it_into_third_before_generation():
    words=list(range(16))
    assert shifted_window_copy(words,'row')==list(range(4,16))+[12,13,14,15]
    assert words==list(range(16))


def test_column_copies_keep_the_four_rows_distinct_and_leave_fill_column():
    words=list(range(16))
    assert shifted_window_copy(words,'previous_column')==[1,2,3,3,5,6,7,7,9,10,11,11,13,14,15,15]
    assert shifted_window_copy(words,'next_column')==[0,0,1,2,4,4,5,6,8,8,9,10,12,12,13,14]


def test_bitmap_displays_first_three_selector_rows_in_reverse_screen_row_order():
    cells=bitmap_cells()
    assert [c['selector_offset']for c in cells]==list(range(0,24,2))
    assert [c['destination_offset']for c in cells]==[0x19DA-320*r+c for r in range(3)for c in range(4)]
    assert max(c['selector_offset']for c in cells)<24
    covered={(c['destination_offset']+row*40+plane*8192)for c in cells for row in range(8)for plane in range(4)}
    assert len(covered)==384
    assert min(covered)==0x19DA-640
    assert max(covered)==0x19DA+3+280+3*8192


def test_long_row_splits_high_byte_into_first_plane():
    assert byte_planes(0x12345678)==[0x12,0x34,0x56,0x78]
    assert byte_planes(0)==[0]*4
    assert byte_planes(0xFFFFFFFF)==[255]*4


@pytest.mark.parametrize('value',[-1,2**32,True])
def test_plane_split_refuses_non_long_inputs(value):
    with pytest.raises(ValueError,match='LONG'):byte_planes(value)


def test_shift_refuses_incomplete_physical_window_or_unknown_direction():
    with pytest.raises(ValueError,match='four physical'):shifted_window_copy([0]*12,'row')
    with pytest.raises(ValueError,match='unknown shift'):shifted_window_copy([0]*16,'up')


def test_existing_checked_record_path_can_retain_plane_byte_views_in_long_source_rows(tmp_path,monkeypatch):
    from tests.test_disk_set_state import data_request, editable
    from tests.test_scoped_record_arrays import metadata
    payload=bytes(range(32))
    _,target,_,call=editable(tmp_path,monkeypatch,record_data=payload)
    selection=call('inspect',source_offset=4,end_offset=36,row_kind='data')
    call('interpret',**data_request(selection,'range.data_block.layout.create',{'name': 'glyphRows','default_unit': 'long'}))
    selection=call('inspect',source_offset=4,end_offset=36,row_kind='data')
    fields=[{'name': 'plane'+str(i),'type': 'UBYTE','offset': i,'size': 1}for i in range(4)]
    result=call('interpret',**data_request(selection,'range.data_block.records.declare',{'record_type': 'InterleavedPlaneByteRecord','record_size': 4,'record_stride': 4,'record_count': 8,'fields': fields,'field_presentation': True}))
    assert result['verification']['media_exact']and result['verification']['all_placement_coverage']
    shape=next(t for t in metadata(target)['custom_structs']if t['name']=='InterleavedPlaneByteRecord')
    assert [(f['offset'],f['size'])for f in shape['fields']]==[(0,1),(1,1),(2,1),(3,1)]
    assert (target/'main.s').read_text().count('; plane0')==8
