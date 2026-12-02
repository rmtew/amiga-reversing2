"""Conditional finite drive terms and exact field-mask coverage."""
import pytest

from tools.foft_frame_field_audit import CLEAR_FIELDS, cleared_field_row, drive_terms


def test_field_clear_preserves_holes_and_the_opposite_edge_nibbles():
    original=bytes(range(238,256));result=cleared_field_row(original)
    assert result[0]==original[0]&240 and result[6]==original[6]&15
    assert [result[i]for i in(7,10,13,17)]==[original[i]for i in(7,10,13,17)]
    for start,width in CLEAR_FIELDS:assert result[start:start+width]==bytes(width)
    assert original==bytes(range(238,256))
    with pytest.raises(ValueError,match='eighteen'):cleared_field_row(original[:-1])


def test_ordinary_drive_damage_changes_speed_range_but_not_grade_derived_turn_step():
    initial=drive_terms(6,5)
    assert initial=={'translation_limit_word':368,'turn_step_word':11,'course_range_word':132}
    assert drive_terms(6,5,0)==initial
    half=drive_terms(6,5,50)
    assert half=={'translation_limit_word':184,'turn_step_word':11,'course_range_word':86}
    assert drive_terms(6,5,100)=={'translation_limit_word':0,'turn_step_word':11,'course_range_word':40}


def test_final_zero_grade_fallthrough_does_not_become_a_missing_drive_sentinel():
    assert drive_terms(6,0,0)=={'translation_limit_word':128,'turn_step_word':6,'course_range_word':72}


@pytest.mark.parametrize(('slot','grade'),[(0,1),(7,1),(True,1),(1,-1),(1,65536),(1,True)])
def test_drive_terms_require_finite_word_and_physical_slot_inputs(slot,grade):
    with pytest.raises(ValueError,match='WORD domain'):drive_terms(slot,grade)


@pytest.mark.parametrize('damage',[-1,101,True])
def test_conditional_damage_model_does_not_create_a_global_damage_bound(damage):
    with pytest.raises(ValueError,match='damage range'):drive_terms(1,1,damage)


def test_explicit_word_scalar_is_durable_and_does_not_own_adjacent_bytes(tmp_path,monkeypatch):
    from tests.test_disk_set_state import data_request, editable
    from tests.test_scoped_record_arrays import metadata
    _,target,_,call=editable(tmp_path,monkeypatch,record_data=bytes.fromhex('0000a55a'))
    original=(target/'analysis/main.target_metadata.json').read_bytes()
    sibling=(target/'overlay.s').read_bytes()
    info=call('inspect',source_offset=4,end_offset=6,row_kind='data')
    call('interpret',**data_request(info,'range.data_block.layout.create',{'name': 'derivedLimit','default_unit': 'word'}))
    info=call('inspect',source_offset=4,end_offset=6,row_kind='data')
    saved=call('interpret',**data_request(info,'range.data_block.element.set',{'kind': 'scalar','width': 2}))
    assert saved['verification']['media_exact']and saved['verification']['all_placement_coverage']
    owner=metadata(target)['data_block_layouts'][-1]
    assert (owner['source_start'],owner['source_end'])==(4,6)
    assert owner['elements'][0]['kind']=='scalar'and owner['elements'][0]['width']==2
    assert 'dc.w $0000'in(target/'main.s').read_text()
    assert (target/'analysis/main.target_metadata.json').read_bytes()==original
    assert (target/'overlay.s').read_bytes()==sibling
    # Normal regeneration keeps the explicit fact rather than relying on format defaults.
    call('regenerate',expected_revision=saved['revision'])
    assert metadata(target)['data_block_layouts'][-1]['elements'][0]['width']==2
