"""Original finite arithmetic and bounded CPU raster contracts, without guest runs."""
import pytest

from tools.foft_hud_glyph_audit import (
    checked_writes,
    conditional_nonstack_stores,
    decimal_words,
    indicator_selection,
    masked_destination_offsets,
    split_masked_word,
)


def test_shifted_mask_and_pixels_match_one_thirty_two_bit_masked_footprint():
    for value in range(65536):
        for shift in range(1,16):
            mask0,mask1,pixel0,pixel1=split_masked_word(value,value^0xA55A,shift)
            expected_mask=(((value<<16)|65535)>>shift)|(((1<<shift)-1)<<(32-shift))
            expected_pixels=((value^0xA55A)<<16)>>shift
            assert (mask0<<16)|mask1==expected_mask
            assert (pixel0<<16)|pixel1==expected_pixels


def test_aligned_and_shifted_footprints_keep_plane_and_row_steps():
    aligned=masked_destination_offsets(32,0)
    shifted=masked_destination_offsets(37,0)
    assert len(aligned)==len(shifted)==64
    assert aligned[:4]==[(4,2),(8196,2),(16388,2),(24580,2)]
    assert shifted[:4]==[(4,4),(8196,4),(16388,4),(24580,4)]
    assert aligned[-1]==(24580+15*40,2)
    assert masked_destination_offsets(37,65533)[0]==(-116,4)
    assert masked_destination_offsets(65535,0)[0]==(-2,4)


def test_formatter_matches_all_nonnegative_signed_words_and_retains_five_digits():
    for value in range(32768):
        assert decimal_words(value)==[int(c)for c in f'{value:05d}']
    assert decimal_words(1000)[2:]==[0,0,0]


def test_other_word_patterns_do_not_imply_a_font_or_digit_index_bound():
    assert decimal_words(0x8000)==[3,2,7,6,8]
    assert decimal_words(65535)==[0,0,0,0,65535]


@pytest.mark.parametrize('value',[-1,65536,True])
def test_helpers_require_actual_word_domains(value):
    with pytest.raises(ValueError,match='WORD'):decimal_words(value)
    with pytest.raises(ValueError,match='WORD'):masked_destination_offsets(value,0)
    with pytest.raises(ValueError,match='WORD'):split_masked_word(value,0,1)


@pytest.mark.parametrize('shift',[0,16,True])
def test_shifted_branch_does_not_accept_aligned_or_outside_count(shift):
    with pytest.raises(ValueError,match='1..15'):split_masked_word(0,0,shift)


def test_mode_tests_use_high_byte_bits_and_preserve_branch_priority():
    assert indicator_selection(8,0,0,0,0x99)['phase']==0x99
    assert indicator_selection(0x0800,0,0,0,0x99)['phase']==0x9B
    assert indicator_selection(0x0C00,0,0,0,0x99)['glyphs']==[0x95]
    assert indicator_selection(0x1C00,0,0,0,0x99)['glyphs']==[0x97]


def test_shared_phase_can_flip_twice_and_escape_comparison_is_not_updated():
    first=indicator_selection(0x0800,0,4,65535,0x99)
    assert first=={'glyphs':[0x9B,0x99],'phase':0x99,'mode_snapshot':0x0800,'escape_comparison':65535}
    second=indicator_selection(0x0800,first['mode_snapshot'],4,first['escape_comparison'],first['phase'])
    assert second['glyphs']==[0x9B]and second['phase']==0x9B


def test_conditional_store_domains_exclude_only_the_declared_source_views():
    for bank in(0,0x8000):
        for status_type in range(8):
            spans=conditional_nonstack_stores(bank,status_type)
            assert len(spans)==589
            assert min(s[0]for s in spans)<0x70000+bank
    with pytest.raises(ValueError,match='bank premise'):conditional_nonstack_stores(1,0)
    with pytest.raises(ValueError,match='status-row premise'):conditional_nonstack_stores(0,8)


def write_rows():
    return [{'source_offset':0,'mnemonic':'or','operand_facts':[{},{'memory':True,'access':'memory_write','width_bytes':2,'base_register':'A0','displacement':0,'displacement_known':True,'index_register':None,'indexed':False,'absolute_address':None,'ea_update':0,'bulk_transfer':False}]}]


def test_checked_store_inventory_rejects_widened_or_unexpected_writes():
    expected={0x800:(2,'A0',0,None)}
    checked_writes(write_rows(),expected)
    for field,value in [('width_bytes',4),('base_register','A1'),('displacement',2),('ea_update',1),('bulk_transfer',True)]:
        rows=write_rows();rows[0]['operand_facts'][1][field]=value
        with pytest.raises(ValueError,match='write shape'):checked_writes(rows,expected)
    with pytest.raises(ValueError,match='unexpected'):checked_writes(write_rows(),{})
    with pytest.raises(ValueError,match='writer set'):checked_writes([],expected)
