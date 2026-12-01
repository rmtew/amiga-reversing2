"""Finite arithmetic and synthetic source-contract regressions; no guest execution."""
from copy import deepcopy

import pytest

from tools.foft_approach_control_audit import (
    helper,
    relative_component,
    seek_component,
    tolerance,
)
from tools.foft_trig_view_audit import signed_word


def test_tolerance_exhaustive_word_domain_including_negation_overflow():
    for value in range(65536):
        reduced = -signed_word(value) if signed_word(value) < 0 else value
        reduced = signed_word(reduced & 65535)
        assert tolerance(value) == max(25, reduced // 64)
    assert tolerance(0x8000) == 25
    assert tolerance(0x7fff) == 511


def test_status_write_width_and_conditional_increment_for_every_component():
    for value in range(65536):
        result = seek_component(value, 0, 0x12345678)
        magnitude = signed_word((-value if signed_word(value) < 0 else value) & 65535)
        assert result['success'] == (magnitude <= 25)
        assert result['d0'] == (0x12340000 if result['success'] else 0x123456ff)
        assert result['increment'] == (0 if result['success'] else (-1 if signed_word(value) < 0 else 1))
    assert seek_component(0x8000, 0, 0xffffffff)['success']


def test_relative_components_are_word_values_not_unbounded_distance():
    for origin in (0, 1, 0x7fff, 0x8000, 0xffff):
        for local in (0, 0x8000, 0xffff):
            result = relative_component(origin, 2, local, 0xffff)
            assert result == (((origin - 2) << 14) + local - 65535) % 65536
    assert relative_component(4, 0, 0, 0) == 0


@pytest.mark.parametrize('value', [-1, 65536, True])
def test_word_contracts_reject_out_of_domain_assertions(value):
    with pytest.raises(ValueError, match='WORD'): tolerance(value)
    with pytest.raises(ValueError, match='WORD'): relative_component(0, 0, value, 0)


def helper_rows():
    operations = ['st', 'move', 'tst', 'bpl', 'neg', 'asr', 'cmp', 'bgt', 'moveq', 'move', 'tst', 'bpl', 'neg', 'neg', 'cmp', 'ble', 'rts', 'clr', 'clr', 'rts']
    rows = []
    def reg(name, width=2): return {'memory': False, 'direct_register': name, 'width_bytes': width}
    def imm(value): return {'immediate_value': value, 'memory': False, 'direct_register': None, 'width_bytes': 2}
    def address(): return {'absolute_address': 0xC20A, 'memory': True, 'direct_register': None, 'width_bytes': 2}
    operands = {0:[reg('D0',1)], 1:[imm(1),address()], 2:[reg('D6')], 4:[reg('D6')], 5:[imm(6),reg('D6')], 6:[imm(25),reg('D6')], 8:[imm(25),reg('D6')], 9:[{'memory':True,'direct_register':None,'width_bytes':2},reg('D1')], 10:[reg('D1')], 12:[reg('D1')], 13:[address()], 14:[reg('D6'),reg('D1')], 17:[reg('D0')], 18:[address()]}
    cursor = 0xD662
    for index, operation in enumerate(operations):
        size = 2 if index < 19 else 18
        ps = operands.get(index, [])
        rows.append({'source_offset':cursor-0x800,'size':size,'provenance':'accepted_instruction','mnemonic':operation,'operand_facts':ps,'address_evidence':[{'operand_index':i,'has_address':True,'address':p['absolute_address']} for i,p in enumerate(ps) if 'absolute_address' in p]})
        cursor += size
    return rows


def test_helper_requires_status_widths_and_preserves_original_negate_order():
    assert helper(helper_rows(), 0xD662, 0xC20A)['instructions'] == 20


@pytest.mark.parametrize('change', ['wide_status', 'wide_success', 'wrong_increment', 'minimum', 'negate_order', 'truncated', 'unaccepted'])
def test_helper_rejects_changed_widths_roots_or_instruction_contract(change):
    rows = deepcopy(helper_rows())
    if change == 'wide_status': rows[0]['operand_facts'][0]['width_bytes'] = 2
    if change == 'wide_success': rows[17]['operand_facts'][0]['width_bytes'] = 4
    if change == 'wrong_increment': rows[1]['address_evidence'][0]['address'] += 2
    if change == 'minimum': rows[6]['operand_facts'][0]['immediate_value'] = 26
    if change == 'negate_order': rows[12]['operand_facts'], rows[13]['operand_facts'] = rows[13]['operand_facts'], rows[12]['operand_facts']
    if change == 'truncated': rows.pop()
    if change == 'unaccepted': rows[0]['provenance'] = 'candidate'
    with pytest.raises(ValueError, match='operand|minimum|extent|contiguous'): helper(rows, 0xD662, 0xC20A)
