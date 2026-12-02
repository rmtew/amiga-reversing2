"""Read-only scalar ranges cover all multirow counts without altering guest state."""
from types import SimpleNamespace

import pytest

from amiga_reversing.tools.copperline_runtime import (
    capture_scenario_state,
    validate_memory_goal,
)
from amiga_reversing.tools.copperline_session import validate_capture


def capture(data, size=2, bounds=None):
    calls = []
    client = SimpleNamespace(registers=dict,
        read_memory=lambda address, length: calls.append((address, length)) or data)
    read = {'address': 0x2000, 'size': size,
            'expect_unsigned_range': [2, 15] if bounds is None else bounds}
    validate_capture({'memory_reads': [read]})
    result = capture_scenario_state(client, {'memory_reads': [read]})
    assert calls == [(0x2000, size)]
    return result['memory_reads'][0]['expectation']


@pytest.mark.parametrize('value', range(18))
def test_every_count_in_range_is_included_not_just_one_mask_pattern(value):
    result = capture(value.to_bytes(2, 'big'))
    assert result['matched'] == (2 <= value <= 15)
    assert result['actual_unsigned'] == value


@pytest.mark.parametrize(('data', 'size', 'value'), [
    (b'\x00', 1, 0), (b'\x80', 1, 128), (b'\x80\x00', 2, 32768),
    (b'\xff\xff\xff\xff', 4, 4294967295)])
def test_scalar_decode_is_unsigned_big_endian_with_inclusive_bounds(data, size, value):
    assert capture(data, size, [value, value])['matched']


def test_wrong_endianness_and_missing_bytes_cannot_satisfy_goal():
    assert not capture(b'\x04\x00')['matched']
    result = capture(b'\x04')
    assert result['actual_unsigned'] is None and result['matched'] is False


@pytest.mark.parametrize('change', [
    {'expect_unsigned_range': None}, {'expect_unsigned_range': []},
    {'expect_unsigned_range': [2]}, {'expect_unsigned_range': [4, 2]},
    {'expect_unsigned_range': [-1, 2]}, {'expect_unsigned_range': [0, 65536]},
    {'expect_unsigned_range': [False, 2]}, {'expect_unsigned_range': [0, 2.0]},
    {'expect_unsigned_range': [0, '2']}, {'size': True}, {'size': 0},
    {'size': 3}, {'size': 8}, {'size': 64},
    {'expect_hex': '0002'}, {'expect_mask_hex': 'ffff'}])
def test_invalid_or_mixed_ranges_fail_normal_capture_validation(change):
    read = {'address': 0x2000, 'size': 2, 'expect_unsigned_range': [2, 15], **change}
    with pytest.raises(ValueError, match='Unsigned range|Capture memory size'):
        validate_capture({'memory_reads': [read]})


def test_range_goal_keeps_the_absolute_address_and_capture_bounds_contract():
    validate_memory_goal({'address': 0x2000, 'size': 2, 'expect_unsigned_range': [2, 15]})
    for goal in [
        {'base_register': 'a0', 'size': 2, 'expect_unsigned_range': [2, 15]},
        {'address': 0xFFFFFF, 'size': 2, 'expect_unsigned_range': [2, 15]},
        {'address': 0x2000, 'size': 2}]:
        with pytest.raises(ValueError, match='Memory goal|24-bit'):
            validate_memory_goal(goal)
