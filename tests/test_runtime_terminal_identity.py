"""Final qualification uses current bytes inside the same native code scope."""
from types import SimpleNamespace

import pytest

from amiga_reversing.tools.copperline_runtime import payload_at_pc
from amiga_reversing.tools.runtime_identity import (
    canonical_code_identity_view,
    terminal_identity_view,
)
from tests.test_runtime_identity import setup


def case():
    row, view, _, artifact = setup()
    phase = {'name': 'done', 'stable_key': 's0:0000001C:instruction',
             'breakpoint_address': 0x81C, 'source_offset': 28, 'runtime_view': view,
             'identity_view': canonical_code_identity_view(artifact, row, view)}
    stop = {'name': 'done', 'stable_key': phase['stable_key'], 'status': 'hit', 'pc': '0x81c'}
    return {'phases': [phase]}, {'phases': [stop]}, view


def test_terminal_anchor_rechecks_code_without_reading_following_mutable_data(tmp_path):
    scenario, result, view = case()
    raw = bytes(range(64)); path = tmp_path/'main.bin'; path.write_bytes(raw)
    live = raw[:32]+b'X'*32
    reads = []
    client = SimpleNamespace(read_memory=lambda a, n: reads.append((a, n)) or live[a-0x800:a-0x800+n])
    assert payload_at_pc(client, path, 0x81C, runtime_view=view)['status'] != 'pc_matched'
    reads.clear()
    chosen = terminal_identity_view(scenario, result, 0x81C, view)
    assert chosen['source_end'] == 32
    detected = payload_at_pc(client, path, 0x81C, runtime_view=chosen)
    assert detected['status'] == 'pc_matched' and detected['sample_size'] >= 16
    assert int(detected['payload_offset'], 0) == 28
    assert reads and all(a+n <= 0x820 for a, n in reads)
    client.read_memory = lambda a, n: b'X'*n
    assert payload_at_pc(client, path, 0x81C, runtime_view=chosen)['status'] != 'pc_matched'


@pytest.mark.parametrize('change', ['partial', 'failed', 'different_pc', 'different_name',
                                   'different_key', 'watch', 'profile', 'no_native_window'])
def test_terminal_context_is_not_borrowed_for_other_stops(change):
    scenario, result, view = case(); phase = scenario['phases'][0]; stop = result['phases'][0]
    if change == 'partial': result['phases'] = []
    elif change == 'failed': stop['status'] = 'not_hit'
    elif change == 'different_pc': stop['pc'] = '0x818'
    elif change == 'different_name': stop['name'] = 'other'
    elif change == 'different_key': stop['stable_key'] = 's0:00000018:instruction'
    elif change == 'watch': phase['memory_access_watch'] = {}
    elif change == 'profile': phase['chip_bus_trace'] = {}
    elif change == 'no_native_window': del phase['identity_view']
    assert terminal_identity_view(scenario, result, 0x81C, view) is view


def test_terminal_context_cannot_cross_the_authenticated_member_view():
    scenario, result, view = case(); narrower = {**view, 'source_start': 16, 'base_addr': 0x810}
    with pytest.raises(ValueError, match='authenticated member'):
        terminal_identity_view(scenario, result, 0x81C, narrower)
