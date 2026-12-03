"""Receiver-relative goals reuse capture validation and unchanged visit/frame limits."""
import pytest

from amiga_reversing.tools import copperline_runtime as runtime
from tests.test_copperline_runtime import Client, payload


@pytest.mark.parametrize(('visits', 'expected'), [(8, 'hit'), (2, 'not_hit')])
def test_goal_follows_current_receiver_each_visit_without_guest_writes(tmp_path, monkeypatch, visits, expected):
    class ReceiverClient(Client):
        visits = 0
        def request(self, method, params=None, **kwargs):
            if method == 'step':
                self.regs['pc'] = 0x1002
                return {'reason': 'step'}
            return super().request(method, params)
        def run_until(self, params, timeout):
            self.visits += 1
            self.regs.update(pc=0x1000, a3=0x6000 if self.visits % 2 else 0x6100)
            self.memory[self.regs['a3']+6:self.regs['a3']+8] = (1 if self.visits == 3 else 2).to_bytes(2, 'big')
            return {'reason': 'breakpoint', 'frame': self.visits}
    client = ReceiverClient()
    monkeypatch.setattr(runtime, 'payload_at_pc', lambda *a, **kw:
        {'status': 'pc_matched', 'payload_offset': '0x0', 'runtime_base': '0x1000'})
    phase = {'name': 'receiver', 'stable_key': 's0:00000000:instruction', 'source_offset': 0,
        'breakpoint_address': 0x1000, 'wait_seconds': 1, 'occurrences': visits, 'max_frames': 12,
        'until_memory': {'base_register': 'a3', 'offset': 6, 'size': 2, 'expect_hex': '0001'}}
    result = runtime._run_scenario_phase(client, phase, payload(tmp_path), {}, None, start_event={'frame': 0})
    assert result['status'] == expected
    assert result['occurrences_observed'] == min(visits, 3)
    read = result['goal_capture']['memory_reads'][0]
    assert int(read['address'], 0) == (0x6006 if expected == 'hit' else 0x6106)
    assert read['expectation']['matched'] == (expected == 'hit')
    assert not any(call[0] == 'mem.write' for call in client.calls)


@pytest.mark.parametrize('goal', [
    {'base_register': 'd0', 'size': 2, 'expect_hex': '0001'},
    {'base_register': 'a3', 'address': 0x6000, 'size': 2, 'expect_hex': '0001'},
    {'base_register': 'a3', 'offset': True, 'size': 2, 'expect_hex': '0001'},
    {'base_register': 'a3', 'size': 65, 'expect_hex': '00'*65},
    {'base_register': 'a3', 'size': 2},
    {'base_register': 'a3', 'size': 2, 'expect_hex': '01'},
    {'region_id': 'unresolved', 'size': 2, 'expect_hex': '0001'},
    {'base_register': 'a3', 'size': 2, 'expect_unsigned_range': [2, 1]},
])
def test_register_goal_rejects_unsupported_or_ambiguous_capture_shapes(goal):
    with pytest.raises(ValueError, match="capture|Capture|range|Memory"):
        runtime.validate_memory_goal(goal)


def test_receiver_goal_still_checks_actual_24_bit_address_before_reading():
    client = Client()
    client.regs['a3'] = 0xFFFFFF
    goal = {'base_register': 'a3', 'size': 2, 'expect_hex': '0001'}
    runtime.validate_memory_goal(goal)
    with pytest.raises(ValueError, match='24-bit'):
        runtime.capture_scenario_state(client, {'memory_reads': [goal]})
