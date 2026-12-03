"""A frame-bounded next phase may already be paused at an observer successor."""
import pytest

from amiga_reversing.tools import copperline_runtime as runtime
from tests.test_copperline_runtime import Client, payload


class ResumeSkipsCurrent(Client):
    def run_until(self, params, timeout):
        self.calls.append(('run', params))
        self.regs['pc'] = 0x2000
        return {'reason': 'breakpoint', 'pc': 0x2000, 'frame': 4}


def test_actual_access_successor_is_observed_without_resuming_past_it():
    client = ResumeSkipsCurrent()
    stop = {'reason': 'mmio', 'pc': 0x1000, 'frame': 3, 'cck': 100, 'retired_instructions': 20}
    r = runtime.wait_for_pc(client, 0x1000, 1, frame_limit=8, current_stop=stop)
    assert r['status'] == 'hit' and r['termination'] == 'paused_at_target'
    assert r['stop_reason'] == 'already-paused-at-target' and r['stop_event'] == stop
    assert not any(c[0] == 'run' for c in client.calls)
    assert client.calls[-1] == ('remove', 1)


@pytest.mark.parametrize('change', ['event_pc', 'register_pc', 'no_frame', 'no_event'])
def test_missing_or_different_endpoint_still_requires_normal_bounded_execution(change):
    client = ResumeSkipsCurrent()
    stop = {'reason': 'mmio', 'pc': 0x1000, 'frame': 3}
    if change == 'event_pc': stop['pc'] = 0x1002
    elif change == 'register_pc': client.regs['pc'] = 0x1002
    elif change == 'no_frame': stop.pop('frame')
    else: stop = None
    r = runtime.wait_for_pc(client, 0x1000, 1, frame_limit=8, current_stop=stop)
    assert r['status'] == 'not_hit' and ('run', {'frame': 8}) in client.calls


def test_already_expired_frame_budget_does_not_turn_a_paused_pc_into_a_hit():
    client = ResumeSkipsCurrent()
    r = runtime.wait_for_pc(client, 0x1000, 1, frame_limit=3,
        current_stop={'reason': 'mmio', 'pc': 0x1000, 'frame': 3})
    assert r['status'] == 'not_hit' and r['termination'] == 'frame_budget_exhausted'
    assert not any(c[0] == 'run' for c in client.calls)


def test_phase_requalifies_payload_even_when_no_execution_is_needed(tmp_path, monkeypatch):
    client = ResumeSkipsCurrent()
    calls = []
    def identify(*a, **kw):
        calls.append(True)
        return {'status': 'not_matched'}
    monkeypatch.setattr(runtime, 'payload_at_pc', identify)
    phase = {'name': 'successor', 'stable_key': 's0:00000000:instruction', 'source_offset': 0,
        'breakpoint_address': 0x1000, 'wait_seconds': 1, 'max_frames': 8}
    r = runtime._run_scenario_phase(client, phase, payload(tmp_path), {}, None,
        start_event={'reason': 'mmio', 'pc': 0x1000, 'frame': 3})
    assert r['status'] == 'not_hit' and r['termination'] == 'payload_identity_mismatch'
    assert calls and not any(c[0] == 'run' for c in client.calls)
