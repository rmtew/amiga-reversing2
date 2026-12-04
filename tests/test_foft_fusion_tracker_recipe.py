"""One admitted launch prefix, one tracker question, and no repeated draw probe."""
import hashlib
import json
from pathlib import Path

from amiga_reversing.tools.copperline_runtime import (
    validate_memory_access_watch, validate_memory_goal, validate_phase_frame_budget,
    validate_phase_occurrences)
from amiga_reversing.tools.copperline_session import validate_capture

ROOT = Path(__file__).resolve().parents[1]


def compose():
    f = json.loads((ROOT / 'runtime/scenarios/fragments/foft-fusion-tracker.json').read_text())
    raw = (ROOT / f['base_recipe']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == f['base_recipe_sha256']
    s = json.loads(raw)
    names = [p['name'] for p in s['phases']]
    s['phases'] = s['phases'][:names.index(f['retain_through_phase']) + 1]
    retained = {p['name'] for p in s['phases']}
    assert f['input_policy'] == 'retain_only_events_whose_both_endpoints_survive'
    s['input_events'] = [e for e in s['input_events']
                         if e['after_phase'] in retained and e['release_after_phase'] in retained]
    s['phases'] += f['phases']
    s.update(identifier=f['scenario_identifier'], description=f['description'])
    return s


def test_complete_tracker_declaration_preflight():
    s = compose()
    assert s['checkpoint_experiment'] == 'foft-credit-4040'
    names = [p['name'] for p in s['phases']]
    assert len(names) == len(set(names)) == 83
    assert not any(n.startswith('fusion_actual_') or n == 'fusion_selected_view' for n in names)
    for e in s['input_events']:
        assert names.index(e['after_phase']) < names.index(e['release_after_phase'])
        assert e['control'] != 'port1 down'
    for p in s['phases']:
        if 'capture' in p: validate_capture(p['capture'])
        validate_phase_occurrences(p)
        if 'max_frames' in p: validate_phase_frame_budget(p['max_frames'])
        if 'until_memory' in p: validate_memory_goal(p['until_memory'])
        if 'memory_access_watch' in p: validate_memory_access_watch(p['memory_access_watch'])
    p = s['phases'][-2]
    assert p['breakpoint_stable_key'] == 's0:0002DF72:instruction'
    assert p['memory_access_watch'] == {
        'address': 0x2de5c, 'length': 2, 'access': 'write',
        'engine': 'cpu', 'frames': 600, 'wait_seconds': 120}
    # Both pre/post-watch reads stay factual for changing tracker/timer/count.
    assert all('expect_hex' not in r and 'expect_unsigned_range' not in r
               for r in p['capture']['memory_reads'])
    assert s['phases'][-1]['breakpoint_stable_key'] == 's0:0002D7E2:instruction'
