"""Natural counter barriers precede two precise writes; no timer injection."""
import hashlib
import json
from pathlib import Path

from amiga_reversing.tools.copperline_runtime import (
    validate_memory_access_watch, validate_memory_goal, validate_phase_occurrences,
    validate_phase_frame_budget)
from amiga_reversing.tools.copperline_session import validate_capture

ROOT = Path(__file__).resolve().parents[1]


def compose():
    f = json.loads((ROOT / 'runtime/scenarios/fragments/foft-fusion-expiry.json').read_text())
    raw = (ROOT / f['base_recipe']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == f['base_recipe_sha256']
    s = json.loads(raw)
    names = [p['name'] for p in s['phases']]
    s['phases'] = s['phases'][:names.index(f['retain_through_phase']) + 1]
    retained = {p['name'] for p in s['phases']}
    s['input_events'] = [e for e in s['input_events']
                         if e['after_phase'] in retained and e['release_after_phase'] in retained]
    s['phases'] += f['phases']
    s.update(identifier=f['scenario_identifier'], description=f['description'])
    return s


def test_natural_expiry_declaration_and_capacity():
    s = compose()
    assert s['checkpoint_experiment'] == 'foft-credit-4040'
    assert len(s['phases']) == 93
    milestones = [p for p in s['phases'] if p['name'].startswith('fusion_lifetime_goal_')]
    assert [p['until_memory']['expect_unsigned_range'][1] for p in milestones] == [170,140,110,80,50,20,0]
    for p in milestones:
        assert p['breakpoint_stable_key'] == 's0:0002DF30:instruction'
        assert (p['max_frames'],p['occurrences'],p['wait_seconds'],p['capture_first']) == (3600,64,120,True)
        assert not any(r.get('address') == 0x2de5a and 'expect_hex' in r for r in p['capture']['memory_reads'])
    zero = milestones[-1]
    assert zero['memory_access_watch']['address'] == 0x2de5a
    marker = next(p for p in s['phases'] if p['name'] == 'fusion_expiry_row_marker')
    assert marker['breakpoint_stable_key'] == 's0:0002DF4C:instruction'
    assert marker['memory_access_watch']['address'] == {'base_register':'a0','offset':12}
    assert all('expect_hex' not in r for r in marker['capture']['memory_reads'])
    assert s['phases'][-1]['breakpoint_stable_key'] == 's0:0002D7E2:instruction'
    for p in s['phases']:
        if 'capture' in p: validate_capture(p['capture'])
        validate_phase_occurrences(p)
        if 'max_frames' in p: validate_phase_frame_budget(p['max_frames'])
        if 'until_memory' in p: validate_memory_goal(p['until_memory'])
        if 'memory_access_watch' in p: validate_memory_access_watch(p['memory_access_watch'])
    assert not any(p.get('chip_bus_trace') or p.get('enter_function') for p in s['phases'])
    names = [p['name'] for p in s['phases']]
    for e in s['input_events']:
        assert names.index(e['after_phase']) < names.index(e['release_after_phase'])
        assert e['control'] != 'port1 down'
    assert 'fusion_first_scan_and_removal_watch' not in names
