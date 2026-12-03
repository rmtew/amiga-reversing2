"""Finite normal-control checkpoint recipes; no game bytes or state fixtures."""
import json
from pathlib import Path

from amiga_reversing.tools.copperline_runtime import (
    validate_memory_goal,
    validate_phase_occurrences,
)
from amiga_reversing.tools.copperline_session import validate_capture

ROOT=Path(__file__).resolve().parents[1]


def recipe(name):
    return json.loads((ROOT/'runtime/scenarios'/name).read_text())


def test_all_flight_recipes_keep_main_scope_and_bounded_normal_input():
    for name in ['foft-unedited-departure-checkpoint.json','foft-inflight-clean-neutral.json',
                 'foft-inflight-alt-first-decrease.json']:
        spec=recipe(name)
        assert spec['analysis_member_id']=='main'and spec['original_media_prefix']=='foft'
        assert spec['phases'][0]['observable']=='verified_checkpoint'
        assert spec.get('checkpoint_experiment')is None
        names=[p['name']for p in spec['phases']]
        assert len(set(names))==len(names)
        for phase in spec['phases'][1:]:
            assert phase.get('transition','continue')=='continue'
            assert 0<phase['wait_seconds']<=120
            validate_capture(phase['capture']);validate_phase_occurrences(phase)
            if 'until_memory'in phase:validate_memory_goal(phase['until_memory'])
        for event in spec['input_events']:
            assert names.index(event['after_phase'])<names.index(event['release_after_phase'])


def test_departure_uses_normal_backspace_and_observes_flight_bits_and_release():
    spec=recipe('foft-unedited-departure-checkpoint.json')
    assert spec['input_events']==[{'after_phase':'docked_transition_settled','control':'key 65',
                                  'release_after_phase':'panel_departure'}]
    assert spec['phases'][-2]['breakpoint_stable_key']=='s0:000064E0:instruction'
    reads=spec['phases'][-1]['capture']['memory_reads']
    assert {'address':0x4E37C,'size':1,'expect_hex':'00','expect_mask_hex':'70'}in reads
    assert {'address':0x10312,'size':2,'expect_hex':'ffff'}in reads


def test_first_alt_decrease_checks_pre_post_and_releases_before_more_execution():
    spec=recipe('foft-inflight-alt-first-decrease.json')
    assert spec['input_events']==[{'after_phase':'flight_saved_anchor','control':'key 100',
                                  'release_after_phase':'first_decrease_entry'}]
    assert [p['breakpoint_stable_key']for p in spec['phases'][2:4]]==['s0:00000DA4:instruction','s0:00000DAA:instruction']
    before,after=spec['phases'][4:6]
    assert before['breakpoint_stable_key']=='s0:0000B6A8:instruction'
    assert after['breakpoint_stable_key']=='s0:0000B6D6:instruction'
    assert {'address':0xC1FE,'size':2,'expect_hex':'0014'}in before['capture']['memory_reads']
    assert {'address':0xC1FE,'size':2,'expect_hex':'0013'}in after['capture']['memory_reads']
    assert {'address':0xC210,'size':2,'expect_hex':'0001'}in after['capture']['memory_reads']


def test_release_wait_uses_a_goal_then_checks_the_actual_zero_request_clear():
    spec=recipe('foft-inflight-alt-first-decrease.json')
    rows={p['name']:p for p in spec['phases']}
    wait=rows['alt_release_observed']
    assert wait['until_memory']=={'address':0x10366,'size':2,'expect_hex':'ffff'}
    assert wait['occurrences']==64 and wait['max_frames']==64
    for r in wait['capture']['memory_reads']:
        if r['address']in[0x10366,0xC210]:assert 'expect_hex'not in r
    clear=rows['zero_request_ramp_clear']
    assert clear['breakpoint_stable_key']=='s0:0000B64E:instruction'
    assert {'address':0xC214,'size':2,'expect_hex':'0000'}in clear['capture']['memory_reads']
    post=rows['neutral_ramp_reset_complete']
    assert post['breakpoint_stable_key']=='s0:0000B6D6:instruction'
    assert {'address':0xC210,'size':2,'expect_hex':'0000'}in post['capture']['memory_reads']
