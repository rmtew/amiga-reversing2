"""Conservative source receiver and bounded observation tests; synthetic only."""
from copy import deepcopy

import pytest

from amiga_reversing.tools.foft_object_draw_receipt import raster_interval_evidence
from amiga_reversing.tools.foft_object_draw_scenario import (
    RASTER_TRACE_RANGES,
    build_scenario,
)
from amiga_reversing.tools.foft_original_media_inputs import CONTRACT
from tools.foft_model_raster_write_audit import (
    classify_sites,
    collect,
    projection_consumer,
    projection_producer,
)


def projection_rows():
    def row(name, facts, evidence=()):
        return {'mnemonic': name, 'operand_facts': facts, 'address_evidence': list(evidence),
                'resolved_reference_addresses': [], 'provenance': 'accepted_instruction', 'size': 2}
    reg = lambda name: {'direct_register': name, 'memory': False, 'width_bytes': 4,
                        'access': 'register_write'}
    address = lambda a: {'operand_index': 0, 'has_address': True, 'address': a}
    rows = [row('lea', [{'memory': True, 'width_bytes': 4}, reg('A1')], [address(0x15BD0)])]
    for i in range(12):
        for j in (0, 2, 4):
            rows.append(row('move', [{'memory': True, 'access': 'memory_write',
                'base_register': 'A1', 'width_bytes': 2, 'displacement_known': True,
                'displacement': 10*i+j}]))
    rows.append(row('moveq', [{'immediate_value': 110}, reg('D0')]))
    rows.append(row('jsr', [{'memory': True, 'width_bytes': 4}], [address(0xFD3E)]))
    for i, r in enumerate(rows):
        r['source_offset'] = 0x1800 + 2*i
    return rows


@pytest.mark.parametrize('change', [None, 'offset', 'width', 'index', 'clobber', 'target', 'branch'])
def test_twelve_row_producer_needs_exact_root_full_fields_and_no_clobber(change):
    rows = projection_rows()
    if change == 'offset': rows[1]['operand_facts'][0]['displacement'] = 2
    elif change == 'width': rows[1]['operand_facts'][0]['width_bytes'] = 4
    elif change == 'index': rows[1]['operand_facts'][0]['indexed'] = True
    elif change == 'clobber': rows[2]['operand_facts'].append(
        {'direct_register': 'A1', 'access': 'register_write'})
    elif change == 'target': rows[-1]['address_evidence'][0]['address'] += 2
    elif change == 'branch': rows[1]['mnemonic'] = 'bra'
    if change:
        with pytest.raises(ValueError, match="projection|geometry|operand"): projection_producer(rows, 0x2000, 0x2000+2*len(rows))
    else:
        r = projection_producer(rows, 0x2000, 0x2000+2*len(rows))
        assert r['explicit_xyz_word_stores'] == 36 and r['receiver_span'] == [0x15BD0, 0x15C48]
        assert not r['backing_allocation_or_intervening_async_preservation_proved']


def test_fixed_store_inventory_does_not_assign_spans_to_dynamic_or_bulk_receivers():
    operands = [{'absolute_address': 0xE816}, {'pc_relative': True, 'displacement_known': True,
        'displacement': 0xE816-0x2002}, {'absolute_address': 0xDFF058},
        {'base_register': 'A7'}, {'base_register': 'A0'}, {'absolute_address': 0xE816, 'indexed': True},
        {'absolute_address': 0xE816, 'bulk_transfer': True},
        {'absolute_address': 0x100E816}]
    sites = [{'runtime': 0x2000, 'operand_index': i,
              'operand': {'width_bytes': 2, **p}} for i, p in enumerate(operands)]
    result = classify_sites([{'source_offset': 0x1800}], sites)
    assert len(result['fixed_stores']) == 3 and len(result['fixed_intersections']) == 2
    assert len(result['open_stores']) == 5
    assert result['open_stores'][-1]['reason'] == 'encoded_address_needs_bus_mapping'
    assert result['fixed_stores'][2]['kind'] == 'custom_register'
    assert not result['device_dma_or_stack_alias_effects_closed']


def test_whole_source_identity_is_required_before_any_write_audit():
    for data in (b'', bytes(489472)):
        with pytest.raises(ValueError, match='identity'): collect([], {}, data)


@pytest.mark.parametrize('change', [None, 'clobber', 'width', 'offset', 'edge', 'guard', 'step'])
def test_projection_span_needs_the_exact_word_index_loop_and_unchanged_base(change):
    names = ['lea', 'move', 'move', 'ext', 'lsl', 'divs', 'addi', 'move', 'move',
             'ext', 'lsl', 'divs', 'move', 'sub', 'move', 'subi', 'bpl', 'rts']
    sizes = [6, 4, 4, 2, 2, 2, 4, 4, 4, 2, 2, 2, 4, 2, 4, 4, 2, 2]
    rows, cursor = [], 0xFD3E
    for name, size in zip(names, sizes, strict=True):
        rows.append({'source_offset': cursor-0x800, 'size': size, 'mnemonic': name,
            'operand_facts': [], 'provenance': 'accepted_instruction', 'address_evidence': []})
        cursor += size
    rows[0]['operand_facts'] = [{'memory': True, 'width_bytes': 4},
        {'direct_register': 'A0', 'memory': False, 'access': 'register_write', 'width_bytes': 4}]
    rows[0]['address_evidence'] = [{'operand_index': 0, 'has_address': True, 'address': 0x15BD0}]
    for i, off in [(7, 6), (14, 8)]:
        rows[i]['operand_facts'] = [{'access': 'memory_write', 'memory': True,
            'base_register': 'A0', 'indexed': True, 'index_register': 'D0',
            'index_width_bytes': 2, 'index_scale': 1, 'displacement_known': True,
            'displacement': off, 'width_bytes': 2}]
    rows[15]['operand_facts'] = [{'immediate_value': 10},
        {'direct_register': 'D0', 'memory': False, 'access': 'register_write', 'width_bytes': 2}]
    analysis = {'edges': [{'kind': k, 'source_offset': 0xFD72-0x800, 'target_offset': t-0x800}
                          for k, t in [(2, 0xFD44), (1, 0xFD74)]]}
    if change == 'clobber': rows[4]['operand_facts'] = [{'direct_register': 'D0', 'access': 'register_write'}]
    elif change == 'width': rows[7]['operand_facts'][0]['index_width_bytes'] = 4
    elif change == 'offset': rows[14]['operand_facts'][0]['displacement'] = 10
    elif change == 'edge': analysis['edges'][0]['target_offset'] += 2
    elif change == 'guard': rows[16]['mnemonic'] = 'bmi'
    elif change == 'step': rows[15]['operand_facts'][0]['immediate_value'] = 8
    if change:
        with pytest.raises(ValueError, match='projection'): projection_consumer(rows, analysis)
    else:
        r = projection_consumer(rows, analysis)
        assert len(r['row_offsets']) == 12 and r['screen_word_stores_if_completed'] == 24
        assert not r['general_caller_bound_or_exception_effects_closed']


def test_raster_recipe_changes_only_observations_and_does_not_wait_for_a_later_return():
    normal = build_scenario(aligned=True, extra_pitch=64, capture_buffers=True)
    traced = build_scenario(aligned=True, extra_pitch=64, capture_buffers=True, trace_raster=True)
    assert normal['input_events'] == traced['input_events']
    assert normal['phases'][:-2] == traced['phases'][:-1]
    last = traced['phases'][-1]
    assert last['name'] == 'object_callback_call' and 'memory_access_watch' not in last
    assert 'avoid_breakpoint_stable_keys' not in last
    assert 'avoid_breakpoint_stable_keys' in normal['phases'][-2]
    assert len(last['capture']['memory_reads']) == 16
    assert last['chip_bus_trace']['ranges'] == RASTER_TRACE_RANGES
    assert last['chip_bus_trace']['frames'] == 4
    for options in ({'observe_entry': True, 'capture_buffers': True}, {'capture_buffers': False}):
        with pytest.raises(ValueError, match='original JSR'): build_scenario(trace_raster=True, **options)


@pytest.mark.parametrize('change', [None, 'status', 'range', 'owner', 'frames', 'counter'])
def test_interval_receipt_retains_actual_counts_and_omissions_without_callee_closure(change):
    phase = build_scenario(capture_buffers=True, trace_raster=True)['phases'][-1]
    trace = {'status': 'captured', 'requested_trace': deepcopy(phase['chip_bus_trace']),
        'start_event': {'retired_instructions': 100}, 'stop_event': {'retired_instructions': 120},
        'ranges': deepcopy(RASTER_TRACE_RANGES),
        'profile': {'frames': [{'frame': i, 'blits': [{'captured_words': [7, 8]}]}
                               for i in range(4)], 'counts': [
            {'range': 'view_and_backup', 'engine': 'cpu', 'access': 'write', 'transfers': 7}],
            'matching_transfers': 5000, 'omitted_matching_records': 904,
            'profile_summary': {'samples_dropped': 0}},
        'retired_coverage': {'runtime_binding': {'payload_sha256': CONTRACT.sources[1].sha256},
            'windows': [{'name': r['name'], 'address': r['address'], 'size': r['length']}
                        for r in RASTER_TRACE_RANGES],
            'sha256': 'synthetic', 'inside_retired': 15, 'outside_retired': 3, 'total_retired': 18}}
    capture = {'memory_reads': [{'address': 0x16E2, 'bytes': '00000000'},
                                {'address': 0x4E726, 'bytes': '0001'}]}
    trace['capture'] = deepcopy(capture)
    call = {'chip_bus_trace': trace, 'capture': capture}
    if change == 'status': trace['status'] = 'unavailable'
    elif change == 'range': trace['ranges'][0]['length'] += 2
    elif change == 'owner': trace['retired_coverage']['runtime_binding']['payload_sha256'] = 'other'
    elif change == 'frames': trace['profile']['frames'].pop()
    elif change == 'counter': trace['stop_event']['retired_instructions'] = 99
    if change:
        with pytest.raises(ValueError, match='profile|coverage'): raster_interval_evidence(call)
    else:
        result = raster_interval_evidence(call)
        assert result['critical_observed_writes'][0]['transfers'] == 7
        assert result['omitted_matching_records'] == 904
        assert result['frames'][0]['blit_count'] == 1 and 'blits' not in result['frames'][0]
        assert result['retired_outside_recorded_profile'] == 2
        assert result['endpoint_snapshots_are_not_exact_profile_boundaries']
        assert not result['callee_only_continuous_preservation_or_global_bound_proved']
