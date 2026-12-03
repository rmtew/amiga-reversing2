"""Recheck a normal-flight object/header/packed-draw observation without raw exports."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet

from .foft_object_draw_scenario import RASTER_TRACE_RANGES, build_scenario
from .foft_original_media_inputs import CONTRACT
from .runtime_record_observation import _integer, assemble_record_reads
from .runtime_root_records import RootMemberRecordCatalog, absolute_capture_bytes

STATE_FIELDS = ('local0', 'local1', 'local2', 'origin0', 'origin1', 'origin2',
                'marker', 'category', 'modelAddress')
POSE_FIELDS = ('orientation0', 'orientation1', 'orientation2', 'turnStep', 'movementShift')
VIEW_FIELDS = ('x', 'y', 'z', 'drawAddress', 'stateOffsetOrMarker')
ACTION_FIELDS = ('hitPool00', 'hitPool02', 'word04', 'hitReserve06', 'word08',
                 'word0A', 'gateWord12', 'packedActionWord')


def _reg(phase, name):
    return _integer(phase['capture']['registers'][name])


def _bytes(phase, register, size, offset=0):
    return assemble_record_reads(phase['capture']['memory_reads'], register,
                                 _reg(phase, register), offset, size)


def _literal(phase, address, size):
    return absolute_capture_bytes(phase['capture']['memory_reads'], address, size)


def _values(record):
    return {k: v['value'] for k, v in record['fields'].items()}


def callback_return_evidence(call, returned):
    """Only the retained frame and endpoint counts; not continuous exclusion."""
    if (_reg(returned, 'a7') != _reg(call, 'a7')
            or _bytes(returned, 'a7', 64) != _bytes(call, 'a7', 64)):
        raise ValueError('Normal callback return does not retain its saved register frame')
    return {'return_pc': 0xE810,
        'saved_frame_sha256': hashlib.sha256(_bytes(call, 'a7', 64)).hexdigest(),
        'saved_frame_equal_at_return': True,
        'count_samples_before_after': {hex(a): [int.from_bytes(_literal(p, a, 2), 'big')
            for p in (call, returned)] for a in (0x4F218, 0x2F094, 0x4E726)},
        'receiver_register_samples': {name: [_reg(p, name) for p in (call, returned)]
            for name in ('a0', 'a1', 'a7')},
        'outer_movem_restore_independently_observed': False,
        'backup_preservation_across_callback_observed': False}


def callback_entry_evidence(call, source):
    """An actual JSR stack write can expose a raw PC without admitting code."""
    watch = call.get('memory_access_watch', {})
    stop = watch.get('stop_event') or {}
    access = stop.get('access') or {}
    writer, payload = watch.get('writer_qualification', {}), watch.get('payload_at_access', {})
    target, sp = _reg(call, 'a1'), _reg(call, 'a7')
    sha = hashlib.sha256(source).hexdigest()
    if (watch.get('status') != 'hit' or watch.get('filter_confirmed') is not True
            or access.get('pc') != 0xE80E or access.get('access') != 'write'
            or (access.get('addr'), access.get('size'), access.get('value'))
                not in {(sp-2, 2, 0xE810), (sp-4, 4, 0xE810)}
            or writer.get('status') != 'verified' or writer.get('source_offset') != 0xE00E
            or writer.get('runtime_address') != 0xE80E
            or payload.get('status') != 'pc_matched' or payload.get('payload_sha256') != sha
            or _integer(payload.get('runtime_base')) != 0x800
            or _integer(payload.get('payload_offset')) != 0xE00E
            or call['payload']['payload_sha256'] != sha):
        raise ValueError('Target entry requires the exact qualified JSR return-stack write')
    registers = watch.get('registers', {})
    before = call.get('stop_event', {}).get('retired_instructions')
    after = stop.get('retired_instructions')
    if (stop.get('reason') != 'mmio' or stop.get('pc') != target
            or registers.get('pc') != target or registers.get('a7') != sp-4
            or registers.get('a1') != target or registers.get('a0') != _reg(call, 'a0')
            or type(before) is not int or type(after) is not int or after != before+1):
        raise ValueError('Target entry lacks the same single-instruction transfer and stack delta')
    capture = watch.get('capture', {})
    if any(_integer(capture.get('registers', {}).get(r)) != registers.get(r) for r in ('a0', 'a1', 'a7')):
        raise ValueError('Entry capture register roots differ from its actual stopped state')
    stack = assemble_record_reads(capture.get('memory_reads'), 'a7', sp-4, 0, 64)
    window = assemble_record_reads(capture.get('memory_reads'), 'a1', target, 0, 64)
    offset = target-0x800
    detected = watch.get('payload_at_stop', {})
    if (stack[:4] != (0xE810).to_bytes(4, 'big')
            or not 0 <= offset < offset+64 <= len(source) or source[offset:offset+64] != window
            or source.find(window) != offset or source.find(window, offset+1) != -1
            or detected.get('status') != 'pc_matched' or detected.get('payload_sha256') != sha
            or _integer(detected.get('runtime_base')) != 0x800
            or _integer(detected.get('payload_offset')) != offset
            or detected.get('matching_offsets') != [hex(offset)]):
        raise ValueError('Entry stack or uniquely mapped current target bytes differ')
    return {'scope': 'sampled_actual_indirect_target_entry', 'pc': target, 'source_offset': offset,
        'root_sha256': sha, 'entry_sp': sp-4, 'pushed_return_pc': 0xE810,
        'target_window_sha256': hashlib.sha256(window).hexdigest(), 'target_window_size': 64,
        'actual_return_stack_write': {k: access[k] for k in ('pc', 'addr', 'size', 'value')},
        'entry_frame': stop['frame'], 'entry_cck': stop['cck'],
        'one_instruction_retired': True, 'code_admission': False,
        'all_targets_or_continuous_preservation_proved': False}


def callback_buffer_evidence(call, returned):
    """Compare captured 16*N prefixes, retaining differences and count changes."""
    counts = [int.from_bytes(_literal(p, 0x4E726, 2), 'big') for p in (call, returned)]
    if any(not 0 < n <= 16 for n in counts):
        raise ValueError('Observed buffer prefix exceeds the captured 256-byte windows')
    samples = [[_literal(p, a, 256) for a in (0xE816, 0xEB16)] for p in (call, returned)]
    extent = 16*counts[0]
    before, after = [tuple(raw[:extent] for raw in row) for row in samples]
    return {'scope': 'sampled_callback_buffer_endpoints', 'counts_before_after': counts,
        'counts_equal': counts[0] == counts[1], 'entry_count_copy_bytes': extent,
        'return_count_copy_bytes': 16*counts[1], 'capture_window_bytes': 256,
        'view_root': 0xE816, 'backup_root': 0xEB16,
        'view_prefix_sha256_before_after': [hashlib.sha256(row[0]).hexdigest() for row in (before, after)],
        'backup_prefix_sha256_before_after': [hashlib.sha256(row[1]).hexdigest() for row in (before, after)],
        'view_prefix_equal': before[0] == after[0], 'backup_prefix_equal': before[1] == after[1],
        'captured_view_window_equal': samples[0][0] == samples[1][0],
        'captured_backup_window_equal': samples[0][1] == samples[1][1],
        'captured_window_sha256_before_after': [[hashlib.sha256(raw).hexdigest() for raw in row]
                                               for row in samples],
        'view_equals_backup_at_each_endpoint': [a == b for a, b in (before, after)],
        'view_changed_offsets': [i for i, (a, b) in enumerate(zip(before[0], after[0], strict=True)) if a != b],
        'backup_changed_offsets': [i for i, (a, b) in enumerate(zip(before[1], after[1], strict=True)) if a != b],
        'continuous_preservation_or_global_bound_proved': False}


def profile_interval_evidence(call, expected_ranges, *, scope):
    """Retain complete range counts, never turn a profile into a callee summary."""
    trace = call['chip_bus_trace']
    expected = {'frames': 4, 'wait_seconds': 30, 'ranges': expected_ranges,
                'retired_coverage': True}
    if (trace.get('status') != 'captured' or trace.get('requested_trace') != expected
            or trace.get('ranges') != expected_ranges):
        raise ValueError('Raster interval is not the exact captured four-range profile')
    profile, coverage = trace['profile'], trace['retired_coverage']
    windows = coverage['windows']
    if (len(profile['frames']) != 4 or len(windows) != 4
            or coverage['runtime_binding']['payload_sha256'] != CONTRACT.sources[1].sha256
            or [(w['name'], w['address'], w['size']) for w in windows] !=
            [(r['name'], r['address'], r['length']) for r in expected_ranges]):
        raise ValueError('Raster profile owner, windows or frame coverage differs')
    counts = profile['counts']
    start, stop = trace['start_event'], trace['stop_event']
    retired = [e.get('retired_instructions') for e in (start, stop)]
    if (any(type(n) is not int or n < 0 for n in retired)
            or retired[1] - retired[0] < coverage['total_retired']):
        raise ValueError('Raster profile retirement bounds differ')
    return {'scope': scope,
        'draw_bank_at_call': int.from_bytes(_literal(call, 0x16E2, 4), 'big'),
        'draw_bank_after_interval': int.from_bytes(_literal(trace, 0x16E2, 4), 'big'),
        'draw_count_before_after_interval': [int.from_bytes(_literal(p, 0x4E726, 2), 'big')
                                            for p in (call, trace)],
        'ranges': trace['ranges'], 'counts': counts,
        'frames': [{**{k: f.get(k) for k in ('frame', 'seconds', 'retired', 'pc', 'traced',
            'partial', 'rows', 'line_cck', 'cck_length', 'slots_sha256', 'slots_bytes')},
            'blit_count': len(f.get('blits') or [])} for f in profile['frames']],
        'matching_transfers': profile['matching_transfers'],
        'omitted_matching_records': profile['omitted_matching_records'],
        'critical_observed_writes': [c for c in counts if c['range'] in
            {'view_and_backup', 'draw_count'} and c['access'] == 'write'],
        'critical_unknown_directions': [c for c in counts if c['range'] in
            {'view_and_backup', 'draw_count'} and c['access'] not in {'read', 'write'}],
        'retired_windows': windows, 'retired_coverage_sha256': coverage['sha256'],
        'inside_retired': coverage['inside_retired'], 'outside_retired': coverage['outside_retired'],
        'arming_stop': start, 'post_profile_stop': stop,
        'profile_summary': profile['profile_summary'],
        'retired_since_arming': retired[1] - retired[0],
        'profile_retired_total': coverage['total_retired'],
        'retired_outside_recorded_profile': retired[1] - retired[0] - coverage['total_retired'],
        'endpoint_snapshots_are_not_exact_profile_boundaries': True,
        'exact_callback_exit_captured': False,
        'callee_only_continuous_preservation_or_global_bound_proved': False}


def raster_interval_evidence(call):
    return profile_interval_evidence(call, RASTER_TRACE_RANGES,
        scope='bounded_profile_from_original_jsr_including_following_execution')


def producer_relation(phases, records):
    """Caller-scoped cursor/count equations, not an invariant for all state."""
    entry = phases['object_builder_entry']
    sp = _reg(entry, 'a7')
    source = records['state']['fields']['modelAddress']['value']
    i = _reg(phases['object_pointer_copy'], 'd4') & 0xFFFF
    if i % 20:
        raise ValueError('Producer source key is not a twenty-byte state offset')
    i //= 20
    j, remainder = divmod(_reg(phases['object_pointer_copy'], 'a1')-0xE816, 12)
    n = int.from_bytes(_literal(entry, 0x4F218, 2), 'big')
    if (remainder or not 0 <= j < 64 or not 0 <= i < n <= 64
            or records['state']['fields']['marker']['value'] != 0
            or _bytes(entry, 'a7', 4) != (0xED0).to_bytes(4, 'big')):
        raise ValueError('Observed ordinary state/count/output or caller contract differs')
    for name in ('object_pointer_copy', 'object_model_reload', 'object_model_loaded',
                 'object_header_word0', 'object_header_word1', 'object_header_word2', 'object_header_written'):
        p = phases[name]
        stack = _bytes(p, 'a7', 42)
        if (_reg(p, 'a0') != 0x4E818+20*i or _reg(p, 'a2') != 0x2B994+10*i
                or _reg(p, 'a4') != 0x4ED18+20*i or _reg(p, 'a1') != 0xE816+12*j
                or _reg(p, 'a7') != sp-38 or stack[-4:] != (0xED0).to_bytes(4, 'big')
                or int.from_bytes(stack[:2], 'big') != n-i+j
                or _reg(p, 'd7') & 0xFFFF != n-1-i
                or int.from_bytes(_literal(p, 0x2F094, 2), 'big') != n
                or int.from_bytes(_bytes(p, 'a0', 20)[16:20], 'big') != source):
            raise ValueError('Producer cursors, frozen count, stack or competing model value differ')
    copied = int.from_bytes(_bytes(phases['object_model_reload'], 'a1', 12)[6:10], 'big')
    if copied != source or _reg(phases['object_model_loaded'], 'a3') != source:
        raise ValueError('Separate callback copy and reload do not agree in this observation')
    writes = []
    for k, name in enumerate(('object_header_word0', 'object_header_word1', 'object_header_word2')):
        p = phases[name]
        w = p.get('memory_access_watch', {})
        a = (w.get('stop_event') or {}).get('access', {})
        pc = (0x2A72A, 0x2A72E, 0x2A732)[k]
        payload, writer = w.get('payload_at_access', {}), w.get('writer_qualification', {})
        value = records['orientation']['fields'][f'orientation{k}']['value']
        if (w.get('status') != 'hit' or w.get('filter_confirmed') is not True
                or writer.get('status') != 'verified' or writer.get('source_offset') != pc-0x800
                or writer.get('runtime_address') != pc
                or (a.get('pc'), a.get('addr'), a.get('size'), a.get('access'), a.get('value'))
                    != (pc, source-6+2*k, 2, 'write', value)
                or payload.get('status') != 'pc_matched'
                or payload.get('payload_sha256') != phases[name]['payload']['payload_sha256']
                or _integer(payload.get('runtime_base')) != 0x800
                or _integer(payload.get('payload_offset')) != pc-0x800):
            raise ValueError('Header lacks its exact source-qualified CPU WORD writer')
        writes.append({key: a[key] for key in ('pc', 'addr', 'size', 'value')}
                      | {'cck': a['position']['cck']})
    if not writes[0]['cck'] < writes[1]['cck'] < writes[2]['cck']:
        raise ValueError('Three header writer observations are not ordered')
    if list(_values(records['header_after']).values()) != [
            records['orientation']['fields'][f'orientation{k}']['value'] for k in range(3)]:
        raise ValueError('Published header does not match the observed orientation words')
    return {'source_index': i, 'output_index': j, 'input_count': n,
        'source_byte_key': 20*i, 'copied_and_reloaded_model': source,
        'model_prefix': source-6, 'builder_entry_sp': sp, 'actual_word_writes': writes,
        'global_count_bound_or_continuous_preservation_proved': False}


def qualify_original_recipe(document, recipe_bytes, expected_recipe, owner, member_path):
    """Qualify an explicitly selected FoFT recipe and its actual retained phases."""
    recipe = json.loads(recipe_bytes)
    if recipe != expected_recipe:
        raise ValueError('Object receipt requires its exact normal-control recipe')
    runner = document['runner']
    phases = runner.get('observation', {}).get('scenario', {}).get('phases', [])
    expected = recipe['phases'][1:]
    if (not phases or [p.get('name') for p in phases] != [p['name'] for p in expected[:len(phases)]]
            or len(phases) > len(expected) or runner.get('machine_profile') != 'a500ocs_512k'
            or set(runner.get('inputs_after', {})) != {'rom', 'runtime', 'media'}):
        raise ValueError('Object recipe phase order, input identities or machine differs')
    for name, identity in (('rom', CONTRACT.rom), ('runtime', CONTRACT.runtime), ('media', CONTRACT.media[0][1])):
        actual = runner['inputs_after'][name]
        if (actual.get('status') != 'verified' or actual.get('sha256') not in identity.hashes
                or (identity.size is not None and actual.get('size') != identity.size)):
            raise ValueError('Original input changed or is not pinned')
    for spec in CONTRACT.sources:
        if len([r for r in runner.get('loaded_payloads', []) if r.get('member') == spec.member
                and r.get('byte_exact') is True and r.get('sha256') == spec.sha256
                and r.get('size') == spec.size and r.get('source_offset') == 0
                and r.get('runtime_base') == spec.load_address]) != 1:
            raise ValueError('Complete original boot/main handoff is absent')
    c = RootMemberRecordCatalog(owner, 'main', member_path, revision=runner['revision'], runner=runner)
    observed = {}
    for index, p in enumerate(phases):
        if p.get('status') != 'hit':
            if index != len(phases)-1 or runner['status'] == 'ok':
                raise ValueError('Failed phase cannot be consumed or followed by a later sample')
            break
        if p.get('stable_key') != expected[index]['breakpoint_stable_key']:
            raise ValueError('Retained phase is at another source instruction')
        if p['name'].startswith('object_') and not p['name'].startswith('object_pitch_'):
            c._qualify(p)
        observed[p['name']] = p
    return c, observed, runner


def summarize(document, recipe_bytes, owner, member_path, *, aligned=False, extra_pitch=0,
              observe_entry=False, capture_buffers=False, trace_raster=False):
    c, observed, runner = qualify_original_recipe(document, recipe_bytes,
        build_scenario(aligned=aligned, extra_pitch=extra_pitch, observe_entry=observe_entry,
                       capture_buffers=capture_buffers, trace_raster=trace_raster), owner, member_path)
    phases = runner['observation']['scenario']['phases']
    required = ('object_builder_entry', 'object_pointer_copy', 'object_model_reload', 'object_model_loaded',
                'object_header_word0', 'object_header_word1', 'object_header_word2', 'object_header_written')
    if any(name not in observed for name in required):
        raise ValueError('Object receipt requires the complete three-WORD producer chain')
    at = observed['object_pointer_copy']
    records = {key: c.capture(at, shape, register, fields) for key, shape, register, fields in (
        ('state', 'ObjectStateRecord', 'a0', STATE_FIELDS),
        ('orientation', 'ObjectOrientationRecord', 'a2', POSE_FIELDS),
        ('action', 'ObjectActionRecord', 'a4', ACTION_FIELDS))}
    records['header_after'] = c.capture(observed['object_header_written'], 'ModelOrientationPrefix',
        'a3', ('orientation0', 'orientation1', 'orientation2'), offset=-4)
    for r in records.values():
        r['declared_placement'] = c.locate(r['address'], r['type_name'])
    relation = producer_relation(observed, records)
    arrays = {}
    for name in ('object_builder_return', 'object_draw_input'):
        if name in observed:
            count = _reg(observed[name], 'd7') & 0xFFFF
            arrays[name] = c.capture_array(observed[name], 'PackedObjectViewRecord', 0xE816, count, VIEW_FIELDS)
    selected = {}
    if 'object_draw_input' in arrays and 'object_builder_return' in arrays:
        produced = [_values(r) for r in arrays['object_builder_return']['rows']]
        draw = [_values(r) for r in arrays['object_draw_input']['rows']]
        identity = lambda r: (r['drawAddress'], r['stateOffsetOrMarker'])
        if any(sum(identity(r) == identity(s) for s in produced) != 1 for r in draw):
            raise ValueError('Post-cull rows cannot be joined uniquely to the captured producer output')
        selected['post_cull_identity_pairs'] = [list(identity(r)) for r in draw]
    backup = {}
    if 'object_backup_complete' in observed:
        p = observed['object_backup_complete']
        n = int.from_bytes(_literal(p, 0x4E726, 2), 'big')
        if not 0 < n <= 16:
            raise ValueError('Observed backup exceeds this recipe capture window')
        # Both complete 256-byte observation windows must exist. Compare only
        # the actual 16*N copy; this does not declare a backing allocation.
        a, b = (_literal(p, 0xE816, 256)[:n*16],
                _literal(p, 0xEB16, 256)[:n*16])
        if a != b:
            raise ValueError('Actual small-backup window differs from its source')
        backup = {'count': n, 'copy_size': 16*n, 'source': 0xE816, 'destination': 0xEB16,
                  'sha256': hashlib.sha256(a).hexdigest(), 'copy_is_not_packed_record_stride': True}
    if 'object_callback_call' in observed:
        call = observed['object_callback_call']
        row = c.capture(call, 'PackedObjectViewRecord', 'a0', VIEW_FIELDS)
        header = c.capture(call, 'ModelOrientationPrefix', 'a1',
            ('orientation0', 'orientation1', 'orientation2'), offset=-6)
        values = _values(row)
        if _reg(call, 'a1') != values['drawAddress']:
            raise ValueError('Actual JSR receiver differs from the selected packed LONG')
        if not arrays or sum(_values(r) == values for r in arrays['object_draw_input']['rows']) != 1:
            raise ValueError('Called row is not uniquely retained in the actual post-cull input')
        for name in ('object_selected_row', 'object_callback_loaded'):
            p = observed[name]
            prior = c.capture(p, 'PackedObjectViewRecord', 'a0', VIEW_FIELDS)
            if _values(prior) != values or prior['address'] != row['address']:
                raise ValueError('Selected row changes before the actual indirect call')
        if _reg(observed['object_callback_loaded'], 'a1') != values['drawAddress']:
            raise ValueError('Separate selected callback reload differs before the call')
        target_offset = values['drawAddress']-0x800
        source = Path(member_path).read_bytes()
        target_bytes = _bytes(call, 'a1', 64)
        if not 0 <= target_offset < target_offset+64 <= len(source) or source[target_offset:target_offset+64] != target_bytes:
            raise ValueError('Observed callback window does not match the pinned main bytes')
        c._check()
        selected.update(row=row, shared_header_at_call=header, call_pc=0xE80E,
            callback_window_sha256=hashlib.sha256(target_bytes).hexdigest(),
            same_row_as_observed_producer=(values['stateOffsetOrMarker'] == relation['source_byte_key']
                and values['drawAddress'] == relation['copied_and_reloaded_model']),
            callee_entry_independently_observed=False)
        if observe_entry:
            selected['actual_entry'] = callback_entry_evidence(call, source)
        if trace_raster:
            selected['raster_interval'] = raster_interval_evidence(call)
            c._check()
            selected['callee_entry_independently_observed'] = True
        if 'object_callback_return' in observed:
            returned = observed['object_callback_return']
            selected.update(callback_return_evidence(call, returned))
            if capture_buffers:
                selected['buffer_endpoints'] = callback_buffer_evidence(call, returned)
                if observe_entry:
                    selected['entry_to_return_buffer_endpoints'] = callback_buffer_evidence(
                        call['memory_access_watch'], returned)
            selected['return_receiver_declarations'] = {
                reg: c.locate(_reg(returned, reg), shape) for reg, shape in (
                    ('a0', 'SignedHalfScaleBlock'), ('a1', 'ProjectedVertexRecord'))}
    return {'kind': 'foft_object_header_draw_observation', 'revision': runner['revision'],
        'scope': 'sampled_original_normal_flight', 'recipe_sha256': hashlib.sha256(recipe_bytes).hexdigest(),
        'session_status': runner['status'], 'aligned_controls': aligned, 'extra_pitch_taps': extra_pitch,
        'retained_hit_phases': len(observed), 'last_retained_hit': next(reversed(observed)),
        'next_unreached_phase': phases[-1]['name'] if phases[-1]['status'] != 'hit' else None,
        'records': records, 'producer': relation, 'packed_arrays': arrays,
        'backup': backup, 'selection': selected,
        'all_callback_bounds_or_header_freshness_proved': False,
        'continuous_cpu_irq_dma_exclusion_proved': False,
        'code_admission': False, 'media_rebuild_verified': False, 'all_placement_coverage': None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--result', type=Path, required=True)
    parser.add_argument('--scenario', type=Path, required=True)
    parser.add_argument('--target', type=Path, required=True)
    parser.add_argument('--member-path', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--aligned', action='store_true')
    parser.add_argument('--extra-pitch', type=int, default=0)
    parser.add_argument('--observe-entry', action='store_true')
    parser.add_argument('--capture-buffers', action='store_true')
    parser.add_argument('--trace-raster', action='store_true')
    args = parser.parse_args()
    owner = DiskSet.load(args.target, project_root=Path.cwd())
    result = summarize(json.loads(args.result.read_bytes()), args.scenario.read_bytes(),
                       owner, args.member_path, aligned=args.aligned, extra_pitch=args.extra_pitch,
                       observe_entry=args.observe_entry, capture_buffers=args.capture_buffers,
                       trace_raster=args.trace_raster)
    args.output.write_text(json.dumps(result, indent=2)+'\n')


if __name__ == '__main__':
    main()
