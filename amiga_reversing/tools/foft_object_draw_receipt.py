"""Recheck a normal-flight object/header/packed-draw observation without raw exports."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet

from .foft_object_draw_scenario import build_scenario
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


def summarize(document, recipe_bytes, owner, member_path, *, aligned=False, extra_pitch=0):
    recipe = json.loads(recipe_bytes)
    if recipe != build_scenario(aligned=aligned, extra_pitch=extra_pitch):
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
        if 'object_callback_return' in observed:
            returned = observed['object_callback_return']
            selected.update(callback_return_evidence(call, returned))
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
    args = parser.parse_args()
    owner = DiskSet.load(args.target, project_root=Path.cwd())
    result = summarize(json.loads(args.result.read_bytes()), args.scenario.read_bytes(),
                       owner, args.member_path, aligned=args.aligned, extra_pitch=args.extra_pitch)
    args.output.write_text(json.dumps(result, indent=2)+'\n')


if __name__ == '__main__':
    main()
