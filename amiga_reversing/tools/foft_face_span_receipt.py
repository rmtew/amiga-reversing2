"""Check normal face/span operands and hash-only observations, without dumps."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.disasm.projected_face_audit import audit_face_views
from tools.foft_irq_write_audit import mem, require
from tools.foft_model_raster_write_audit import projection_consumer
from tools.foft_music_voice_effects_audit import ea
from tools.foft_render_contract_audit import MAIN_SHA256, operand, window

from .foft_face_span_scenario import FACE_WINDOWS, TAIL_WINDOWS, build_scenario
from .foft_object_draw_receipt import (
    _bytes,
    _integer,
    _literal,
    _reg,
    callback_entry_evidence,
    callback_return_evidence,
    profile_interval_evidence,
    qualify_original_recipe,
)


def expand_span_records(start_masks, end_masks, gap_words):
    require(len(start_masks) == len(end_masks) == 16 and len(gap_words) == 320
            and all(type(v) is int and 0 <= v <= 65535
                    for v in [*start_masks, *end_masks, *gap_words]), 'span seed shape differs')
    return b''.join(struct.pack('>4H', 2*(x//16), start_masks[x % 16],
        end_masks[x % 16], gap_words[x]) for x in range(320))


def initializer_contract(rows, analysis):
    body = window(rows, 0x190F4, 0x1912E)
    require([r['mnemonic'] for r in body] == ['moveq', 'lea', 'lea', 'lea', 'move', 'lsr',
        'andi', 'move', 'move', 'move', 'addq', 'addq', 'move', 'andi', 'bne', 'lea',
        'lea', 'cmp', 'bne', 'rts'], 'span initializer framing differs')
    at = {r['source_offset'] + 0x800: r for r in body}
    require(body[0]['operand_facts'][0]['immediate_value'] == 0, 'span initial counter differs')
    operand(body[0], 1, register='D7', width=4)
    for pc, address, reg in [(0x190F6, 0x186F4, 'A0'), (0x190FC, 0x1912E, 'A1'),
            (0x19100, 0x1914E, 'A2'), (0x1911E, 0x1912E, 'A1'), (0x19122, 0x1914E, 'A2')]:
        if at[pc]['operand_facts'][0].get('pc_relative'):
            ea(at[pc], 0, address)
            require(at[pc]['operand_facts'][0]['width_bytes'] == 4, 'span root width differs')
        else:
            operand(at[pc], 0, address=address, width=4)
        operand(at[pc], 1, register=reg, width=4)
    for pc, value, reg in [(0x19106, 3, 'D0'), (0x19108, 65534, 'D0'),
            (0x19112, 2, 'A0'), (0x19114, 1, 'D7'), (0x19118, 15, 'D0'), (0x19126, 320, 'D7')]:
        require(at[pc]['operand_facts'][0]['immediate_value'] == value, 'span immediate differs')
        operand(at[pc], 1, register=reg)
    for pc in (0x19104, 0x19116):
        operand(at[pc], 0, register='D7');operand(at[pc], 1, register='D0')
    operand(at[0x1910C], 0, register='D0')
    for pc, source in [(0x1910C, None), (0x1910E, 'A1'), (0x19110, 'A2')]:
        if source:
            mem(at[pc]['operand_facts'][0], access='memory_read', width=2, base=source, update=1)
        mem(at[pc]['operand_facts'][1], access='memory_write', width=2, base='A0', update=1)
    expected = {'A0': [0x190F6, 0x19112], 'A1': [0x190FC, 0x1911E],
                'A2': [0x19100, 0x19122], 'D7': [0x190F4, 0x19114]}
    for reg, pcs in expected.items():
        require([r['source_offset'] + 0x800 for r in body if any(
            (p.get('direct_register') == reg or reg in p.get('register_list', []))
            and 'write' in p.get('access', '') for p in r['operand_facts'])] == pcs,
            'span root or counter is clobbered')
    for pc, expected_edges in [(0x1911C, {(2, 0x19126), (1, 0x1911E)}),
                               (0x1912A, {(2, 0x19104), (1, 0x1912C)})]:
        require({(e['kind'], e['target_offset'] + 0x800) for e in analysis['edges']
                 if e['source_offset'] + 0x800 == pc} == expected_edges, 'span loop edge differs')
    return {'entry': 0x190F4, 'rows': 320, 'stride': 8,
        'written_word_offsets': [0, 2, 4], 'skipped_word_offset': 6,
        'current_table_constness_or_padding_meaning_proved': False}


def projection_sample(raw):
    require(len(raw) == 120, 'projection sample needs twelve complete rows')
    decoded = [struct.unpack_from('>5h', raw, i) for i in range(0, 120, 10)]
    def quotient(n, d):
        require(d != 0, 'sample divisor does not support ordinary projection')
        q = abs(n)//abs(d)
        return -q if (n < 0) != (d < 0) else q
    for x, y, z, sx, sy in decoded:
        qx, qy = quotient(256*x, z), quotient(256*y, z)
        require(-32768 <= qx <= 32767 and -32768 <= qy <= 32767,
                'sample quotient does not support ordinary projection')
        require((sx & 65535) == ((160+qx) & 65535)
                and (sy & 65535) == ((64-qy) & 65535), 'sample projection result differs')
    return {'rows_checked': 12, 'stride': 10, 'sha256': hashlib.sha256(raw).hexdigest(),
        'z_range': [min(r[2] for r in decoded), max(r[2] for r in decoded)],
        'screen_x_range': [min(r[3] for r in decoded), max(r[3] for r in decoded)],
        'screen_y_range': [min(r[4] for r in decoded), max(r[4] for r in decoded)],
        'allocation_or_all_caller_bounds_proved': False}


def bank_flip_evidence(phase):
    watch = phase['memory_access_watch']
    event = watch['stop_event']
    access = event['access']
    writer = watch['writer_qualification']
    payload = watch['payload_at_access']
    before = int.from_bytes(_literal(phase, 0x16E2, 4), 'big')
    after = int.from_bytes(_literal(watch, 0x16E2, 4), 'big')
    require(watch['status'] == 'hit' and watch['filter_confirmed'] is True
            and writer['status'] == 'verified'
            and (writer['source_offset'], writer['runtime_address']) == (0xAC30, 0xB430)
            and payload['status'] == 'pc_matched' and payload['payload_sha256'] == MAIN_SHA256
            and (access['pc'], access['addr'], access['size'], access['access'], access['value'])
                == (0xB430, 0x16E4, 2, 'write', after & 65535)
            and event['pc'] == 0xB43A and after == before ^ 0x8000,
            'Bank flip lacks the exact qualified writer and low-WORD bus observation')
    return {'writer_stable_key': writer['stable_key'], 'writer_pc': 0xB430,
            'source_offset': 0xAC30, 'bank_before_after': [before, after],
            'observed_bus_width': access['size'], 'observed_bus_address': access['addr'],
            'write_cck': access['position']['cck'], 'paused_pc': event['pc'],
            'paused_cck': event['cck']}


def first_producer_write(watch, row, data):
    """Attribute one observed ordinary WORD store, not a transitive write set."""
    event = watch['stop_event'];access = event['access'];payload = watch['payload_at_access']
    registers = watch['registers'];pc = row['source_offset']+0x800
    require(hashlib.sha256(data).hexdigest() == MAIN_SHA256
            and row['provenance'] == 'accepted_instruction'
            and data[row['source_offset']:row['source_offset']+row['size']] == bytes.fromhex(row['bytes'])
            and watch['status'] == 'hit' and watch['filter_confirmed'] is True
            and payload['status'] == 'pc_matched' and payload['payload_sha256'] == MAIN_SHA256
            and _integer(payload['runtime_base']) == 0x800
            and _integer(payload['payload_offset']) == row['source_offset']
            and pc == 0x2A6D2 and row['mnemonic'] == 'move' and row['size'] == 4
            and event['pc'] == pc+4 and registers['pc'] == pc+4
            and (access['pc'],access['addr'],access['size'],access['access']) ==
                (pc,0xE816,2,'write') and registers['a1'] == 0xE816
            and access['value'] == registers['d0'] & 65535,
            'First view write lacks its qualified source and ordinary continuation')
    operand(row,0,register='D0')
    mem(row['operand_facts'][1],access='memory_write',width=2,base='A1')
    source_index, remainder = divmod(registers['a0']-0x4E818,20)
    require(source_index >= 0 and remainder == 0
            and registers['a2'] == 0x2B994+10*source_index
            and registers['a4'] == 0x4ED18+20*source_index,
            'Observed producer cursors disagree')
    return {'writer_pc':pc,'source_offset':row['source_offset'],
            'source_symbol':'BuildPackedObjectViewRecords',
            'unique_code_sample_bytes':payload['sample_size'],
            'access_address':access['addr'],'access_width':2,'access_value':access['value'],
            'access_cck':access['position']['cck'],'paused_cck':event['cck'],
            'paused_pc':event['pc'],'state_row_index_observed':source_index,
            'view_row_index_observed':0,
            'global_count_or_all_following_writers_closed':False}


def summarize_writer(document, recipe_bytes, owner, member_path, rows, identity):
    require(identity["revision"] == owner.revision and identity["main_sha256"] == MAIN_SHA256
            and identity["row_count"] == len(rows), "Native writer snapshot revision differs")
    catalog, observed, runner = qualify_original_recipe(document,recipe_bytes,
        build_scenario(tail=True,writer=True),owner,member_path)
    for name in ('face_span_input','face_following_bank_flip','face_next_view_write'):
        catalog._qualify(observed[name])
    data = Path(member_path).read_bytes()
    at = [r for r in rows if r['source_offset']+0x800 == 0x2A6D2]
    require(len(at) == 1,'Native producer store is ambiguous')
    result = {'kind':'foft_natural_first_post_return_view_writer',
              'revision':owner.revision,'recipe_sha256':hashlib.sha256(recipe_bytes).hexdigest(),
              'session_status':runner['status'],'observed_phases':len(observed),
              'normal_return':callback_return_evidence(observed['object_callback_call'],
                                                       observed['object_callback_return']),
              'bank_flip':bank_flip_evidence(observed['face_following_bank_flip']),
              'first_write':first_producer_write(observed['face_next_view_write']['memory_access_watch'],
                                                at[0],data),
              'continuous_preservation_or_all_input_proof':False}
    catalog._check()
    return result


def summarize(document, recipe_bytes, owner, member_path, rows, analysis, identity, *, tail=False):
    c, observed, runner = qualify_original_recipe(document, recipe_bytes, build_scenario(tail=tail),
                                                   owner, member_path)
    require(identity['revision'] == owner.revision and identity['main_sha256'] == MAIN_SHA256
            and identity['row_count'] == len(rows), 'native snapshot revision differs')
    data = Path(member_path).read_bytes()
    require(hashlib.sha256(data).hexdigest() == MAIN_SHA256
            and all(r['provenance'] == 'accepted_instruction' and
                data[r['source_offset']:r['source_offset'] + r['size']] == bytes.fromhex(r['bytes'])
                for r in rows), 'native snapshot or member bytes differ')
    if 'sections' in analysis:
        require(len(analysis['sections']) == 1, 'native section scope differs')
        analysis = analysis['sections'][0]
    init = initializer_contract(rows, analysis)
    project = projection_consumer(rows, analysis)
    call, face = observed['object_callback_call'], observed['face_span_input']
    c._qualify(face)
    entry = callback_entry_evidence(call, data)
    require(entry['pc'] == 0x26D7C and _reg(face, 'a0') == 0x26FCE
            and _reg(face, 'd0') & 65535 == 9, 'face caller or reader operands differ')
    allowed_returns = {r['source_offset'] + r['size'] + 0x800 for r in rows
        if 0x26D7C <= r['source_offset'] + 0x800 < 0x26DD4 and any(
            e['source_offset'] == r['source_offset'] and e['kind'] == 3
            and e['target_offset'] + 0x800 == 0x26DD4 for e in analysis['edges'])}
    require(len(allowed_returns) == 2 and int.from_bytes(_bytes(face, 'a7', 64)[:4], 'big') in allowed_returns,
            'face reader lacks the model geometry BSR continuation')
    faces = _bytes(face, 'a0', 120)
    require(faces == data[0x267CE:0x26846], 'live face bytes differ from their pinned source')
    face_audit = audit_face_views(faces, load_address=0x26FCE, views=[{
        'start_runtime': 0x26FCE, 'end_runtime': 0x27046, 'face_count': 10,
        'projection_max_byte_offset': 110}], projection_stride=10, style_count=32)
    seeds = _literal(face, 0x1912E, 64)
    require(seeds == data[0x1892E:0x1896E], 'live span mask seeds differ')
    start, end = struct.unpack('>16H', seeds[:32]), struct.unpack('>16H', seeds[32:])
    gaps = [int.from_bytes(data[i+6:i+8], 'big') for i in range(0x17EF4, 0x188F4, 8)]
    expected_span = expand_span_records(start, end, gaps)
    hashes = face['source_window_hashes']
    require(hashes['kind'] == 'paused_source_window_hashes'
            and hashes['runtime_binding']['payload_sha256'] == MAIN_SHA256,
            'face hashes lack their pinned owner')
    byname = {w['name']: w for w in hashes['windows']}
    require(byname['spans']['address'] == 0x186F4 and byname['spans']['size'] == 2560
            and byname['spans']['observed_sha256'] == hashlib.sha256(expected_span).hexdigest()
            and byname['faces']['observed_sha256'] == hashlib.sha256(faces).hexdigest(),
            'live initialized span table or face hash differs')
    result = {'kind': 'foft_natural_face_span_operands', 'revision': owner.revision,
        'recipe_sha256': hashlib.sha256(recipe_bytes).hexdigest(), 'session_status': runner['status'],
        'observed_phases': len(observed), 'actual_model_entry': entry,
        'face_return_word': int.from_bytes(_bytes(face, 'a7', 64)[:4], 'big'),
        'face_records': {'bytes': 120, 'count': 10, 'vertex_count_histogram':
            face_audit['views'][0]['vertex_count_histogram'], 'sha256': hashlib.sha256(faces).hexdigest()},
        'projection_source_contract': project, 'projection_sample': projection_sample(_literal(face, 0x15BD0, 120)),
        'span_initializer': init, 'span_hashes': hashes,
        'span_matches_checked_initializer': True, 'gap_word_semantics_proved': False,
        'all_input_bounds_or_continuous_lifetime_proved': False}
    if tail:
        returned, flip, paused = (observed[n] for n in (
            'object_callback_return', 'face_following_bank_flip', 'face_tail_interval'))
        for p in (flip, paused): c._qualify(p)
        result['normal_return'] = callback_return_evidence(call, returned)
        result['bank_flip'] = bank_flip_evidence(flip)
        result['profile'] = profile_interval_evidence(paused, TAIL_WINDOWS,
            scope='recorded_later_bank_flip_profile')
    else:
        result['profile'] = profile_interval_evidence(face, FACE_WINDOWS,
            scope='recorded_face_reader_profile')
    c._check()
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('result', 'scenario', 'target', 'member-path', 'native-rows',
                 'native-analysis', 'native-identity', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--tail', action='store_true')
    p.add_argument('--writer', action='store_true')
    a = p.parse_args()
    if a.writer and not a.tail:
        p.error('--writer requires --tail')
    owner = DiskSet.load(a.target, project_root=Path.cwd())
    inputs = (json.loads(a.result.read_bytes()), a.scenario.read_bytes(), owner,
              a.member_path, json.loads(a.native_rows.read_bytes()))
    identity = json.loads(a.native_identity.read_bytes())
    result = (summarize_writer(*inputs, identity) if a.writer else
              summarize(*inputs, json.loads(a.native_analysis.read_bytes()), identity, tail=a.tail))
    a.output.write_text(json.dumps(result, indent=2)+'\n')


if __name__ == '__main__':
    main()
