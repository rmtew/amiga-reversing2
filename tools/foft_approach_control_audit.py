"""Read-only retained-reference to approach-control/display contracts.

The integer helpers model finite WORD operations, not execution or reachability.
"""
import argparse
import hashlib
import json
from pathlib import Path

from tools.foft_irq_write_audit import require
from tools.foft_render_contract_audit import MAIN_SHA256, operand, window
from tools.foft_trig_view_audit import q15_reductions, signed_word

STAGE_FIELDS = ((0, 'initialPitchWord'), (2, 'depthTestWord'),
                (4, 'initialRollWord'), (8, 'repeatPitchWord'),
                (10, 'finalPitchWord'), (12, 'finalRollWord'),
                (22, 'terminalPitchWord'), (24, 'settleGateWord'))


def word(value):
    require(type(value) is int and 0 <= value <= 65535, 'WORD required')
    return value


def tolerance(depth):
    depth = word(depth)
    magnitude = (-depth) & 65535 if signed_word(depth) < 0 else depth
    return max(25, signed_word(magnitude) >> 6)


def seek_component(component, depth, incoming_d0):
    component = word(component)
    require(type(incoming_d0) is int and 0 <= incoming_d0 <= 0xffffffff, 'LONG required')
    negative = signed_word(component) < 0
    magnitude = (-component) & 65535 if negative else component
    success = signed_word(magnitude) <= tolerance(depth)
    return {'increment': 0 if success else (-1 if negative else 1),
            'd0': incoming_d0 & 0xffff0000 if success else (incoming_d0 & 0xffffff00) | 255,
            'success': success}


def relative_component(origin, view_origin, local, flight_local):
    return (((word(origin) - word(view_origin)) << 14) - word(flight_local) + word(local)) & 65535


def helper(rows, start, increment):
    block = window(rows, start, start + 0x38)
    require([r['mnemonic'] for r in block] == [
        'st', 'move', 'tst', 'bpl', 'neg', 'asr', 'cmp', 'bgt', 'moveq',
        'move', 'tst', 'bpl', 'neg', 'neg', 'cmp', 'ble', 'rts', 'clr', 'clr', 'rts'],
        'seek helper framing differs')
    operand(block[0], 0, register='D0', width=1)
    operand(block[1], 1, address=increment, width=2)
    require(block[1]['operand_facts'][0]['immediate_value'] == 1, 'increment differs')
    operand(block[2], 0, register='D6', width=2)
    operand(block[4], 0, register='D6', width=2)
    require(block[5]['operand_facts'][0]['immediate_value'] == 6, 'depth shift differs')
    require(block[6]['operand_facts'][0]['immediate_value'] == 25, 'minimum tolerance differs')
    require(block[8]['operand_facts'][0]['immediate_value'] == 25, 'minimum assignment differs')
    operand(block[9], 1, register='D1', width=2)
    operand(block[10], 0, register='D1', width=2)
    if increment == 0xC20A:
        operand(block[12], 0, register='D1', width=2)
        operand(block[13], 0, address=increment, width=2)
    else:
        operand(block[12], 0, address=increment, width=2)
        operand(block[13], 0, register='D1', width=2)
    operand(block[14], 0, register='D6', width=2)
    operand(block[14], 1, register='D1', width=2)
    operand(block[17], 0, register='D0', width=2)
    operand(block[18], 0, address=increment, width=2)
    return {'runtime_start': start, 'runtime_end': start + 0x38,
            'instructions': len(block), 'increment_word': increment,
            'success_status_width': 2, 'failure_status_width': 1}


def check_source(rows, analysis, data):
    require(len(data) == 489472 and hashlib.sha256(data).hexdigest() == MAIN_SHA256, 'main identity differs')
    require(all(r['provenance'] == 'accepted_instruction' and data[r['source_offset']:r['source_offset'] + r['size']] == bytes.fromhex(r['bytes']) for r in rows), 'row source bytes differ')
    at = {r['source_offset'] + 0x800: r for r in rows}
    helpers = [helper(rows, 0xD662, 0xC20A), helper(rows, 0xD6AA, 0xC206)]
    operand(at[0xC25C], 0, address=0xE6E4, width=4)
    operand(at[0xC25C], 1, register='A0', width=4)
    operand(at[0x2A970], 0, register='A0', width=4)
    operand(at[0x2A970], 1, address=0xE6E4, width=4)
    stores = [r['source_offset'] + 0x800 for r in rows if r['mnemonic'] == 'move' and any(p.get('absolute_address') == 0xE6E4 and p.get('access') == 'memory_write' for p in r['operand_facts'])]
    require(stores == [0x2A970], 'direct reference producer differs; aliases are not closed')
    transform = window(rows, 0xC2CC, 0xC356)
    require(len(transform) == 45, 'matrix framing differs')
    pattern = ['move', 'muls', 'swap', 'rol', 'move', 'muls', 'swap', 'rol', 'add', 'move', 'muls', 'swap', 'rol', 'add', 'move']
    for axis in range(3):
        group = transform[axis * 15:(axis + 1) * 15]
        require([r['mnemonic'] for r in group] == pattern, 'per-product reduction/order differs')
        q15_reductions(group)
        for index, column in ((1, 0), (5, 1), (10, 2)):
            operand(group[index], 0, address=0xFC92 + axis * 6 + column * 2, width=2)
        operand(group[-1], 1, address=0xD6F0 + axis * 2, width=2)
    reset = [r for r in window(rows, 0xC356, 0xC3C8) if r['mnemonic'] == 'clr' and r['operand_facts'][0].get('width_bytes') == 4]
    require([r['operand_facts'][0].get('absolute_address') for r in reset] == list(range(0xD5F0, 0xD608, 4)), '24-byte reset differs')
    stage_reads = ((0xC356, 0), (0xC41A, 2), (0xC3C8, 4), (0xC3F0, 8), (0xC48A, 10), (0xC4BA, 12), (0xC4E2, 22), (0xC512, 24))
    stage_sets = ((0xC3BE, 0), (0xC448, 2), (0xC3E6, 4), (0xC410, 8), (0xC4B0, 10), (0xC4D8, 12), (0xC508, 22))
    for pc, offset in stage_reads:
        require(at[pc]['mnemonic'] == 'tst', 'stage read differs')
        operand(at[pc], 0, address=0xD5EE + offset, width=2)
    for pc, offset in stage_sets:
        require(at[pc]['mnemonic'] == 'st', 'stage set differs')
        operand(at[pc], 0, address=0xD5EE + offset, width=1)
    calls = [(0xC3B4, 0xD662), (0xC3DC, 0xD6AA), (0xC406, 0xD662), (0xC4A6, 0xD662), (0xC4CE, 0xD6AA), (0xC4FE, 0xD662)]
    for caller, target in calls:
        require(any(e['source_offset'] + 0x800 == caller and e['target_offset'] + 0x800 == target and e['kind'] == 3 for e in analysis['edges']), 'seek caller differs')
    alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ -'
    messages = []
    for start, count, text in ((0xC46E, 14, 'FINAL APPROACH'), (0xC538, 15, 'TRACTOR BEAM ON')):
        values = [int.from_bytes(data[p - 0x800:p - 0x800 + 2], 'big') for p in range(start, start + count * 2, 2)]
        require(all(v % 5 == 0 and v // 5 < len(alphabet) for v in values), 'glyph offset outside proven alphabet')
        require(''.join(alphabet[v // 5] for v in values) == text, 'counted glyph text differs')
        messages.append({'runtime_start': start, 'word_count': count, 'text': text, 'encoding': 'glyph-row offset, five per character'})
    code = sum(len(window(rows, a, b)) for a, b in ((0xC242, 0xC46E), (0xC48A, 0xC538), (0xC556, 0xC61A)))
    return {'schema': 'foft-approach-control-source-v1', 'member_sha256': MAIN_SHA256,
            'controller_instructions': code, 'helpers': helpers, 'matrix_instructions': 45,
            'reference_read_runtime': 0xC25C, 'direct_reference_store_runtime': 0x2A970,
            'helper_calls': [{'caller': a, 'target': b} for a, b in calls],
            'stage_record': {'runtime_start': 0xD5EE, 'size': 26, 'fields': [{'offset': o, 'name': n, 'width': 2} for o, n in STAGE_FIELDS], 'unknown_bytes': 10},
            'glyph_streams': messages, 'authored_storage_bytes': 96,
            'runtime_executed': False, 'disk_placements_checked': False,
            'current_reference_lifetime_or_alias_closure_proved': False,
            'new_code_admission_or_control_facts': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('main', 'rows', 'analysis', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    result = check_source(json.loads(args.rows.read_text()), json.loads(args.analysis.read_text()), args.main.read_bytes())
    args.output.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
