"""Join accepted model/raster and source-installed IRQ write frontiers.

This reuses the native CFG inventory; it is not a second decoder or an alias
solver. Fixed receivers are distinguished from open stack/index/device effects.
"""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from tools.foft_flight_motion_audit import direct_address
from tools.foft_interrupt_frame_audit import direct_vector_installations
from tools.foft_irq_write_audit import reachable_write_inventory, require
from tools.foft_render_contract_audit import MAIN_SHA256, operand, window

PROTECTED = {'view': (0xE816, 0xE916), 'backup': (0xEB16, 0xEC16),
             'draw_count': (0x4E726, 0x4E728)}


def classify_sites(rows, sites):
    """Only direct encoded absolute/PC-relative non-bulk stores get a span."""
    bypc = {r['source_offset'] + 0x800: r for r in rows}
    fixed, open_sites = [], []
    for site in sites:
        row = bypc[site['runtime']]
        p = site['operand']
        width = p.get('width_bytes')
        address = direct_address(row, p)
        if (address is not None and type(width) is int and width in (1, 2, 4)
                and not p.get('bulk_transfer') and not p.get('indexed')
                and not p.get('base_register') and not p.get('ea_update')
                and 0 <= address < address + width <= 2**24):
            fixed.append({'runtime': site['runtime'], 'operand_index': site['operand_index'],
                'span': [address, address + width],
                'kind': 'custom_register' if 0xDFF000 <= address < 0xE00000 else
                    'chip_ram' if address + width <= 0x80000 else 'other_address_space',
                'protected_intersections': [name for name, (a, b) in PROTECTED.items()
                    if address < b and a < address + width]})
        else:
            open_sites.append({'runtime': site['runtime'], 'operand_index': site['operand_index'],
                'base_register': p.get('base_register'), 'width': width,
                'reason': 'stack' if p.get('base_register') == 'A7' else
                    'bulk' if p.get('bulk_transfer') else
                    'indexed' if p.get('indexed') else
                    'encoded_address_needs_bus_mapping' if address is not None else 'register_receiver'})
    return {'fixed_stores': fixed, 'open_stores': open_sites,
            'open_store_kinds': dict(Counter(s['reason'] for s in open_sites)),
            'fixed_intersections': [s for s in fixed if s['protected_intersections']],
            'device_dma_or_stack_alias_effects_closed': False}


def projection_producer(rows, start, end):
    """A straight prefix with one A1 root, 36 scalar stores, then projection."""
    body = window(rows, start, end)
    first_call = next(i for i, r in enumerate(body) if r['mnemonic'] in ('jsr', 'bsr', 'jmp'))
    prefix = body[:first_call]
    require(all(r['mnemonic'] in {'lea', 'move', 'add', 'moveq'} for r in prefix),
            'geometry prefix is not the checked straight-line arithmetic')
    calls = body[first_call]
    require(calls['mnemonic'] == 'jsr', 'projection prefix ends in another transfer')
    operand(calls, 0, address=0xFD3E, width=4)
    a1_defs = [(i, r) for i, r in enumerate(prefix) if any(
        (p.get('direct_register') == 'A1' or 'A1' in p.get('register_list', []))
        and 'write' in p.get('access', '')
        for p in r['operand_facts'])]
    require(len(a1_defs) == 1 and a1_defs[0][0] <= 1, 'projection root is not unique')
    index, root = a1_defs[0]
    require(root['mnemonic'] == 'lea', 'projection root is not LEA')
    operand(root, 0, address=0x15BD0, width=4)
    operand(root, 1, register='A1', width=4)
    stores = []
    for i, r in enumerate(prefix):
        for p in r['operand_facts']:
            if p.get('access') not in ('memory_write', 'memory_read_write'):
                continue
            require(i > index and p.get('base_register') == 'A1'
                    and p.get('access') == 'memory_write' and not p.get('indexed')
                    and not p.get('bulk_transfer') and not p.get('ea_update')
                    and p.get('width_bytes') == 2 and p.get('displacement_known'),
                    'uncovered geometry prefix writer')
            stores.append(p['displacement'])
    require(sorted(stores) == [10*i + j for i in range(12) for j in (0, 2, 4)],
            'projection writes do not cover exactly twelve XYZ rows')
    require(prefix[-1]['mnemonic'] == 'moveq'
            and prefix[-1]['operand_facts'][0].get('immediate_value') == 110,
            'last projection row offset differs')
    return {'entry': start, 'projection_call': calls['source_offset'] + 0x800,
            'explicit_xyz_word_stores': 36, 'rows': 12, 'stride': 10,
            'receiver_span': [0x15BD0, 0x15BD0 + 120],
            'backing_allocation_or_intervening_async_preservation_proved': False}


def projection_consumer(rows, analysis):
    body = window(rows, 0xFD3E, 0xFD76)
    require([r['mnemonic'] for r in body] == ['lea', 'move', 'move', 'ext', 'lsl', 'divs',
        'addi', 'move', 'move', 'ext', 'lsl', 'divs', 'move', 'sub', 'move', 'subi', 'bpl', 'rts'],
        'projection loop framing differs')
    operand(body[0], 0, address=0x15BD0, width=4)
    operand(body[0], 1, register='A0', width=4)
    writes = []
    for i, r in enumerate(body):
        for p in r['operand_facts']:
            if 'write' in p.get('access', '') and (
                    p.get('direct_register') in {'A0', 'D0'}
                    or set(p.get('register_list', [])) & {'A0', 'D0'}):
                require((i == 0 and p.get('direct_register') == 'A0')
                        or (i == 15 and p.get('direct_register') == 'D0'),
                        'projection receiver or index is clobbered')
            if p.get('access') not in ('memory_write', 'memory_read_write'):
                continue
            require(i in (7, 14) and p.get('access') == 'memory_write'
                    and p.get('base_register') == 'A0' and p.get('indexed')
                    and p.get('index_register') == 'D0' and p.get('index_width_bytes') == 2
                    and p.get('index_scale') == 1 and p.get('displacement_known')
                    and p.get('displacement') == (6 if i == 7 else 8)
                    and p.get('width_bytes') == 2 and not p.get('bulk_transfer')
                    and not p.get('ea_update'), 'projection screen store differs')
            writes.append(i)
    require(writes == [7, 14] and body[15]['operand_facts'][0].get('immediate_value') == 10,
            'projection stores or decrement differ')
    operand(body[15], 1, register='D0', width=2)
    edges = {(e['kind'], e['target_offset'] + 0x800) for e in analysis['edges']
             if e['source_offset'] + 0x800 == 0xFD72}
    require(edges == {(2, 0xFD44), (1, 0xFD74)}, 'projection loop edges differ')
    return {'entry': 0xFD3E, 'caller_initial_D0_word': 110,
        'row_offsets': list(range(110, -1, -10)), 'screen_word_stores_if_completed': 24,
        'receiver_span': [0x15BD0, 0x15C48],
        'premises': ['The checked caller supplies D0.W=110',
                     'Ordinary execution; no intervening register/base/code changes',
                     'Division and returns complete without an exception'],
        'general_caller_bound_or_exception_effects_closed': False}


def collect(rows, analysis, data):
    require(len(data) == 489472 and hashlib.sha256(data).hexdigest() == MAIN_SHA256,
            'whole member identity differs')
    require(len({r['source_offset'] for r in rows}) == len(rows)
            and all(r['provenance'] == 'accepted_instruction'
                and data[r['source_offset']:r['source_offset'] + r['size']] == bytes.fromhex(r['bytes'])
                for r in rows), 'accepted row identity differs')
    if 'sections' in analysis:
        require(len(analysis['sections']) == 1 and analysis['sections'][0]['section_index'] == 0,
                'requires the single canonical main section')
        analysis = analysis['sections'][0]
    vectors = direct_vector_installations(rows)
    roots = [('observed_model', 0x26D7C), ('polygon', 0x19824),
             ('raster', 0x15E60), ('mask_blit', 0x183A0), ('line_blit', 0x1916E),
             ('edge_builder', 0x15FF4)] + [(f"vector_{v['vector']:x}_entry_{v['target']:x}", v['target'])
                                  for v in vectors]
    frontiers = {}
    for name, root in roots:
        facts = reachable_write_inventory(rows, analysis, [root - 0x800],
                                          spans=PROTECTED, include_sites=True)
        sites = facts.pop('write_sites')
        frontiers[name] = {**facts, **classify_sites(rows, sites)}
    return {'kind': 'foft_model_raster_native_write_frontiers', 'main_sha256': MAIN_SHA256,
        'accepted_instruction_count': len(rows), 'source_vector_installations': vectors,
        'projection_producers': [projection_producer(rows, a, b) for a, b in
            ((0x26DD4, 0x26FCE), (0x27046, 0x2727A), (0x272B6, 0x274EA))],
        'projection_consumer': projection_consumer(rows, analysis),
        'frontiers': frontiers, 'live_vectors_or_targets_closed': False,
        'explicit_operand_stores_only': True,
        'implicit_call_and_interrupt_frame_writes_not_counted': True,
        'complete_transitive_alias_or_dma_write_set_proved': False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('rows', 'analysis', 'member', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    a = p.parse_args()
    result = collect(json.loads(a.rows.read_text()), json.loads(a.analysis.read_text()), a.member.read_bytes())
    a.output.write_text(json.dumps(result, indent=2)+'\n')


if __name__ == '__main__':
    main()
