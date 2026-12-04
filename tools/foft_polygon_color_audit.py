"""Check already-bounded polygon color data, without discovering code or pointers."""
import argparse
import hashlib
import json
from itertools import product
from pathlib import Path

from tools.foft_render_contract_audit import MAIN_SHA256

MAP_SPAN = (0x190C0, 0x19100)
CONTROL_SPAN = (0x17CFE, 0x17D7E)


def control_contract(words, constants):
    """Test all hardware minterms against mask A, old destination B, color bit."""
    if len(words) != 64 or any(type(w) is not int or not 0 <= w <= 65535 for w in words):
        raise ValueError('sixteen complete four-WORD control rows required')
    channels = sum(constants[n]['value'] for n in ('BC0F_SRCA', 'BC0F_SRCB', 'BC0F_DEST'))
    checks = 0
    for color in range(16):
        for plane in range(4):
            word = words[4*color+plane]
            if word & 0xFF00 != channels:
                raise ValueError('control channel selection differs')
            for a, b, c in product((False, True), repeat=3):
                term = ''.join(name if value else 'N'+name
                               for name, value in zip('ABC', (a, b, c), strict=True))
                actual = bool(word & constants[term]['value'])
                expected = (b and not a) or (a and bool(color & (1 << plane)))
                if actual != expected:
                    raise ValueError('control minterm does not apply the selected color plane')
                checks += 1
    return {'color_rows': 16, 'plane_fields': 64, 'boolean_cases_checked': checks,
            'channels': ['BC0F_SRCA', 'BC0F_SRCB', 'BC0F_DEST'],
            'formula': '(B AND NOT A) OR (A AND selected_color_plane_bit)',
            'C_independent': True}


def reader_contract(text):
    """Match only the separately recognized source continuation, not raw bytes."""
    body = text.split('BlitPolygonMaskToBitplanes:', 1)[1].split('WaitPolygonBlitter:', 1)[0]
    lines = [line.split(';', 1)[0].strip() for line in body.splitlines()]
    operations = ['move.w $000C(a5),d0', 'andi.w #15,d0',
                  *['add.w d0,d0']*3,
                  'lea.l polygonPlaneBlitControls.l,a2', 'adda.w d0,a2']
    if not any(lines[i:i+len(operations)] == operations for i in range(len(lines))):
        raise ValueError('source selector operations differ; review native facts')
    if lines.count('move.w (a2)+,_custom+bltcon0.l') != 4:
        raise ValueError('four ordered control WORD reads required')
    events = [line for line in lines if line in {
        'move.w (a2)+,_custom+bltcon0.l', 'adda.w #$2000,a1'}]
    expected_events = ['move.w (a2)+,_custom+bltcon0.l',
                       *['adda.w #$2000,a1', 'move.w (a2)+,_custom+bltcon0.l']*3]
    if events != expected_events:
        raise ValueError('control reads/plane stride order differs')
    return {'selector_operations_matched': True, 'control_word_reads': 4,
            'destination_plane_stride': 0x2000,
            'listing_sha256': hashlib.sha256(text.encode()).hexdigest(),
            'limit': 'Source pattern requires separate byte-exact assembly proof'}


def audit(data, metadata, constants):
    if len(data) != 489472 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('pinned complete main member required')
    def owner(span):
        matches = [d for d in metadata['data_block_layouts']
                   if (d['source_start'], d['source_end']) == span]
        if len(matches) != 1:
            raise ValueError('exact existing bounded owner required')
        return matches[0]
    mapping, controls = owner(MAP_SPAN), owner(CONTROL_SPAN)
    if len(mapping['elements']) != 1 or len(controls['elements']) != 1:
        raise ValueError('whole existing array contracts required')
    a, b = mapping['elements'][0], controls['elements'][0]
    for element, count, stride in [(a, 32, 2), (b, 16, 8)]:
        if (element['kind'], element['offset'], element['array_count'],
            element['array_stride'], element['width']) != ('array', 0, count, stride, count*stride):
            raise ValueError('array extent or stride differs')
    binding = b.get('type_binding') or {}
    expected = {'name': 'PolygonPlaneControls', 'size': 8,
                'fields': [{'name': f'plane{p}Control', 'type': 'UWORD',
                            'offset': 2*p, 'size': 2} for p in range(4)]}
    if binding.get('record_contract') != expected:
        raise ValueError('original four-plane record contract differs')
    def words(span):
        return [int.from_bytes(data[i:i+2], 'big') for i in range(*span, 2)]
    colors = words(MAP_SPAN)
    if any(color >= 16 for color in colors):
        raise ValueError('initial style map exceeds sixteen color groups')
    return {'schema': 'foft-polygon-color-data-audit-v1', 'main_sha256': MAIN_SHA256,
            'source_spans': {'style_map': list(MAP_SPAN), 'controls': list(CONTROL_SPAN)},
            'existing_layout_ids': [mapping['layout_id'], controls['layout_id']],
            'style_entries': len(colors), 'initial_color_min': min(colors),
            'initial_color_max': max(colors),
            'effect_style_initial_colors': {str(i): colors[i] for i in (6, 16, 27, 30)},
            'record_field_presentation': binding.get('record_field_presentation') is True,
            'selector_arithmetic': {
                'input_word_patterns': 65536,
                'row_offsets': sorted({(word & 15)*8 for word in range(65536)}),
                'four_word_read_envelope': [0, 128],
                'scope': 'Conditional on separately checked AND15/three WORD doubles/ADDA.W; not IRQ stability'},
            'control_contract': control_contract(words(CONTROL_SPAN), constants),
            'limits': ['Initial authenticated data, not constant RAM or complete writer closure',
                       'Data truth table, not live Blitter ordering or visible palette output',
                       'Existing bounded owners only; no code or pointer discovery']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('member', 'metadata', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--listing', type=Path)
    parser.add_argument('--knowledge', type=Path,
                        default=Path('knowledge/amiga_ndk_includes_parsed.json'))
    args = parser.parse_args()
    result = audit(args.member.read_bytes(), json.loads(args.metadata.read_bytes()),
                   json.loads(args.knowledge.read_bytes())['constants'])
    if args.listing is not None:
        result['reader_source'] = reader_contract(args.listing.read_text())
    result['knowledge_sha256'] = hashlib.sha256(args.knowledge.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
