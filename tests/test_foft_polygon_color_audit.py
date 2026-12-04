"""Data controls must preserve background outside A and set the selected plane."""
import json
from pathlib import Path

import pytest

from tools.foft_polygon_color_audit import control_contract


@pytest.fixture
def controls():
    constants = json.loads(Path('knowledge/amiga_ndk_includes_parsed.json').read_bytes())['constants']
    # Original-format channel/control words; no original game bytes are required.
    words = [0x0DFC if color & (1 << plane) else 0x0D0C
             for color in range(16) for plane in range(4)]
    return words, constants


def test_control_truth_table_preserves_background_and_replaces_color(controls):
    result = control_contract(*controls)
    assert result['boolean_cases_checked'] == 512
    assert result['C_independent']


@pytest.mark.parametrize('change', ['plane_order', 'channel', 'minterm', 'truncated'])
def test_incompatible_control_rows_are_rejected(controls, change):
    words, constants = controls
    if change == 'plane_order':
        words[4], words[5] = words[5], words[4]
    elif change == 'channel':
        words[0] ^= constants['BC0F_SRCA']['value']
    elif change == 'minterm':
        words[0] ^= constants['NANBNC']['value']
    else:
        words.pop()
    with pytest.raises(ValueError, match='control|complete'):
        control_contract(words, constants)


@pytest.mark.parametrize('change', [None, 'mask', 'width', 'reads', 'stride'])
def test_source_reader_contract_is_conservative(change):
    from tools.foft_polygon_color_audit import reader_contract
    lines = ['BlitPolygonMaskToBitplanes:', 'move.w $000C(a5),d0',
             'andi.w #15,d0', *['add.w d0,d0']*3,
             'lea.l polygonPlaneBlitControls.l,a2', 'adda.w d0,a2',
             'move.w (a2)+,_custom+bltcon0.l',
             *['adda.w #$2000,a1', 'move.w (a2)+,_custom+bltcon0.l']*3,
             'WaitPolygonBlitter:']
    text = '\n'.join(lines)
    if change == 'mask':
        text = text.replace('#15,d0', '#31,d0')
    elif change == 'width':
        text = text.replace('add.w d0,d0', 'add.l d0,d0', 1)
    elif change == 'reads':
        text = text.replace('move.w (a2)+,_custom+bltcon0.l', '', 1)
    elif change == 'stride':
        text = text.replace('#$2000,a1', '#$1000,a1', 1)
    if change is None:
        assert reader_contract(text)['control_word_reads'] == 4
    else:
        with pytest.raises(ValueError, match='operations|reads|stride'):
            reader_contract(text)
