"""One shared role/width translation boundary, not separate workflow cases.

This matrix checks advertised catalog defaults and exact source extents only.
It does not claim that synthetic zero bytes are real pictures/audio/strings.
Native type/binding/rebuild semantics are exercised by the end-to-end cases.
"""
import pytest

from amiga_reversing.disasm.manual_action_catalog import (
    listing_catalog_manual_payload,
    listing_range_action_catalog,
    listing_range_catalog_manual_payload,
    listing_row_action_catalog,
)


def rows():
    return [{'kind': 'data', 'row_index': start//8, 'row_id': f'fixture-{start//8}', 'section_index': 0,
             'start_offset': start, 'end_offset': start+8, 'addr': start,
             'stable_key': f's0:{start:08X}:data', 'row_key': f's0:{start:08X}:data',
             'text': 'dc.b $00,$00,$00,$00,$00,$00,$00,$00', 'bytes': b'\0'*8,
             'opcode_or_directive': 'dc.b', 'operand_text': '$00,$00,$00,$00,$00,$00,$00,$00'}
            for start in (0, 8)]


CASES = [(scope, action['action_id'])
         for scope, actions in [('row', listing_row_action_catalog(rows()[0])),
                                ('range', listing_range_action_catalog(rows()))]
         for action in actions if action['action_id'].startswith(scope+'.seed.')]


@pytest.mark.parametrize(('scope', 'command_id'), CASES, ids=[command for _, command in CASES])
def test_role_alias_preserves_catalog_defaults_and_exact_source_extent(scope, command_id):
    source_rows = rows()
    if command_id.endswith('.code'):
        for row in source_rows:
            row['kind'] = 'instruction'
    catalog = listing_row_action_catalog(source_rows[0]) if scope == 'row' else listing_range_action_catalog(source_rows)
    action = next(a for a in catalog if a['action_id'] == command_id)
    parameters = {'name': 'fixture_data'} if 'name' in action['parameter_schema'].get('required', []) else {}
    if scope == 'row':
        kind, payload = listing_catalog_manual_payload(source_rows[0], command_id, parameters=parameters)
    else:
        actions = listing_range_catalog_manual_payload(source_rows, command_id, parameters=parameters)
        assert len(actions) == 1
        kind, payload = actions[0]
    assert kind == 'create_manual_seed'
    seed = payload['seed']
    defaults = action['parameters']
    assert seed['kind'] == defaults['seed_kind']
    assert seed['hunk'] == 0 and seed['addr'] == 0
    for field in ('unit', 'data_role', 'encoding'):
        if field in defaults:
            assert seed[field] == defaults[field]
    if seed['kind'] == 'data':
        assert seed['end'] == (8 if scope == 'row' else 16)


def test_range_translation_does_not_fill_an_inapplicable_gap():
    source_rows = rows()
    source_rows.insert(1, {**source_rows[0], 'kind': 'instruction', 'row_index': 1})
    source_rows[2] = {**source_rows[2], 'row_index': 2, 'start_offset': 16, 'end_offset': 24, 'addr': 16}
    actions = listing_range_catalog_manual_payload(source_rows, 'range.seed.data.word')
    assert [(value['seed']['addr'], value['seed']['end']) for _, value in actions] == [(0, 8), (16, 24)]


def test_range_note_owns_the_selection_not_one_row():
    actions = listing_range_catalog_manual_payload(rows(), 'range.review_note.add',
        parameters={'title': 'fixture selection', 'body': 'Two related rows.', 'tracking': 'note_only'})
    assert len(actions) == 1 and actions[0][0] == 'add_review_note'
    note = actions[0][1]['note']
    assert note['hunk'] == 0 and note['addr'] == 0 and note['end'] == 16
