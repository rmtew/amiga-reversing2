"""Current data edits cannot hide existing ownership behind an interior start."""
from dataclasses import replace
from types import SimpleNamespace

import pytest

from amiga_reversing.disasm.restoration_definition_intents import _data_scope
from amiga_reversing.disasm.target_metadata import (
    SeededEntityMetadata,
    TargetMetadataReviewStatus,
    TargetMetadataSeedOrigin,
)


def entity(**changes):
    return SeededEntityMetadata(addr=12, end=20, seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED, citation='Synthetic owner.', **changes)


def test_same_owner_primitive_or_text_change_is_supported():
    from amiga_reversing.disasm.manual_action_catalog import (
        target_catalog_manual_payload,
    )
    row = entity()
    metadata = SimpleNamespace(seeded_entities=[row])
    _, payload = target_catalog_manual_payload('target.data.seed', {'hunk':0, 'addr':12, 'end':20, 'unit':'word', 'name':'values'})
    assert payload['seed']['data_role'] == 'raw'
    _data_scope(metadata, replace(row, subtype=payload['seed']['data_role']))
    _data_scope(metadata, replace(row, subtype='string', name='text'))
    _data_scope(metadata, replace(row, end=24, unit='long'))
    _data_scope(metadata, replace(row, addr=20, end=24))


@pytest.mark.parametrize('changes', [{'subtype':'sound_sample'}, {'subtype':'sprite'},
    {'subtype':'bitmap'}, {'subtype':'opaque_data'}, {'struct_name':'Pair'},
    {'field_name':'second'}, {'pointer_struct':'Pair'}])
def test_protected_owner_refuses_both_head_and_interior_changes(changes):
    row = entity(**changes)
    metadata = SimpleNamespace(seeded_entities=[row])
    for offset in (12, 14):
        with pytest.raises(ValueError, match='structured or intentional asset'):
            _data_scope(metadata, replace(entity(), addr=offset, end=offset+2))
    with pytest.raises(ValueError, match='structured or intentional asset'):
        _data_scope(SimpleNamespace(seeded_entities=[]), row)


def test_primitive_edit_may_not_absorb_an_independent_owner():
    with pytest.raises(ValueError, match='overlapping current data assertion'):
        _data_scope(SimpleNamespace(seeded_entities=[entity()]), replace(entity(), addr=10, end=16))
