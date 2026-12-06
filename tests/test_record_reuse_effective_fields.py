"""Bounded declaration reuse compares accepted effective fields, retaining imports."""
from dataclasses import asdict, replace

import pytest

from amiga_reversing.disasm.effective_metadata import _apply_manual_seed_projection
from amiga_reversing.disasm.manual_actions import load_manual_projection
from amiga_reversing.disasm.target_metadata import (
    CustomStructFieldMetadata, CustomStructMetadata, TargetMetadata,
    TargetMetadataSeedOrigin, TargetMetadataReviewStatus,
)


@pytest.mark.parametrize('change', ['rename', 'replace', 'remove'])
@pytest.mark.parametrize('stale', [False, True])
def test_record_reuse_checks_effective_fields_and_preserves_provenance(tmp_path, change, stale):
    prior = CustomStructMetadata(
        name='Voice', size=4, citation='original import', source='import',
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        fields=(CustomStructFieldMetadata(name='old_phase', type='word', offset=0, size=2),
                CustomStructFieldMetadata(name='reserved', type='word', offset=2, size=2)))
    projection = load_manual_projection(tmp_path)
    kwargs = {}
    expected = asdict(prior)
    if change == 'rename':
        kwargs['renamed_custom_struct_fields'] = ({'struct_name': 'Voice', 'offset': 0, 'name': 'phase'},)
        expected['fields'][0]['name'] = 'phase'
    elif change == 'replace':
        kwargs['custom_struct_fields'] = ({'struct_name': 'Voice', 'offset': 0,
                                          'name': 'phase', 'type': 'UWORD', 'size': 2},)
        expected['fields'][0].update(name='phase', type='UWORD')
    else:
        kwargs['removed_custom_struct_fields'] = ({'struct_name': 'Voice', 'offset': 2},)
        expected['fields'] = expected['fields'][:1]
    declaration = asdict(prior) if stale else expected
    declaration = {**declaration, 'bounded_record_declaration': True, 'custom_struct_id': 'new'}
    projection = replace(projection, custom_structs=(declaration,), **kwargs)
    metadata = TargetMetadata(target_type='program', entry_register_seeds=(), custom_structs=(prior,))
    if stale:
        with pytest.raises(ValueError, match='conflicts with existing custom type'):
            _apply_manual_seed_projection(tmp_path, metadata, projection=projection)
        return
    result = _apply_manual_seed_projection(tmp_path, metadata, projection=projection)
    assert len(result.custom_structs) == 1
    assert asdict(result.custom_structs[0]) == expected
    assert metadata.custom_structs == (prior,)
