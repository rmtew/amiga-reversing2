"""A fresh exact-key candidate index preserves scalar-name decisions."""
from dataclasses import replace
from types import SimpleNamespace

import pytest

from amiga_reversing.disasm import effective_metadata as em
from amiga_reversing.disasm.target_metadata import SeededEntityMetadata


def entity(**overrides):
    return SeededEntityMetadata.from_dict({
        'addr': 2, 'end': 4, 'hunk': 0, 'type': 'data', 'unit': 'word',
        'seed_origin': 'manual_analysis', 'review_status': 'seeded',
        'citation': 'synthetic exact scalar', **overrides,
    })


def field():
    return entity(name='Record_field', struct_name='Record', field_name='field',
                  field_type='WORD', c_type='WORD', value_kind='scalar')


def outcome(originals, *, indexed, **options):
    kwargs = dict(options)
    if indexed:
        kwargs['original_index'] = em._record_scalar_name_index(originals)
    try:
        value = em._record_list_scalar_names((field(),), originals,
                                            SimpleNamespace(source_start=0), **kwargs)
        return ('ok', value)
    except ValueError as error:
        return ('refused', str(error))


@pytest.mark.parametrize('change', [
    {}, {'hunk': 1}, {'addr': 1}, {'end': 3}, {'unit': 'byte'},
    {'type': 'code'}, {'subtype': 'opaque_data'}, {'end': None},
    {'field_name': 'other'}, {'struct_name': 'Other'}, {'value_kind': 'scalar'},
])
def test_exact_index_matches_linear_candidates_without_widening(change):
    originals = [entity(name='kept', **change), entity(addr=20, end=22, name='unrelated')]
    assert outcome(originals, indexed=True) == outcome(originals, indexed=False)
    if not change:
        assert outcome(originals, indexed=True)[1][0].name == 'kept'


def test_duplicates_and_ambiguity_retain_every_original_and_order():
    first = entity(name='one')
    second = replace(first, citation='independent second witness')
    index = em._record_scalar_name_index([first, second])
    assert index[(0, 2, 4, 'word')] == (first, second)
    assert index[(0, 2, 4, 'word')][0] is first
    assert outcome([first, second], indexed=True) == outcome([first, second], indexed=False)
    ambiguous = [first, replace(second, name='two')]
    assert outcome(ambiguous, indexed=True) == outcome(ambiguous, indexed=False)
    assert outcome(ambiguous, indexed=True)[0] == 'refused'


@pytest.mark.parametrize('compatible', [False, True])
def test_compatible_typed_identity_keeps_the_existing_opt_in(compatible):
    original = replace(field(), name='typedName', field_type='/WORD', c_type='/WORD')
    assert outcome([original], indexed=True, compatible_typed=compatible) == outcome(
        [original], indexed=False, compatible_typed=compatible)
    expected = 'typedName' if compatible else 'Record_field'
    assert outcome([original], indexed=True, compatible_typed=compatible)[1][0].name == expected


def test_runtime_name_transfer_and_ambiguity_keep_existing_checks():
    options = dict(preserve_runtime=True,
                   runtime_labels=[SimpleNamespace(addr=0x1002, name='runtimeName')],
                   runtime_views=[dict(source_start=0, source_end=16, base_addr=0x1000)])
    originals = [entity()]
    assert outcome(originals, indexed=True, **options) == outcome(originals, indexed=False, **options)
    assert outcome(originals, indexed=True, **options)[1][0].name == 'runtimeName'
    originals = [entity(name='otherName')]
    assert outcome(originals, indexed=True, **options) == outcome(originals, indexed=False, **options)
    assert outcome(originals, indexed=True, **options)[0] == 'refused'


def test_index_is_built_from_each_new_input_and_metadata_rejects_malformed_keys():
    first = [entity(name='first')]
    second = [entity(name='second')]
    assert outcome(first, indexed=True)[1][0].name == 'first'
    assert outcome(second, indexed=True)[1][0].name == 'second'
    with pytest.raises(AssertionError):
        entity(unit=['not', 'a', 'unit'])
