"""Versioned record presentation preserves checked static runtime scalar names."""
from dataclasses import replace
from types import SimpleNamespace

import pytest

from amiga_reversing.disasm.effective_metadata import _record_list_scalar_names
from tests.test_scoped_record_typed_names import leaves
from tests.test_disk_set_state import data_request, editable
from tests.test_scoped_record_arrays import metadata


def inputs():
    field, old = leaves()
    old = replace(old, name=None, struct_name=None, field_name=None,
                  field_type=None, c_type=None)
    labels = [SimpleNamespace(addr=0x1008, name='originalValue')]
    views = [dict(source_start=0, source_end=16, base_addr=0x1000)]
    return field, old, labels, views


def named(field, old, labels, views, **updates):
    return _record_list_scalar_names((field,), [old], SimpleNamespace(source_start=4),
        compatible_typed=True, runtime_labels=labels, runtime_views=views,
        preserve_runtime=True, **updates)[0]


def test_old_contract_stays_identical_and_new_contract_can_keep_root_name():
    field, old, labels, views = inputs()
    legacy = _record_list_scalar_names((field,), [old], SimpleNamespace(source_start=4),
        compatible_typed=True, runtime_labels=labels, runtime_views=views)
    assert legacy == (field,)
    assert named(field, old, labels, views) == replace(field, name='originalValue')
    root = _record_list_scalar_names((field,), [old], SimpleNamespace(source_start=8),
        compatible_typed=True, runtime_labels=labels, runtime_views=views, preserve_runtime=True)
    assert root == (replace(field, name='originalValue'),)
    assert labels[0].name == 'originalValue' and old.name is None


@pytest.mark.parametrize('change', ['missing', 'partial_view', 'different_source',
    'two_runtime', 'other_hunk', 'partial_scalar', 'pointer_field', 'incompatible_scalar',
    'partial_source_overlap', 'partial_runtime_overlap', 'local_label', 'long_name', 'overflow'])
def test_unknown_or_incompatible_mapping_does_not_guess_a_name(change):
    field, old, labels, views = inputs()
    if change == 'missing': views = []
    elif change == 'partial_view': views[0]['source_end'] = 9
    elif change == 'different_source': views.append(dict(source_start=16, source_end=32, base_addr=0x1000))
    elif change == 'two_runtime': views.append(dict(source_start=0, source_end=16, base_addr=0x2000))
    elif change == 'other_hunk': field = replace(field, hunk=1); old = replace(old, hunk=1)
    elif change == 'partial_scalar': old = replace(old, end=12)
    elif change == 'pointer_field': field = replace(field, value_kind='target_pointer')
    elif change == 'incompatible_scalar': old = replace(old, c_type='LONG')
    elif change == 'partial_source_overlap': views.append(dict(source_start=8, source_end=9, base_addr=0x1008))
    elif change == 'partial_runtime_overlap': views.append(dict(source_start=16, source_end=17, base_addr=0x1008))
    elif change == 'local_label': labels[0].name = '.local'
    elif change == 'long_name': labels[0].name = 'a'*64
    elif change == 'overflow': views[0]['base_addr'] = 0xfffffff8; labels[0].addr = 0x100000000
    assert named(field, old, labels, views) == field


@pytest.mark.parametrize('source_name', [None, 'differentSourceName'])
def test_competing_explicit_names_refuse_instead_of_choosing(source_name):
    field, old, labels, views = inputs()
    old = replace(old, name=source_name)
    if source_name is None: labels.append(SimpleNamespace(addr=0x1008, name='otherRuntimeName'))
    with pytest.raises(ValueError, match='ambiguous independent scalar names'):
        named(field, old, labels, views)


def test_scoped_record_roundtrip_preserves_root_interior_history_and_owner(tmp_path, monkeypatch):
    plain = [dict(hunk=0, addr=n, end=n+2, type='data', unit='word',
                  seed_origin='manual_analysis', review_status='seeded', citation='Independent scalar extent')
             for n in [4,6]]
    labels = [dict(addr=0x1000+n, name=name, seed_origin='manual_analysis',
                   review_status='seeded', citation='Existing runtime scalar name')
              for n,name in [(4,'originalCounter'),(6,'originalGrade')]]
    _, target, _, call = editable(tmp_path, monkeypatch, record_data=bytes(8),
        record_imports=plain, runtime_labels=labels)
    imported = (target/'analysis/main.target_metadata.json').read_bytes()
    ins = call('inspect', source_offset=4, end_offset=12, row_kind='data')
    call('interpret', **data_request(ins, 'range.data_block.layout.create',
                                    dict(name='records',default_unit='word')))
    ins = call('inspect', source_offset=4, end_offset=12, row_kind='data')
    saved = call('interpret', **data_request(ins, 'range.data_block.records.declare', dict(
        record_type='System', record_size=4, record_count=2, record_stride=4,
        field_presentation=True, fields=[dict(name=n,type='WORD',offset=i*2,size=2)
                                        for i,n in enumerate(['value','grade'])])))
    text = (target/'main.s').read_bytes()
    assert b'originalCounter:' in text and b'originalGrade:' in text
    binding = metadata(target)['data_block_layouts'][-1]['elements'][0]['type_binding']
    assert binding['record_preserve_runtime_scalar_names'] is True
    assert saved['verification']['media_exact'] and saved['verification']['all_placement_coverage']
    assert (target/'analysis/main.target_metadata.json').read_bytes() == imported
    undone = call('rollback', expected_revision=saved['revision'], action_id=saved['actions'][0]['action_id'])
    call('rollback', expected_revision=undone['revision'], action_id=saved['actions'][0]['action_id'], redo=True)
    assert (target/'main.s').read_bytes() == text
    assert metadata(target)['data_block_layouts'][-1]['elements'][0]['type_binding']==binding


@pytest.mark.parametrize('value', [False, 1, 'true'])
def test_runtime_name_contract_rejects_implicit_flag_values(value):
    from amiga_reversing.disasm.record_arrays import validate_record_array
    record = {'name':'Point','size':2,'fields':[{'name':'x','type':'WORD','offset':0,'size':2}]}
    element = {'kind':'array','offset':0,'width':2,'array_count':1,'array_stride':2,
               'type_binding':{'record_field_presentation':True,'record_preserve_scalar_names':True,
                               'record_preserve_runtime_scalar_names':value}}
    with pytest.raises(ValueError, match='runtime scalar names'):
        validate_record_array(element, record, {'source_start':0,'source_end':2})
