"""Optional converged-input queries refuse stale or uncomputed model snapshots."""
from types import SimpleNamespace

import pytest

from amiga_reversing.disasm import restoration_current as current
from amiga_reversing.tools import definition_checkpoint as dc


@pytest.fixture
def subject(monkeypatch):
    monkeypatch.setattr(current, '_instruction', lambda owner, offset: {})
    policy = {'entry_register_seeds': []}
    group = {'schema': 'restore-source-dependencies-v1', 'input': {'sha256': 'input'},
        'backend_sha256': 'engine', 'policy_sha256': dc.sha(dc.canonical(policy)),
        'rows': [{'kind':11, 'section':0, 'consumer':2, 'register_index':2,
                  'result_name':'Pair', 'pointer_value_known':1, 'has_source_root':0,
                  'target_section':0, 'target':12, 'array_count':1, 'array_index':0, 'byte_cursor':0}]}
    values = {'source_dependencies':group,'policy/entry_register_seeds':[], 'policy/entry_comments':[{'comment':'Kept.'}]}
    owner = SimpleNamespace(revision='revision', manifest={'header': {'input':group['input'],'backend_sha256':'engine'},
        'groups':{'source_dependencies':{'path':['source_dependencies']},
                  'policy/entry_register_seeds':{'path':['policy','entry_register_seeds']},
                  'policy/entry_comments':{'path':['policy','entry_comments']}}}, value=values.__getitem__)
    monkeypatch.setattr(current, '_revision', lambda owner: {'revision':owner.revision})
    return owner, group


def test_nominal_type_does_not_establish_a_physical_pointee(subject):
    owner, group = subject
    result = current._observed_inputs(owner, {'source_offset':2})
    assert result['available']
    assert result['items'][0]['struct_name']=='Pair'
    assert result['items'][0]['source_target'] is None
    group['rows'][0]['has_source_root']=1
    assert current._observed_inputs(owner, {'source_offset':2})['items'][0]['source_target']['source_offset']==12
    assert not current._observed_inputs(owner, {'source_offset':4})['available']


@pytest.mark.parametrize('change', ['policy','input','engine','schema','scoped','composed'])
def test_changed_or_uncomputed_inputs_are_not_presented_as_unknown_values(subject, change):
    owner, group = subject
    if change=='policy': group['policy_sha256']='stale'
    elif change=='input': group['input']={'sha256':'other'}
    elif change=='engine': group['backend_sha256']='other'
    elif change=='schema': group['schema']='other'
    elif change=='scoped': owner.manifest['groups']['source_record_views']={'path':['source_record_views']}
    else: group['observed_inputs_unavailable']='Not recomputed.'
    result = current._observed_inputs(owner, {'source_offset':2})
    assert not result['available'] and result['items']==[] and result['reason']


def test_conflicting_recorded_inputs_refuse(subject):
    owner, group = subject
    group['rows'].append({**group['rows'][0], 'result_name':'Other'})
    with pytest.raises(ValueError, match='ambiguous'):
        current._observed_inputs(owner, {'source_offset':2})
