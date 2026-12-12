"""Current definitions reuse the normal intent semantics, without history."""
import copy
import hashlib
import json
from contextlib import closing
from dataclasses import replace
from unittest.mock import patch

import pytest

from amiga_reversing.disasm import c_backend, effective_metadata, manual_actions
from amiga_reversing.disasm.binary_source import resolve_target_binary_source
from amiga_reversing.disasm.target_metadata import (
    TargetMetadata,
    target_metadata_json_payload,
)
from tests.restore_workflow.fixture import ROOT, project_fixture

IDENTITY = 'current_definition:'+'a'*64


def apply(fixture, metadata, command, parameters):
    source = resolve_target_binary_source(fixture['root'], ROOT)
    return effective_metadata.reduce_definition_type_intent(
        fixture['root'], metadata, command, parameters,
        binary_source=source, intent_identity=IDENTITY)


def test_current_type_create_change_remove_is_one_intent_without_replay_or_discovery():
    with project_fixture() as fixture:
        baseline = TargetMetadata.from_dict(json.loads((fixture['root']/'target_metadata.json').read_text()))
        original = copy.deepcopy(baseline)
        forbidden = AssertionError('current definitions must not load history or discover code')
        with (patch.object(manual_actions, '_project_actions', side_effect=forbidden),
              patch.object(effective_metadata, 'load_manual_projection', side_effect=forbidden),
              patch.object(effective_metadata, 'load_target_metadata', side_effect=forbidden),
              patch.object(c_backend, 'build_listing_artifact_profile_from_binary_source', side_effect=forbidden)):
            added, effect = apply(fixture, baseline, 'target.custom_struct.add', {
                'name': 'Pair', 'size': 4,
                'fields': [{'name': 'first', 'offset': 0, 'size': 2, 'type': 'WORD'},
                           {'name': 'second', 'offset': 2, 'size': 2, 'type': 'WORD'}]})
            assert added.custom_structs[0].citation == IDENTITY
            assert set(effect['changed_definition_fields']) == {'custom_structs'}
            assert effect['intent_reductions'] == 1 and effect['history_records_replayed'] == 0
            assert effect['changed_definition_fields']['custom_structs'] == target_metadata_json_payload(added)['custom_structs']
            assert effect['accepted_source_updated'] is False
            assert effect['requires_dependency_recomputation'] is True
            changed, _ = apply(fixture, added, 'target.custom_struct_field.rename',
                               {'struct_name': 'Pair', 'offset': 2, 'name': 'other'})
            assert [f.name for f in changed.custom_structs[0].fields] == ['first', 'other']
            removed, _ = apply(fixture, changed, 'target.custom_struct.remove', {'name': 'Pair'})
            assert removed == baseline
        assert baseline == original
        assert not (fixture['root']/'manual_actions.jsonl').exists()
        assert not (fixture['root']/'decision_journal.jsonl').exists()


def test_current_type_intent_refuses_missing_owner_wrong_identity_and_unqualified_family():
    with project_fixture() as fixture:
        baseline = TargetMetadata.from_dict(json.loads((fixture['root']/'target_metadata.json').read_text()))
        with pytest.raises(ValueError, match='does not exist'):
            apply(fixture, baseline, 'target.custom_struct.remove', {'name': 'Missing'})
        with pytest.raises(ValueError, match='command family'):
            apply(fixture, baseline, 'target.code.seed', {'hunk': 0, 'addr': 36})
        with pytest.raises(ValueError, match='immutable definition identity'):
            effective_metadata.reduce_definition_type_intent(
                fixture['root'], baseline, 'target.custom_struct.remove', {'name': 'Missing'},
                binary_source=resolve_target_binary_source(fixture['root'], ROOT), intent_identity='unbound')
        one, _ = apply(fixture, baseline, 'target.custom_struct.add', {'name': 'One', 'size': 2})
        two, _ = apply(fixture, one, 'target.custom_struct.add', {'name': 'Two', 'size': 2})
        with pytest.raises(ValueError, match='replace another owner'):
            apply(fixture, two, 'target.custom_struct.rename', {'previous_name': 'One', 'name': 'Two'})
        with pytest.raises(ValueError, match='does not exist'):
            apply(fixture, baseline, 'target.custom_struct.edit', {'name': 'Missing', 'size': 2})
        with pytest.raises(ValueError, match='field does not exist'):
            apply(fixture, one, 'target.custom_struct_field.edit',
                  {'struct_name': 'One', 'offset': 0, 'name': 'missing', 'type': 'WORD', 'size': 2})


def test_current_citation_marker_does_not_reinterpret_legacy_prefix():
    convert = effective_metadata._manual_custom_struct_to_metadata
    value = {'name': 'Pair', 'size': 4, 'fields': [], 'custom_struct_id': IDENTITY}
    assert convert(value).citation == 'manual_action_log:'+IDENTITY
    assert convert({**value, '_current_definition_intent': True}).citation == IDENTITY
    assert convert({**value, '_current_definition_intent': True}).source == 'current_definition'


def test_selected_definition_codec_matches_full_codec_without_copying_unrelated_fields():
    baseline = TargetMetadata(target_type='raw_binary', entry_register_seeds=())
    expected = target_metadata_json_payload(baseline)
    assert target_metadata_json_payload(baseline, selected_fields=('custom_structs', 'seeded_entities')) == {
        key: expected[key] for key in ('custom_structs', 'seeded_entities')}

    class Unrelated:
        def __deepcopy__(self, memo):
            raise AssertionError('unrelated definitions copied')

    guarded = replace(baseline, library=Unrelated())
    assert target_metadata_json_payload(guarded, selected_fields=('custom_structs',)) == {'custom_structs': ()}
    with pytest.raises(ValueError, match='selected metadata fields'):
        target_metadata_json_payload(baseline, selected_fields=('unknown',))


def test_current_field_rename_preserves_and_restores_its_explicit_leaf_consumer():
    with project_fixture() as fixture:
        baseline = TargetMetadata.from_dict(json.loads((fixture['root']/'target_metadata.json').read_text()))
        defined, _ = apply(fixture, baseline, 'target.custom_struct.add', {'name': 'Pair', 'size': 4,
            'fields': [{'name': 'first', 'offset': 0, 'size': 2, 'type': 'WORD'},
                       {'name': 'second', 'offset': 2, 'size': 2, 'type': 'WORD'}]})
        payload = json.loads(json.dumps(target_metadata_json_payload(defined)))
        payload['seeded_entities'] = [{'hunk': 0, 'addr': 30, 'end': 32, 'type': 'data',
            'name': 'second_value', 'unit': 'word', 'subtype': 'opaque_data',
            'struct_name': 'Pair', 'field_name': 'second', 'seed_origin': 'manual_analysis',
            'review_status': 'seeded', 'citation': 'Explicit independent leaf.'}]
        current = TargetMetadata.from_dict(payload)
        changed, effect = apply(fixture, current, 'target.custom_struct_field.rename',
                                {'struct_name': 'Pair', 'offset': 2, 'name': 'other'})
        assert set(effect['changed_definition_fields']) == {'custom_structs', 'seeded_entities'}
        assert changed.seeded_entities == (replace(current.seeded_entities[0], field_name='other'),)
        restored, _ = apply(fixture, changed, 'target.custom_struct_field.rename',
                             {'struct_name': 'Pair', 'offset': 2, 'name': 'second'})
        assert restored == current


def test_proposed_type_codec_is_admitted_by_existing_native_reference_and_rebuilds():
    """Independent reference work, never part of the proposal/edit function."""
    from amiga_reversing.disasm.oracle_compatibility import run_vasm_oracle
    from amiga_reversing.tools import definition_checkpoint as dc

    with project_fixture() as fixture:
        baseline = TargetMetadata.from_dict(json.loads((fixture['root']/'target_metadata.json').read_text()))
        candidate, effect = apply(fixture, baseline, 'target.custom_struct.add', {'name': 'Pair', 'size': 4,
            'fields': [{'name': 'first', 'offset': 0, 'size': 2, 'type': 'WORD'},
                       {'name': 'second', 'offset': 2, 'size': 2, 'type': 'WORD'}]})
        assert effect['accepted_source_updated'] is False
        _, artifact, _ = dc.migrate(fixture['original'], target_metadata_json_payload(candidate),
            member=fixture['target'], source_revision=IDENTITY, load_address=0x1000,
            entry_address=0x1000, capture_source_definitions=True)
        with closing(artifact):
            text, profile = artifact.inline_source_text_with_profile()
        assert 'Pair_second' in text
        rebuilt, _ = c_backend.assemble_platform_source_text_with_c_backend('amiga-raw', text, project_root=ROOT)
        assert rebuilt == fixture['raw']
        oracle = run_vasm_oracle(fixture['target'], project_root=ROOT,
                                 pre_rendered_source_text=text, pre_rendered_source_profile=profile)
        assert oracle['comparison_level'] == 'oracle.full_file_match'
        assert oracle['output_sha256'] == hashlib.sha256(fixture['raw']).hexdigest()
