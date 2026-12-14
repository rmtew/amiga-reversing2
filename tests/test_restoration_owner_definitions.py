"""Normal owner composition retains independent assertions without replay."""

import pytest

from amiga_reversing.disasm import restoration_current
from amiga_reversing.disasm import restoration_owner_definitions as owners
from tests.restore_workflow.cases import (
    clean_reopen_agreement,
    layouts,
    mutate,
    prepare_record,
    source,
    undo,
)
from tests.restore_workflow.fixture import (
    ROOT,
    project_fixture,
    real_server,
    watch_ordinary_work,
)
from tests.restore_workflow.run import Session


def test_normal_layout_create_change_remove_and_inverse_has_clean_reopen_agreement():
    with project_fixture() as fixture, real_server() as origin:
        client = Session(origin, fixture)
        initial = client.call('state', migrate_current_definitions=True)
        result = layouts(client)
        assert result['active']['same_engine_clean_source'] and result['removed']['fresh_reopen']
        assert client.ready()['revision'] == initial['revision']


def test_one_atomic_type_owner_binding_and_comment_batch_reopens_and_undoes_exactly():
    with project_fixture() as fixture, real_server() as origin:
        client = Session(origin, fixture)
        initial = client.call('state', migrate_current_definitions=True)
        before = source(client)
        row = client.call('inspect', source_offset=12)
        evidence = {'reason': 'Current producer points to [28,36), two four-byte rows and a WORD read at +2.',
                    'evidence_refs': [row['locator']['row_key']]}
        entries = [
            {'command_id': 'target.custom_struct.add', 'context': {'kind': 'target'},
             'parameters': {'name': 'Pair', 'size': 4, 'fields': [
                 {'name': 'first', 'type': 'WORD', 'offset': 0, 'size': 2},
                 {'name': 'second', 'type': 'WORD', 'offset': 2, 'size': 2}]}},
            {'command_id': 'target.data_block.layout.create', 'context': {'kind': 'target'},
             'parameters': {'layout_id': 'pairs', 'hunk': 0, 'source_start': 28, 'source_end': 36,
                            'name': 'record_pairs', 'default_unit': 'word'}},
            {'command_id': 'target.data_block.element.set', 'context': {'kind': 'target'},
             'parameters': {'layout_id': 'pairs', 'offset': 0, 'width': 8, 'kind': 'array',
                            'array_count': 2, 'array_stride': 4, 'binding_kind': 'custom_struct', 'type_id': 'Pair'}},
            {'command_id': 'comment.edit', 'context': row['commands']['context'],
             'parameters': {'text': 'One composed analysis slice.'}}]
        for entry in entries:
            entry['evidence'] = evidence
        with watch_ordinary_work() as work:
            result = client.complete(client.call('interpret_batch', expected_revision=initial['revision'], entries=entries))
        assert not any(work.values()), work
        assert len(result['actions']) == 1 and result['actions'][0]['atomic_entries'] == 4
        assert 'Pair_second(a0)' in source(client) and 'One composed analysis slice.' in source(client)
        clean_reopen_agreement(client)
        undo(client, result['actions'][0])
        assert source(client) == before
        assert client.ready()['revision'] == initial['revision']


def test_binding_retraction_preserves_independent_definitions_and_authored_comment():
    fields = {'seeded_entities': [{'hunk': 0, 'addr': 36, 'end': 40, 'type': 'data',
        'name': 'spare_values', 'unit': 'word', 'subtype': 'opaque_data',
        'seed_origin': 'manual_analysis', 'review_status': 'seeded', 'citation': 'Public independent assertion.'}]}
    with project_fixture(metadata_fields=fields) as fixture, real_server() as origin:
        client = Session(origin, fixture)
        client.call('state', migrate_current_definitions=True)
        before = source(client)
        before_policy = restoration_current.open_current(fixture['root'], project_root=ROOT).document()['policy']
        with watch_ordinary_work() as work:
            changes = prepare_record(client, watch_binding=True)
            assert 'Pair_second(a0)' in source(client)
            comment = mutate(client, 'comment.edit', {'text': 'Keep independent analysis.'}, offset=12)
            removed = mutate(client, 'target.data_block.layout.remove', {'layout_id': 'pairs'})
            text = source(client)
            assert 'Pair_second(a0)' not in text
            assert 'spare_values' in text and 'Keep independent analysis.' in text
            undo(client, removed['action'])
            assert 'Pair_second(a0)' in source(client)
        assert not any(work.values()), work
        clean_reopen_agreement(client)
        undo(client, comment['action'])
        for change in reversed(changes):
            undo(client, change['action'])
        assert source(client) == before
        current = restoration_current.open_current(fixture['root'], project_root=ROOT)
        from amiga_reversing.tools import definition_physical_policy as physical
        # The removed independent-storage projection is not the retained
        # canonical source/namespace authority with the same historical name.
        assert physical.require(current)['namespace_only'] is True
        document=current.document()
        assert owners.GROUP not in document
        assert document['policy']==before_policy


def test_owner_provenance_mismatch_and_code_overlap_refuse_without_commit():
    with project_fixture() as fixture, real_server() as origin:
        client = Session(origin, fixture)
        initial = client.call('state', migrate_current_definitions=True)
        with pytest.raises(AssertionError, match='intersects accepted code'):
            mutate(client, 'target.data_block.layout.create', {'layout_id': 'bad', 'hunk': 0,
                'source_start': 0, 'source_end': 4, 'name': 'bad', 'default_unit': 'word'})
        assert client.ready()['revision'] == initial['revision']
        created = mutate(client, 'target.data_block.layout.create', {'layout_id': 'pairs', 'hunk': 0,
            'source_start': 28, 'source_end': 36, 'name': 'pairs', 'default_unit': 'word'})
        current = restoration_current.open_current(fixture['root'], project_root=ROOT)
        document = current.document()
        document[owners.GROUP]['projected_sha256'] = '0'*64
        with pytest.raises(ValueError, match='independent data definitions'):
            owners.validate(document)
        document.pop(owners.GROUP)
        from amiga_reversing.disasm.binary_source import resolve_target_binary_source
        with pytest.raises(ValueError, match='imported owners lack'):
            owners.apply(document, fixture['root'], resolve_target_binary_source(fixture['root'], ROOT),
                'target.data_block.layout.remove', {'layout_id': 'pairs'},
                intent_identity='current_definition:'+current.revision)
        undo(client, created['action'])


@pytest.mark.parametrize('where', ['wire', 'independent'])
def test_owner_projector_refuses_unknown_source_defining_columns_in_its_families(where):
    from amiga_reversing.disasm.binary_source import resolve_target_binary_source
    with project_fixture() as fixture, real_server() as origin:
        client = Session(origin, fixture)
        client.call('state', migrate_current_definitions=True)
        current = restoration_current.open_current(fixture['root'], project_root=ROOT)
        document = current.document()
        rows = [{'hunk': 0, 'addr': 36, 'end': 40,
            'name': 'independent', 'unit': 'word', 'type': 'data', 'subtype': 'opaque_data',
            'seed_origin': 'manual_analysis', 'review_status': 'seeded', 'citation': 'Public control.',
            'future_source_definition': 'must not disappear'}]
        if where == 'wire':
            document['policy']['seeded_entities'] = rows
        else:
            document[owners.GROUP] = {'schema': owners.SCHEMA, 'input': document['input'],
                'backend_sha256': document['backend_sha256'],
                'projected_sha256': owners.fingerprint(document['policy']),
                'independent': {key: document['policy'].get(key, []) for key in owners.FAMILIES}}
            document[owners.GROUP]['independent']['seeded_entities'] = rows
        with pytest.raises(ValueError, match='unknown definition columns'):
            owners.apply(document, fixture['root'], resolve_target_binary_source(fixture['root'], ROOT),
                'target.data_block.layout.create', {'layout_id': 'pairs', 'hunk': 0,
                    'source_start': 28, 'source_end': 36, 'name': 'pairs', 'default_unit': 'word'},
                intent_identity='current_definition:'+current.revision)
        assert client.ready()['revision'] == current.revision


@pytest.mark.parametrize(('count', 'stride'), [(3, 4), (2, 2), (1, 4)])
def test_invalid_dense_record_geometry_is_not_silently_admitted_as_raw_data(count, stride):
    with project_fixture() as fixture, real_server() as origin:
        client = Session(origin, fixture)
        client.call('state', migrate_current_definitions=True)
        changes = prepare_record(client)
        revision = client.ready()['revision']
        before = source(client)
        with pytest.raises(AssertionError, match='record.*(extent|stride)'):
            mutate(client, 'target.data_block.element.set', {'layout_id': 'pairs',
                'offset': 0, 'width': 8, 'kind': 'array', 'array_count': count, 'array_stride': stride,
                'binding_kind': 'custom_struct', 'type_id': 'Pair'})
        assert client.ready()['revision'] == revision
        assert source(client) == before
        for change in reversed(changes):
            undo(client, change['action'])
