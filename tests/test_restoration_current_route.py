"""Opt-in current state uses the user's normal CLI, never an alternate client."""
import json
import subprocess
from unittest.mock import patch

import pytest

from amiga_reversing.disasm import c_backend
from amiga_reversing.tools import definition_checkpoint as dc
from tests.restore_workflow.cases import (
    browse,
    comments,
    frozen_export,
    independent_rebuild,
    mutate,
    references,
    source,
)
from tests.restore_workflow.fixture import (
    ROOT,
    project_fixture,
    real_server,
    watch_ordinary_work,
)
from tests.restore_workflow.run import Session


def admitted(session):
    result = session.call('state', migrate_current_definitions=True)
    assert result['authority'] == 'current_definitions_review_v1'
    assert result['admission']['one_time_history_read'] is True
    return result


def test_shared_label_catalog_rename_fresh_reopen_inverse_and_stale_refusal():
    from urllib.parse import urlencode

    from amiga_reversing.disasm.restoration_client import RestorationClient
    from tests.restore_workflow.cases import rename
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        admitted(session)
        before = source(session)
        inspected = session.call('inspect', source_offset=28, row_kind='label')
        client = RestorationClient(origin)
        client.call(fixture['target'], 'state')
        url = '/api/projects/'+fixture['target']+'/commands?'+urlencode({
            'context': 'row', 'locator': json.dumps(inspected['locator'])})
        catalog = client._request(url)['data']
        assert next(c for c in catalog['commands'] if c['command_id']=='label.rename')['enabled']
        assert rename(session)['exact_inverse']
        assert source(session) == before
        mutate(session, 'comment.edit', {'text': 'A newer revision.'}, offset=12)
        with pytest.raises(AssertionError, match='stale_revision'):
            session.call('interpret', expected_revision=inspected['revision'], command_id='label.rename',
                         context=inspected['commands']['context'], parameters={'name':'stale_name'},
                         evidence={'reason':'Old inspected label.', 'evidence_refs':[inspected['locator']['row_key']]})
        assert 'stale_name' not in source(session) and 'A newer revision.' in source(session)


def test_rename_keeps_comments_owned_by_source_and_runtime_declarations():
    from amiga_reversing.disasm import restoration_current
    from amiga_reversing.disasm.target_metadata import (
        AbsoluteCodeLabelMetadata,
        SeededCodeLabelMetadata,
        TargetMetadata,
        TargetMetadataReviewStatus,
        TargetMetadataSeedOrigin,
        target_metadata_json_payload,
    )
    from tests.restore_workflow.cases import clean_reopen_agreement, undo
    fields = target_metadata_json_payload(TargetMetadata(target_type='raw_binary', entry_register_seeds=(),
        seeded_code_labels=(SeededCodeLabelMetadata(addr=0, hunk=0, name='fixture_entry', comment='Entry explanation.', seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
            review_status=TargetMetadataReviewStatus.SEEDED, citation='Public fixture.'),),
        absolute_code_labels=(AbsoluteCodeLabelMetadata(addr=0x101c, name='original_data', comment='Data explanation.', seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
            review_status=TargetMetadataReviewStatus.SEEDED, citation='Public fixture.'),)))
    with project_fixture(metadata_fields=fields) as fixture, real_server() as origin:
        session = Session(origin, fixture)
        admitted(session)
        before = source(session)
        for offset, name, family, comment in [(0, 'named_entry', 'seeded_code_labels', 'Entry explanation.'),
                (28, 'named_data', 'absolute_code_labels', 'Data explanation.')]:
            changed = mutate(session, 'label.rename', {'name':name}, offset=offset, row_kind='label')
            doc = restoration_current.open_current(fixture['root'], project_root=ROOT).document()
            assert next(r for r in doc['policy'][family] if r['name']==name)['comment'] == comment
            clean_reopen_agreement(session)
            undo(session, changed['action'])
            assert source(session) == before


def test_normal_admitted_browse_comment_frozen_export_and_source_rebuild(tmp_path):
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        admitted(session)
        # One-time migration may read history. Ordinary work has no access to
        # any old metadata, history, package or native discovery constructor.
        (fixture['root']/'target_metadata.json').unlink()
        (fixture['root']/'manual_actions.jsonl').write_text('unavailable old history\n')
        (fixture['root']/'decision_journal.jsonl').write_text('unavailable old decisions\n')
        with patch.object(dc, 'open_artifact', side_effect=AssertionError('ordinary native discovery')):
            browse(session)
            comments(session)
            frozen_export(session)
            # Source-only proof; normal verify/review is still a required red.
            text = source(session)
            rebuilt, _ = c_backend.assemble_platform_source_text_with_c_backend('amiga-raw', text, project_root=ROOT)
            assert rebuilt == fixture['raw']
            (tmp_path/'out.s').write_text(text)
            subprocess.run([str(ROOT/'tools/vasmm68k_mot.exe'), '-Fbin', '-quiet', '-o', str(tmp_path/'out.bin'), str(tmp_path/'out.s')], check=True, capture_output=True)
            assert (tmp_path/'out.bin').read_bytes() == fixture['raw']
        assert (fixture['root']/'manual_actions.jsonl').read_text() == 'unavailable old history\n'


def test_normal_current_stale_save_and_wrong_same_size_original_refuse():
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        initial = admitted(session)
        inspected = session.call('inspect', section_index=0, source_offset=12)
        mutate(session, 'comment.edit', {'text': 'Keep this accepted annotation.'}, offset=12)
        with pytest.raises(AssertionError, match='stale_revision'):
            session.call('interpret', expected_revision=initial['revision'], command_id='comment.edit',
                         context=inspected['commands']['context'], parameters={'text': 'stale'},
                         evidence={'reason': 'stale test', 'evidence_refs': [inspected['locator']['row_key']]})
        assert 'Keep this accepted annotation.' in source(session)
        original = fixture['original'].read_bytes()
        fixture['original'].write_bytes(bytes([original[0]^1])+original[1:])
        with pytest.raises(AssertionError, match='original input bytes'):
            session.call('state')
        fixture['original'].write_bytes(original)
        assert 'Keep this accepted annotation.' in source(session)


def test_legacy_export_never_silently_ignores_frozen_revision():
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        session.ready()
        with pytest.raises(AssertionError, match='refusing to export mutable HEAD'):
            session.call('export', revision=session.ready()['revision'])
        assert not (fixture['root']/'.restore-current').exists()


def test_current_binding_change_and_unsupported_mutation_do_not_fall_back():
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        state = admitted(session)
        # Code seeding is now retained and implemented. This request must
        # still refuse its missing current source evidence, without falling back.
        with pytest.raises(AssertionError, match='requires current source evidence'):
            session.call('interpret', expected_revision=state['revision'],
                         command_id='target.code.seed', context={'kind': 'target'},
                         parameters={'hunk': 0, 'addr': 36})
        assert not (fixture['root']/'manual_actions.jsonl').exists()
        path = fixture['root']/'source_binary.json'
        descriptor = json.loads(path.read_text())
        descriptor['load_address'] += 2
        descriptor['entrypoint'] += 2
        path.write_text(json.dumps(descriptor))
        with pytest.raises(AssertionError, match='binding changed'):
            session.call('state')


def test_normal_current_asset_package_uses_same_native_transport_without_discovery(tmp_path):
    from amiga_reversing.disasm.source_package import validate_source_package
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        admitted(session)
        with watch_ordinary_work() as work:
            result = session.call('export', binary_assets=True, minimum_asset_size=1)
        assert not any(work.values())
        files = validate_source_package(result['package'])
        source_file = result['package']['manifest']['source']
        assert files[source_file].decode() == result['source_text']
        for name, data in files.items():
            path = tmp_path/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        rebuilt, _ = c_backend.assemble_platform_source_text_with_c_backend(
            'amiga-raw', result['source_text'], project_root=ROOT)
        assert rebuilt == fixture['raw']
        subprocess.run([str(ROOT/'tools/vasmm68k_mot.exe'), '-Fbin', '-quiet',
                        '-o', str(tmp_path/'out.bin'), str(tmp_path/source_file)],
                       cwd=tmp_path, check=True, capture_output=True)
        assert (tmp_path/'out.bin').read_bytes() == fixture['raw']


def test_current_normal_verify_and_review_pin_source_without_old_history():
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        admitted(session)
        (fixture['root']/'target_metadata.json').unlink()
        (fixture['root']/'manual_actions.jsonl').write_text('unavailable old history\n')
        (fixture['root']/'decision_journal.jsonl').write_text('unavailable old decisions\n')
        with patch.object(dc, 'open_artifact', side_effect=AssertionError('verification rediscovered source')):
            result = independent_rebuild(session)
        assert result['old_receipt_refused'] and result['matching_receipt_accepted']
        assert result['native_byte_exact'] and result['vasm_byte_exact']


@pytest.mark.parametrize(('query', 'message'), [
    ({'kind': 'references', 'source_offset': -1}, 'coordinates'),
    ({'kind': 'references', 'source_offset': None}, 'coordinates'),
    ({'kind': 'references', 'symbol': None}, 'symbol'),
    ({'kind': 'references', 'source_offset': 12, 'unrecognized_filter': True}, 'unsupported'),
    ({'kind': 'references', 'source_offset': 12, 'direction': 'arbitrary'}, 'direction'),
    ({'kind': 'instructions', 'source_offset': 20, 'end_offset': 18}, 'half-open'),
    ({'kind': 'instructions', 'source_offset': 0, 'end_offset': 44, 'section_index': 1}, 'half-open'),
])
def test_current_query_does_not_silently_ignore_invalid_scope(query, message):
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        admitted(session)
        with pytest.raises(AssertionError, match=message):
            session.call('query', **query)


@pytest.mark.parametrize(('key', 'value'), [('address_model', 'local_offset'), ('code_start_offset', 2)])
def test_current_rejects_unrepresented_source_context_before_discovery(key, value):
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        descriptor = fixture['root']/'source_binary.json'
        previous = descriptor.read_text()
        changed = json.loads(previous)
        changed[key] = value
        if key == 'code_start_offset':
            changed['entrypoint'] = changed['load_address'] + value
        descriptor.write_text(json.dumps(changed))
        with (patch.object(dc, 'migrate', side_effect=AssertionError('must refuse before admission')),
              pytest.raises(AssertionError, match='raw address context')):
            session.call('state', migrate_current_definitions=True)
        descriptor.write_text(previous)
        admitted(session)
        descriptor.write_text(json.dumps(changed))
        with pytest.raises(AssertionError, match='raw address context'):
            session.call('state')


@pytest.mark.parametrize('current', [False, True])
def test_normal_reference_symbol_pages_and_stale_cursor(current):
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        if current:
            admitted(session)
        else:
            session.ready()
        result = references(session)
        assert result['multi_hit']['same_revision_distinct_pages']
        assert result['multi_hit']['stale_cursor_refused']
        assert result['multi_hit']['symbol_equals_exact_offset']


def test_source_reference_index_never_promotes_fact_anchors_or_unknown_pointees():
    from amiga_reversing.disasm.restoration_current import _source_references

    class Source:
        manifest = {'groups': {}}  # No accepted owner/reference policy in this fixture.
        def _iter_rows(self, name):
            if name == 'source_selections':
                yield {'kind': 'relocation_anchor', 'section_index': 0, 'source_offset': 0}
                yield {'kind': 'bytes', 'section_index': 0, 'source_offset': 2}
                yield {'kind': 'instruction', 'section_index': 0, 'source_offset': 4,
                       'instruction_definition': {'symbol_accesses': [
                           {'symbol_name': 'Pair_second', 'has_target': 0}]}}
            elif name != 'source_globals/expressions':
                raise AssertionError('a source query must not classify raw fact records')

    rows = list(_source_references(Source()))
    assert len(rows) == 1 and rows[0]['source_offset'] == 4
    assert rows[0]['symbol'] == 'Pair_second'
    assert rows[0]['target_section_index'] is rows[0]['target_offset'] is None
