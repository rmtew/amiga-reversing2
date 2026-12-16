"""Normal client semantic saves, real native reconciliation, no history."""
import contextlib
import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

import pytest

from amiga_reversing.disasm import (
    c_backend,
    restoration_current,
    restoration_current_semantics,
)
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import source_definition_records as sr
from tests.restore_workflow.cases import clean_reopen_agreement, mutate, source, undo
from tests.restore_workflow.fixture import (
    ROOT,
    SOURCE,
    fresh_server,
    nominal_pair_metadata,
    project_fixture,
    real_server,
    watch_ordinary_work,
)
from tests.restore_workflow.run import Session

PAIR = {'name': 'Pair', 'size': 4, 'fields': [
    {'name': 'second', 'type': 'WORD', 'offset': 2, 'size': 2}]}


@pytest.mark.parametrize('dependency', ['nested', 'physical_field', 'bound_layout'])
def test_type_lane_refuses_dependent_ownership_that_has_not_been_qualified(dependency):
    before = json.loads(dc.canonical(nominal_pair_metadata()))
    after = json.loads(dc.canonical(before))
    after['custom_structs'][0]['fields'][0]['name'] = 'other'
    if dependency == 'nested':
        before['custom_structs'].append({'name': 'Container', 'fields': [{'struct': 'Pair'}]})
        after['custom_structs'].append({'name': 'Container', 'fields': [{'struct': 'Pair'}]})
    elif dependency == 'physical_field':
        before['seeded_entities'] = after['seeded_entities'] = [{'struct_name': 'Pair'}]
    else:
        before['data_block_layouts'] = after['data_block_layouts'] = [
            {'elements': [{'type_binding': {'bound_type_id': 'Pair'}}]}]
    with pytest.raises(ValueError, match='wider analysis required'):
        restoration_current_semantics._check_type_scope(before, after)


def test_unqualified_pointer_and_interior_label_refuse_before_publication():
    with project_fixture() as fixture, real_server() as origin:
        client = Session(origin, fixture)
        initial = client.call('state', migrate_current_definitions=True)
        before = source(client)
        with pytest.raises(AssertionError, match='pointer/nested'):
            mutate(client, 'target.custom_struct.add', {'name': 'Pointer', 'size': 4,
                'fields': [{'name': 'target', 'type': 'LONG', 'offset': 0, 'size': 4,
                            'value_kind': 'target_pointer'}]})
        assert client.ready()['revision'] == initial['revision']
        # A supported dispatch is not proof of admissibility. An interior
        # label needs control re-admission; do not persist an unrenderable IR.
        with pytest.raises(AssertionError,match='label splits an accepted instruction'):
            mutate(client,'target.code_label.add',{'hunk':0,'addr':1,'name':'interior'})
        assert client.ready()['revision']==initial['revision'] and source(client)==before
        # An actual instruction boundary remains supported, not blanket refused.
        added=mutate(client,'target.code_label.add',{'hunk':0,'addr':12,'name':'word_reader'})
        assert 'word_reader' in source(client)
        clean_reopen_agreement(client)
        rebuilt,_=c_backend.assemble_platform_source_text_with_c_backend('amiga-raw',source(client),project_root=ROOT)
        assert rebuilt==fixture['raw']
        undo(client,added['action'])
        assert client.ready()['revision'] == initial['revision']
        assert source(client) == before


def test_new_field_resolves_then_withdraws_previously_unknown_consumers_against_clean_analysis():
    fields = nominal_pair_metadata()
    fields['custom_structs'][0]['fields'] = []
    with project_fixture(source_path=SOURCE.with_name('reference-type.s'), metadata_fields=fields) as fixture, real_server() as origin:
        client = Session(origin, fixture)
        initial = client.call('state', migrate_current_definitions=True)
        baseline = source(client)
        assert 'Pair_second(a0)' not in baseline

        def edit(command, parameters):
            evidence = client.call('inspect', source_offset=0)
            return client.complete(client.call('interpret', expected_revision=evidence['revision'], command_id=command,
                context={'kind': 'target'}, parameters=parameters,
                evidence={'reason': 'Two existing WORD reads at offset two of the nominal input.',
                          'evidence_refs': [evidence['locator']['row_key']]}))

        def clean_agreement():
            current = restoration_current.open_current(fixture['root'], project_root=ROOT)
            saved = current.document()
            clean, artifact, _ = dc.migrate(fixture['original'], saved['policy'], member=fixture['target'],
                source_revision='independent-clean-control', load_address=0x1000, entry_address=0x1000,
                capture_source_definitions=True)
            with contextlib.closing(artifact):
                expected, _ = artifact.inline_source_text_with_profile()
            for key in ('source_selections', 'source_globals', 'source_presentation'):
                assert saved[key] == clean[key]
            actual = source(client)
            # The public normal exporter prepends its assembler profile header.
            assert actual.replace('\r\n', '\n').endswith(expected)
            rebuilt, _ = c_backend.assemble_platform_source_text_with_c_backend('amiga-raw', actual, project_root=ROOT)
            assert rebuilt == fixture['raw']

        added = edit('target.custom_struct_field.add',
                     {'struct_name': 'Pair', 'name': 'second', 'type': 'WORD', 'offset': 2, 'size': 2})
        assert source(client).count('Pair_second(a0)') == 2
        clean_agreement()
        removed = edit('target.custom_struct_field.remove', {'struct_name': 'Pair', 'offset': 2})
        assert 'Pair_second(a0)' not in source(client)
        clean_agreement()
        undo(client, removed['action'])
        assert source(client).count('Pair_second(a0)') == 2
        undo(client, added['action'])
        assert source(client) == baseline
        assert client.ready()['revision'] == initial['revision']


def test_normal_type_add_dependent_rename_remove_and_exact_inverse():
    with project_fixture() as fixture, real_server() as origin:
        session = Session(origin, fixture)
        initial = session.call('state', migrate_current_definitions=True)
        before = source(session)
        # The checkpoint and original are now the only authoring inputs.
        (fixture['root']/'target_metadata.json').unlink()
        (fixture['root']/'manual_actions.jsonl').write_text('history unavailable\n')
        # mutate's default evidence offset is 12 in the larger fixture.
        def edit(command, parameters):
            evidence = session.call('inspect', source_offset=0)
            return session.complete(session.call('interpret', expected_revision=evidence['revision'], command_id=command,
                context={'kind': 'target'}, parameters=parameters,
                evidence={'reason': 'Nominal record input and two ordinary reads.',
                          'evidence_refs': [evidence['locator']['row_key']]}))
        with watch_ordinary_work() as work:
            added = edit('target.custom_struct.add', PAIR)
            assert 'Pair_second' in source(session)
            renamed = edit('target.custom_struct_field.rename',
                           {'struct_name': 'Pair', 'offset': 2, 'name': 'other'})
            assert 'Pair_other' in source(session)
            removed = edit('target.custom_struct.remove', {'name': 'Pair'})
            assert 'Pair_other' not in source(session)
            for result in (removed, renamed, added):
                undo(session, result['action'])
            assert source(session) == before
            assert session.ready()['revision'] == initial['revision']
        assert not any(work.values()), work
        assert added['job']['reconciliation']['listing_rows_built'] == 0
        assert added['job']['reconciliation']['native_profile']['control_read_proof_passes'] == 0
        with fresh_server() as (reopened_origin, _):
            assert source(Session(reopened_origin, fixture)) == before


def test_native_reconciliation_matches_clean_source_decisions_and_refuses_indirect_control(tmp_path):
    with project_fixture() as fixture:
        policy = json.loads((fixture['root']/'target_metadata.json').read_text())
        doc, artifact, _ = dc.migrate(fixture['original'], policy, member=fixture['target'],
            source_revision='public-fixture', load_address=0x1000, entry_address=0x1000,
            capture_source_definitions=True)
        artifact.close()
        artifact, captured, _ = dc.reconcile_artifact(doc, fixture['original'])
        with contextlib.closing(artifact):
            repeated = sr.capture_source_definitions(doc, artifact, captured)
            assert repeated['source_selections'] == doc['source_selections']
            assert repeated['source_globals'] == doc['source_globals']
            assert artifact._definition_profile['listing_rows_built'] == 0
    original = tmp_path/'indirect.bin'
    original.write_bytes(bytes.fromhex('4e904e75'))  # jsr (a0); rts
    doc, artifact, _ = dc.migrate(original, {}, member='indirect', source_revision='public',
        load_address=0, entry_address=0, capture_source_definitions=True)
    artifact.close()
    with pytest.raises(ValueError, match='indirect control dependency'):
        dc.reconcile_artifact(doc, original)


def test_normal_propagation_preserves_comment_without_restarting_the_native_job():
    fields = nominal_pair_metadata()
    with project_fixture(source_path=SOURCE.with_name('reference-type.s'), metadata_fields=fields) as fixture, real_server() as origin:
        session = Session(origin, fixture)
        session.call('state', migrate_current_definitions=True)
        before = source(session)
        entered, release = Event(), Event()
        real_reconcile = dc.reconcile_artifact
        from amiga_reversing.tools import definition_routine_inputs as routines
        real_local = routines._native
        calls = []

        def gated(*args, _real=real_reconcile, **kwargs):
            calls.append(1)
            entered.set()
            assert release.wait(30)
            return _real(*args, **kwargs)

        def gated_local(*args, **kwargs):
            return gated(*args,_real=real_local,**kwargs)

        def rename(client, name):
            row = client.call('inspect', source_offset=0)
            return client.call('interpret', expected_revision=row['revision'],
                command_id='target.custom_struct_field.rename', context={'kind': 'target'},
                parameters={'struct_name': 'Pair', 'offset': 2, 'name': name},
                evidence={'reason': 'Change both nominal field readers.',
                          'evidence_refs': [row['locator']['row_key']]})

        with ThreadPoolExecutor(max_workers=2) as pool, patch.object(dc, 'reconcile_artifact', gated), \
                patch.object(routines,'_native',gated_local), watch_ordinary_work() as work:
            future = pool.submit(rename, session, 'background')
            try:
                assert entered.wait(30)
                foreground = Session(origin, fixture)
                running = foreground.call('state')
                assert running['ready'] is True and running['job']['status'] == 'running'
                assert foreground.call('inspect', source_offset=0)['revision'] == running['revision']
                annotation = mutate(foreground, 'comment.edit', {'text': 'Concurrent lexical work.'}, offset=0)
                assert 'Concurrent lexical work.' in source(foreground)
                dispatched = future.result(timeout=30)
                assert dispatched['pending'] is True and dispatched['saved'] is False
            finally:
                release.set()
            result = session.complete(future.result(timeout=30))
        assert len(calls) == 1
        assert not any(work.values()), work
        assert result['job']['discarded_work'] == result['job']['retried_work'] == 0
        assert result['job']['reconciled_components'] == 1
        text = source(session)
        assert 'Pair_background(a0)' in text and 'Concurrent lexical work.' in text
        assert result['job']['job_id'] == running['job']['job_id']
        with fresh_server() as (fresh_origin, _):
            reopened = Session(fresh_origin, fixture)
            assert source(reopened) == text
            undo(reopened, result['action'])
            assert 'Pair_second(a0)' in source(reopened)
            undo(reopened, annotation['action'])
            assert source(reopened) == before
