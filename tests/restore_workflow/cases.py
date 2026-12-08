"""Assertions over the normal client protocol, shared by old/new implementations.

No private workbench commands are accepted as a substitute. A refusal is a red
case with its exact returned reason, never an omitted interaction.
"""
import hashlib
import time
from unittest.mock import patch

from amiga_reversing.disasm.manual_action_catalog import target_action_catalog
from tests.restore_workflow.fixture import (
    SOURCE,
    fresh_server,
    project_fixture,
    watch_ordinary_work,
)


class ContractFailure(AssertionError):
    def __init__(self, reason, evidence):
        super().__init__(reason)
        self.evidence = evidence


class OperationRefusal(AssertionError):
    def __init__(self, message, payload):
        super().__init__(message)
        self.payload = payload


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def source(session):
    result = session.call('export')
    check(isinstance(result.get('source_text'), str), 'export did not supply source_text')
    return result['source_text']


def clean_reopen_agreement(session):
    """Independent full-analysis oracle, off the timed authoring path."""
    import contextlib
    import json

    from amiga_reversing.disasm import restoration_current
    from amiga_reversing.disasm.binary_source import resolve_target_binary_source
    from amiga_reversing.disasm.effective_metadata import effective_metadata_text
    from amiga_reversing.tools import definition_checkpoint as dc
    from tests.restore_workflow.fixture import ROOT, fresh_server

    expected = source(session)
    current = session.ready().get('authority') == 'current_definitions_review_v1'
    document = (restoration_current.open_current(session.fixture['root'], project_root=ROOT).document()
                if current else None)
    policy = (document['policy'] if current else json.loads(effective_metadata_text(
        session.fixture['root'], binary_source=resolve_target_binary_source(session.fixture['root'], ROOT))))
    clean, artifact, _ = dc.migrate(session.fixture['original'], policy, member=session.fixture['target'],
        source_revision='independent-workflow-control', load_address=0x1000, entry_address=0x1000,
        capture_source_definitions=True)
    with contextlib.closing(artifact):
        text, _ = artifact.inline_source_text_with_profile()
    check(expected.replace('\r\n', '\n').endswith(text), 'saved source differs from independent clean analysis')
    if current:
        for name in ('source_globals', 'source_selections', 'source_presentation'):
            check(document[name] == clean[name], 'saved '+name+' differs from clean analysis')
    with fresh_server() as (origin, _):
        reopened = type(session)(origin, session.fixture)
        check(source(reopened) == expected, 'fresh reopen lost source or ownership semantics')
        session.requests.extend(reopened.requests)
    return {'same_engine_clean_source': True, 'fresh_reopen': True,
            'optional_full_diagnostics_parity': 'not_claimed'}


def mutate(session, command_id, parameters, *, offset=None, row_kind=None, wait_ready=True):
    if offset is None:
        command = next(c for c in target_action_catalog() if c['action_id'] == command_id)
        context = command['target_context']
        evidence = session.call('inspect', section_index=0, source_offset=12)
    else:
        evidence = session.call('inspect', section_index=0, source_offset=offset,
                                **({'row_kind': row_kind} if row_kind else {}))
        command = next((c for c in evidence['commands']['commands'] if c['command_id'] == command_id), None)
        check(command is not None, f'normal catalog does not expose {command_id}')
        context = command['target_context']
    result = session.call('interpret', expected_revision=evidence['revision'],
                          command_id=command_id, context=context, parameters=parameters,
                          evidence={'reason': 'Public fixture producer and consumer at exact source coordinates.',
                                    'evidence_refs': [evidence['locator']['row_key']]})
    if wait_ready:
        result = session.complete(result)
        session.ready()
    return result


def undo(session, action):
    result = session.call('rollback', expected_revision=session.ready()['revision'],
                          action_id=action['action_id'])
    session.ready()
    return result


def references(session):
    observed = {}
    for offset, reader in ((28, 0), (36, 4), (40, 8), (22, 14)):
        result = session.call('query', kind='references', section_index=0,
                              source_offset=offset, direction='incoming')
        check(any(r['source_offset'] == reader and r['target_offset'] == offset for r in result['items']),
              f'missing original reference {reader} -> {offset}')
        observed[str(offset)] = len(result['items'])
    return {'incoming_counts': observed, 'multi_hit': paged_references(session)}


def paged_references(session):
    """Exercise the documented symbol path, pages, and revision invalidation."""
    current = session.ready().get('authority') == 'current_definitions_review_v1'
    with project_fixture(source_path=SOURCE.with_name('reference.s'), metadata_fields={
        'seeded_entities': [{'hunk': 0, 'addr': 10, 'end': 12, 'type': 'data',
            'name': 'shared_word', 'unit': 'word', 'subtype': 'opaque_data',
            'seed_origin': 'manual_analysis', 'review_status': 'seeded',
            'citation': 'Public two-reader fixture.'}]}) as fixture:
        nested = type(session)(session.origin, fixture)
        nested.requests = session.requests  # Retain failed page requests too.
        nested.phase = 'admission'
        if current:
            nested.call('state', migrate_current_definitions=True)
        nested.ready()
        nested.phase = 'case'
        with watch_ordinary_work() as work:
            first = nested.call('query', kind='references', symbol='shared_word', direction='incoming', limit=1)
            check(first['total'] >= 2 and len(first['items']) == 1 and first.get('next_cursor'),
                  'multi-hit symbol lookup ignored its limit or returned no next cursor')
            second = nested.call('query', kind='references', symbol='shared_word', direction='incoming',
                                 limit=1, cursor=first['next_cursor'])
            check(second['revision'] == first['revision'] and len(second['items']) == 1,
                  'second symbol page is not pinned to the same revision')
            check(first['items'][0]['source_offset'] != second['items'][0]['source_offset'],
                  'symbol pages repeat the same reader')
            exact = nested.call('query', kind='references', section_index=0, source_offset=10,
                                direction='incoming', limit=1)
            check(exact['items'] == first['items'], 'symbol and exact owner reference pages disagree')
        mutate(nested, 'comment.edit', {'text': 'Invalidate this reference cursor.'}, offset=0)
        try:
            nested.call('query', kind='references', symbol='shared_word', direction='incoming',
                        limit=1, cursor=first['next_cursor'])
        except OperationRefusal as exc:
            check('stale_cursor' in str(exc), 'old page refused for an unrelated reason')
        else:
            raise AssertionError('reference cursor survived a source revision change')
        if current:
            check(not any(work.values()), 'paged references replayed or rediscovered the owner')
        return {'same_revision_distinct_pages': True, 'symbol_equals_exact_offset': True,
                'stale_cursor_refused': True, 'ordinary_work': work,
                'fixture_sha256': hashlib.sha256(fixture['raw']).hexdigest(),
                'unlocated_typed_symbol': unlocated_symbol_references(session, current)}


def unlocated_symbol_references(session, current):
    from amiga_reversing.disasm.target_metadata import (
        CustomStructFieldMetadata,
        CustomStructMetadata,
        EntryRegisterSeedKind,
        EntryRegisterSeedMetadata,
        TargetMetadata,
        TargetMetadataReviewStatus,
        TargetMetadataSeedOrigin,
        target_metadata_json_payload,
    )
    metadata = TargetMetadata(target_type='raw_binary',
        entry_register_seeds=(EntryRegisterSeedMetadata(entry_offset=0, register='A0',
            kind=EntryRegisterSeedKind.STRUCT_PTR, struct_name='Pair', note='Public nominal input.'),),
        custom_structs=(CustomStructMetadata(name='Pair', size=4,
            fields=(CustomStructFieldMetadata(name='second', type='WORD', offset=2, size=2),),
            seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
            review_status=TargetMetadataReviewStatus.SEEDED, citation='Public reference fixture.'),))
    with project_fixture(source_path=SOURCE.with_name('reference-type.s'),
                         metadata_fields=target_metadata_json_payload(metadata)) as fixture:
        nested = type(session)(session.origin, fixture)
        nested.requests = session.requests
        nested.phase = 'admission'
        if current:
            nested.call('state', migrate_current_definitions=True)
        nested.ready()
        nested.phase = 'case'
        first = nested.call('query', kind='references', symbol='Pair_second', limit=1)
        check(first['total'] == 2 and len(first['items']) == 1 and first.get('next_cursor'),
              'typed symbol without a physical pointee lost its reference pages')
        second = nested.call('query', kind='references', symbol='Pair_second', limit=1,
                             cursor=first['next_cursor'])
        check(len(second['items']) == 1 and second['revision'] == first['revision']
              and second['items'][0]['source_offset'] != first['items'][0]['source_offset'],
              'typed symbol pages did not preserve distinct consumers')
        check(all(r.get('target_offset') is None for r in first['items']+second['items']),
              'nominal field reference invented a physical pointee')
        return {'two_readers': True, 'physical_pointee': 'unknown',
                'fixture_sha256': hashlib.sha256(fixture['raw']).hexdigest()}


def browse(session):
    inspected = session.call('inspect', section_index=0, source_offset=12)
    check(inspected['locator']['start_offset'] == 12, 'inspect changed source coordinates')
    check(inspected['instructions']['items'][0]['bytes'] == '3010', 'wrong original instruction')
    text = source(session)
    check('move.w' in text and '(a0)' in text, 'rendered instruction missing')
    # Must also work at a genuine routine root with native/imported aliases.
    session.call('inspect', section_index=0, source_offset=0, row_kind='label')
    return {'source_sha256': hashlib.sha256(text.encode()).hexdigest()}


def rename(session):
    before = source(session)
    renamed = mutate(session, 'label.rename', {'name': 'record_values'}, offset=28, row_kind='label')
    changed = source(session)
    check('record_values:' in changed, 'renamed owner missing')
    check('record_values(pc)' in changed, 'dependent operand did not update')
    clean_reopen_agreement(session)
    rebuilt = session.call('verify', expected_revision=session.ready()['revision'])
    check(rebuilt.get('original_sha256') == rebuilt.get('output_sha256') == hashlib.sha256(session.fixture['raw']).hexdigest(),
          'renamed source did not independently rebuild to the fixture original')
    renamed_again = mutate(session, 'label.rename', {'name': 'record_values_again'}, offset=28, row_kind='label')
    check('record_values_again(pc)' in source(session), 'runtime alias lost its identity on second rename')
    clean_reopen_agreement(session)
    undo(session, renamed_again['action'])
    check(source(session) == changed, 'second rename inverse did not preserve the first')
    undo(session, renamed['action'])
    check(source(session) == before, 'rename inverse did not restore exact source')
    clean_reopen_agreement(session)
    entry = mutate(session, 'label.rename', {'name': 'entry_renamed'}, offset=0, row_kind='label')
    check('entry_renamed:' in source(session), 'source entry identity was not renamed')
    clean_reopen_agreement(session)
    undo(session, entry['action'])
    check(source(session) == before, 'entry rename inverse was not exact')
    return {'dependent_operand': 'record_values(pc)', 'exact_inverse': True}


def comments(session):
    before = source(session)
    with watch_ordinary_work() as work:
        first = mutate(session, 'comment.edit', {'text': 'Public fixture reads first word.'}, offset=12)
    if any(work.values()):
        raise ContractFailure('ordinary annotation replayed history or constructed whole-member analysis', {'ordinary_work': work})
    check('Public fixture reads first word.' in source(session), 'first comment absent from rendered view')
    second = mutate(session, 'comment.edit', {'text': 'Public fixture reads a word.'}, offset=12)
    text = source(session)
    check('Public fixture reads a word.' in text, 'replacement absent')
    check('Public fixture reads first word.' not in text, 'replacement retained old text')
    undo(session, second['action'])
    check('Public fixture reads first word.' in source(session), 'replacement undo lost prior comment')
    undo(session, first['action'])
    check(source(session) == before, 'last-comment removal did not restore exact source')
    return {'first_replace_last': True, 'exact_inverse': True, 'ordinary_work': work}


def types(session):
    before = source(session)
    created = mutate(session, 'target.custom_struct.add', {'name': 'Pair', 'size': 6,
        'fields': [{'name': 'first', 'type': 'WORD', 'offset': 0, 'size': 2},
                   {'name': 'second', 'type': 'WORD', 'offset': 2, 'size': 2}]})
    check('Pair' in source(session), 'created record declaration absent')
    field_added = mutate(session, 'target.custom_struct_field.add',
                         {'struct_name': 'Pair', 'name': 'third', 'type': 'WORD', 'offset': 4, 'size': 2})
    check('Pair_third' in source(session), 'added field declaration absent')
    field_removed = mutate(session, 'target.custom_struct_field.remove', {'struct_name': 'Pair', 'offset': 4})
    check('Pair_third' not in source(session), 'removed field declaration remains')
    inspected = session.call('inspect', section_index=0, source_offset=12)
    evidence = {'reason': 'Pair field declaration and original word reader share this current revision.',
                'evidence_refs': [inspected['locator']['row_key']]}
    changed = session.complete(session.call('interpret_batch', expected_revision=inspected['revision'], entries=[
        {'command_id': 'target.custom_struct_field.rename', 'context': {'kind': 'target'},
         'parameters': {'struct_name': 'Pair', 'offset': 2, 'name': 'other'}, 'evidence': evidence},
        {'command_id': 'comment.edit', 'context': inspected['commands']['context'],
         'parameters': {'text': 'Type and reader annotation share one atomic save.'}, 'evidence': evidence}]))
    session.ready()
    check('other' in source(session), 'changed record field absent')
    removed = mutate(session, 'target.custom_struct.remove', {'name': 'Pair'})
    check('Pair' not in source(session), 'removed record declaration remains')
    for action in [removed['action'], *reversed(changed['actions']), field_removed['action'],
                   field_added['action'], created['action']]:
        undo(session, action)
    check(source(session) == before, 'type add/change/remove inverse mismatch')
    from tests.restore_workflow.fixture import nominal_pair_metadata, project_fixture
    with project_fixture(metadata_fields=nominal_pair_metadata(entry=22)) as fixture:
        nested = type(session)(session.origin, fixture)
        nested.requests = session.requests  # Preserve refused alias dispatch as well as successful work.
        if session.ready().get('authority') == 'current_definitions_review_v1':
            nested.call('state', migrate_current_definitions=True)
        nested.ready()
        original = source(nested)
        check('Pair_second(a0)' in original, 'existing type consumer missing')
        edited = mutate(nested, 'target.custom_struct.edit', {'name': 'Pair', 'size': 4,
            'fields': [{'name': 'edited', 'type': 'WORD', 'offset': 2, 'size': 2}]})
        check('Pair_edited(a0)' in source(nested) and 'Pair_second(a0)' not in source(nested),
              'retained type-edit command did not replace the existing field')
        clean_reopen_agreement(nested)
        field = mutate(nested, 'target.custom_struct_field.edit', {'struct_name': 'Pair',
            'offset': 2, 'name': 'field_edited', 'type': 'WORD', 'size': 2})
        check('Pair_field_edited(a0)' in source(nested) and 'Pair_edited(a0)' not in source(nested),
              'retained field-edit command did not update its dependent operand')
        clean_reopen_agreement(nested)
        undo(nested, field['action'])
        check('Pair_edited(a0)' in source(nested), 'field-edit inverse lost the earlier edit')
        undo(nested, edited['action'])
        check(source(nested) == original, 'retained edit inverses were not exact')
        clean_reopen_agreement(nested)
    return {'exact_inverse': True, 'retained_edit_dispatch': [
        'target.custom_struct.edit', 'target.custom_struct_field.edit'],
        'dependent_operand': 'Pair_field_edited(a0)', 'fresh_reopen_and_clean_comparison': True}


def layouts(session):
    before = source(session)
    created = mutate(session, 'target.data_block.layout.create', {'layout_id': 'pairs',
        'hunk': 0, 'source_start': 28, 'source_end': 36, 'name': 'pairs', 'default_unit': 'word'})
    renamed = mutate(session, 'target.data_block.layout.rename', {'layout_id': 'pairs', 'name': 'record_pairs'})
    # Layout display names are not symbol renames; do not invent that contract.
    check(renamed['action']['data_block_layout']['name'] == 'record_pairs',
          'layout rename did not update its authoritative definition')
    resized = mutate(session, 'target.data_block.layout.resize',
                     {'layout_id': 'pairs', 'expected_source_end': 36, 'source_end': 34})
    active = clean_reopen_agreement(session)
    removed = mutate(session, 'target.data_block.layout.remove', {'layout_id': 'pairs'})
    absent = clean_reopen_agreement(session)
    for result in (removed, resized, renamed, created):
        undo(session, result['action'])
    check(source(session) == before, 'layout inverse mismatch')
    return {'exact_inverse': True, 'active': active, 'removed': absent}


def prepare_record(session, *, watch_binding=False):
    operations = []
    operations.append(mutate(session, 'target.custom_struct.add', {'name': 'Pair', 'size': 4,
        'fields': [{'name': 'first', 'type': 'WORD', 'offset': 0, 'size': 2},
                   {'name': 'second', 'type': 'WORD', 'offset': 2, 'size': 2}]}))
    operations.append(mutate(session, 'target.data_block.layout.create', {'layout_id': 'pairs',
        'hunk': 0, 'source_start': 28, 'source_end': 36, 'name': 'record_pairs', 'default_unit': 'word'}))
    parameters = {'layout_id': 'pairs',
        'offset': 0, 'width': 8, 'kind': 'array', 'array_count': 2, 'array_stride': 4,
        'binding_kind': 'custom_struct', 'type_id': 'Pair'}
    if watch_binding:
        with watch_ordinary_work() as work:
            operations.append(mutate(session, 'target.data_block.element.set', parameters))
        if any(work.values()):
            raise ContractFailure('record binding replayed history or original whole-member discovery', {'ordinary_work': work})
        operations[-1]['ordinary_work'] = work
    else:
        operations.append(mutate(session, 'target.data_block.element.set', parameters))
    return operations


def record_binding(session):
    before = source(session)
    operations = prepare_record(session, watch_binding=True)
    text = source(session)
    check('Pair_second(a0)' in text, 'callee second-field consumer did not become symbolic')
    # A zero displacement may be omitted by the existing renderer. The
    # nonzero callee operand is the discriminating add/retraction assertion.
    check('(a0),d0' in text, 'caller first-word read changed')
    bound = clean_reopen_agreement(session)
    frozen = session.ready()['revision']
    proof = session.call('verify', expected_revision=frozen)
    check(proof.get('framework_exact') is True and proof.get('exact') is True,
          'changed record source failed normal native/vasm verification')
    check(proof.get('subject_revision') == frozen, 'record proof certifies a different source revision')
    cleared = mutate(session, 'target.data_block.element.set',
                     {'layout_id': 'pairs', 'offset': 0, 'width': 8, 'kind': 'array',
                      'array_count': 4, 'array_stride': 2})
    check('Pair_second(a0)' not in source(session), 'changing binding failed to retract dependent field access')
    changed = clean_reopen_agreement(session)
    undo(session, cleared['action'])
    check('Pair_second(a0)' in source(session), 'binding inverse did not restore dependent field access')
    removed = mutate(session, 'target.data_block.layout.remove', {'layout_id': 'pairs'})
    check('Pair_second(a0)' not in source(session), 'removing owner retained its dependent field access')
    absent = clean_reopen_agreement(session)
    undo(session, removed['action'])
    for operation in reversed(operations):
        undo(session, operation['action'])
    check(source(session) == before, 'binding removal did not withdraw exact dependents')
    return {'count': 2, 'stride': 4, 'consumer_offsets': [12, 22], 'exact_inverse': True,
            'ordinary_work': operations[-1]['ordinary_work'],
            'bound': bound, 'changed': changed, 'removed': absent,
            'changed_subject_rebuild': {'native_exact': True, 'vasm_exact': True, 'revision': frozen,
                                        'scope': 'public raw fixture; no disk placements or game proof'},
            'analysis_scope': 'whole accepted CFG; small fixture does not prove bounded real-scale work'}


def code_data(session):
    before = source(session)
    result = mutate(session, 'target.code.seed', {'hunk': 0, 'addr': 36, 'name': 'candidate_entry'})
    instructions = session.call('query', kind='instructions', section_index=0, source_offset=36, end_offset=40)
    check([r['bytes'] for r in instructions['items']] == ['7009', '4e75'], 'code decision did not discover referenced body')
    label = mutate(session, 'target.code_label.add', {'hunk': 0, 'addr': 22, 'name': 'helper_named'})
    check('helper_named' in source(session), 'explicit helper owner label absent')
    removed = mutate(session, 'target.code_label.remove', {'label_id': label['action']['label']['label_id']})
    check('helper_named' not in source(session), 'removed helper label remains')
    undo(session, removed['action'])
    undo(session, label['action'])
    undo(session, result['action'])
    check(source(session) == before, 'code removal changed original source definitions')
    return {'instruction_bytes': ['7009', '4e75'], 'exact_inverse': True}


def frozen_export(session):
    before = source(session)
    revision = session.ready()['revision']
    mutate(session, 'comment.edit', {'text': 'Newer than frozen export.'}, offset=12)
    # Same request in old/new. Legacy rejects it rather than silently exporting HEAD.
    with watch_ordinary_work() as work:
        result = session.call('export', revision=revision)
    if any(work.values()):
        raise ContractFailure('frozen export replayed history or constructed whole-member analysis', {'export_work': work})
    check(result.get('revision') == revision, 'frozen export has no exact revision binding')
    check(result.get('source_text') == before, 'frozen export drifted to newer current definitions')
    check('Newer than frozen export.' in source(session), 'frozen export lost the newer foreground save')
    return {'revision': revision, 'export_work': work}


def independent_rebuild(session):
    from amiga_reversing.disasm import restoration_verification
    timings = {}

    def timer(name, function):
        def measured(*args, **kwargs):
            started = time.perf_counter()
            try:
                return function(*args, **kwargs)
            finally:
                timings[name] = time.perf_counter()-started
        return measured

    state = session.ready()
    with patch.object(restoration_verification, 'run_reproduction', timer('native_rebuild_seconds', restoration_verification.run_reproduction)), patch.object(
            restoration_verification, 'run_vasm_oracle', timer('independent_rebuild_seconds', restoration_verification.run_vasm_oracle)):
        verified = session.call('verify', expected_revision=state['revision'])
    digest = hashlib.sha256(session.fixture['raw']).hexdigest()
    check(verified.get('framework_exact') is True and verified.get('exact') is True, 'normal verify did not pass both assemblers')
    check(verified.get('original_sha256') == verified.get('output_sha256') == digest, 'normal rebuild did not match fixture original')
    check(verified.get('oracle', {}).get('output_sha256') == digest, 'independent oracle output identity mismatch')
    check(verified.get('subject_revision') == state['subject_revision'], 'normal proof names a different subject')
    action = mutate(session, 'comment.edit', {'text': 'New definitions need their own proof receipt.'}, offset=12)
    review = stale_and_matching_review(session, verified['receipt_id'], action['action']['action_id'])
    return {**timings, 'native_byte_exact': True, 'vasm_byte_exact': True, 'size': len(session.fixture['raw']),
            **review, 'receipt_id': verified['receipt_id'], 'limit': 'raw fixture proof; IPF placements require real acceptance later'}


def stale_and_matching_review(session, receipt_id, action):
    """Normal review must refuse the old proof and accept a matching control."""
    current = session.ready()['revision']
    try:
        session.call('review', expected_revision=current, action_id=action, decision='accept',
                     reason='Must not accept newer definitions against old frozen proof.', verification_id=receipt_id)
    except OperationRefusal as exc:
        check('current source subject' in str(exc) or 'stale_verification' in str(exc),
              'old receipt refusal did not identify stale proof (unsupported review is not evidence)')
    else:
        raise AssertionError('old frozen receipt certified newer definitions')
    check(session.ready()['revision'] == current, 'stale review changed current state')
    matching = session.call('verify', expected_revision=current)
    positive = session.call('review', expected_revision=session.ready()['revision'], action_id=action,
                            decision='accept', reason='Matching frozen revision positive control.',
                            verification_id=matching['receipt_id'])
    check(positive.get('decision', {}).get('action') == 'accept_fact', 'matching receipt positive control failed')
    return {'old_receipt_refused': True, 'matching_receipt_accepted': True,
            'verification_subjects': 2, 'matching_control_is_retry': False}


def saved_open(session):
    mutate(session, 'comment.edit', {'text': 'Survives fresh process reopen.'}, offset=12)
    before = source(session)
    revision = session.ready()['revision']
    started = time.perf_counter()
    with fresh_server() as (origin, counts):
        reopened = type(session)(origin, session.fixture)
        state = reopened.ready()
        opened = time.perf_counter()
        check(state['revision'] == revision, 'fresh process changed saved revision')
        check(source(reopened) == before, 'fresh process lost current source definitions')
        session.requests.extend(reopened.requests)
    evidence = {**counts, 'exact_source_reopen': True, 'cold_reopen_seconds': opened-started}
    if any(counts.values()):
        raise ContractFailure('ordinary saved reopen replayed history or reran whole-member construction', evidence)
    return evidence


def durable_undo(session):
    before = source(session)
    first = mutate(session, 'comment.edit', {'text': 'First independent comment.'}, offset=12)
    second = mutate(session, 'comment.edit', {'text': 'Unrelated callee comment.'}, offset=22)
    undo(session, first['action'])
    started = time.perf_counter()
    with fresh_server() as (origin, _):
        reopened = type(session)(origin, session.fixture)
        reopened.ready()
        opened = time.perf_counter()
        text = source(reopened)
        check('First independent comment.' not in text, 'undone comment remained after restart')
        check('Unrelated callee comment.' in text, 'undo lost unrelated save')
        undo(reopened, second['action'])
        check(source(reopened) == before, 'durable inverse differs after restart')
        session.requests.extend(reopened.requests)
    return {'unrelated_save_preserved': True, 'fresh_process_exact_inverse': True, 'cold_reopen_seconds': opened-started}


def callers_shared_storage(session):
    before = source(session)
    operations = [mutate(session, 'target.custom_struct.add', {'name': 'Pair', 'size': 4,
        'fields': [{'name': 'first', 'type': 'WORD', 'offset': 0, 'size': 2},
                   {'name': 'second', 'type': 'WORD', 'offset': 2, 'size': 2}]})]
    operations.append(mutate(session, 'target.code.register_seed.add',
                             {'hunk': 0, 'addr': 22, 'register': 'A0', 'struct_name': 'Pair'}))
    check('Pair_second(a0)' in source(session), 'routine input did not update helper consumer')
    operations.append(mutate(session, 'target.absolute_storage_slot.add',
                             {'address': 0x1028, 'size': 4, 'symbol': 'active_record',
                              'storage_kind': 'struct_pointer', 'pointer_struct': 'Pair'}))
    instructions = session.call('query', kind='instructions', section_index=0, source_offset=18, end_offset=20)
    check(not any(a.get('struct_name') == 'Pair' for r in instructions['items'] for a in r.get('typed_accesses', [])),
          'unproved shared receiver contents became a global Pair pointee')
    for operation in reversed(operations):
        undo(session, operation['action'])
    check(source(session) == before, 'caller/shared-storage inverse differs')
    return {'routine_input': 22, 'shared_receiver': 40, 'consumer': 18,
            'unproved_shared_pointee_remains_unknown': True, 'exact_inverse': True}


def concurrent_unrelated(session):
    from tests.restore_workflow.concurrency import overlap
    return overlap(session)


def concurrent_conflict(session):
    from tests.restore_workflow.concurrency import owner_jobs
    return owner_jobs(session, conflicting=True)


def concurrent_semantic_independent(session):
    from tests.restore_workflow.concurrency import owner_jobs
    return owner_jobs(session, conflicting=False)


def frozen_verification(session):
    from tests.restore_workflow.concurrency import overlap
    return overlap(session, verification=True)


def disk_set_replacement(session):
    """A raw-owner pass cannot certify the required disk-owner replacement."""
    import shutil
    import tempfile
    from pathlib import Path

    from tests.restore_workflow.fixture import ROOT
    from tests.test_disk_set import fixture as disk_fixture

    with tempfile.TemporaryDirectory() as tmp:
        _, target, paths, _ = disk_fixture(Path(tmp))
        destination = Path(tempfile.mkdtemp(prefix='restore_contract_disk_', dir=ROOT/'targets'))
        try:
            shutil.copytree(target, destination, dirs_exist_ok=True)
            nested = type(session)(session.origin, {'target': destination.name, 'root': destination})
            nested.requests = session.requests
            admitted = nested.call('state', migrate_current_definitions=True, media_paths=paths)
            check(admitted.get('authority') == 'current_definitions_review_v1',
                  'disk owner silently used replay instead of the replacement')
            for member in ('main', 'overlay', 'return_view'):
                page = nested.call('query', kind='instructions', member_id=member, media_paths=paths, limit=1)
                check(page.get('authority') == 'current_definitions_review_v1', 'disk member left current definitions')
            # Migration-only would not qualify the required editing workflow.
            raise ContractFailure('disk-set durable semantic save/reopen and frozen export remain unqualified',
                                  {'admission': True, 'member_browse': True, 'semantic_save': False})
        finally:
            shutil.rmtree(destination)


CASES = {'browse_render': browse, 'references': references, 'rename': rename,
         'comments': comments, 'types_create_change_remove': types,
         'layouts_create_change_remove': layouts, 'record_binding': record_binding,
         'code_data_decisions': code_data, 'frozen_export': frozen_export,
         'independent_rebuild': independent_rebuild,
         'saved_open_reopen': saved_open, 'durable_undo_reopen': durable_undo,
         'callers_shared_storage': callers_shared_storage,
         'concurrent_unrelated': concurrent_unrelated,
         'concurrent_conflict': concurrent_conflict,
         'concurrent_semantic_independent': concurrent_semantic_independent,
         'frozen_verification_overlap': frozen_verification,
         'disk_set_replacement': disk_set_replacement}
