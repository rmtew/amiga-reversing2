from tests.restore_workflow.fixture import disk_session_fixture
"""Assertions over the normal client protocol, shared by old/new implementations.

No private workbench commands are accepted as a substitute. A refusal is a red
case with its exact returned reason, never an omitted interaction.
"""
import hashlib
import json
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


def canonical_source_graph(value):
    """Complete graph modulo bijective IDs; shared raw/disk clean oracle."""
    from amiga_reversing.tools import source_symbol_program
    import copy
    value=copy.deepcopy(value);program=value['source_globals']['symbol_program']
    # Compare either admitted encoding by the same declaration claims. This is
    # an untimed oracle normalization, never a refresh of a saved proof.
    program=source_symbol_program.claim_declarations(program,value['source_globals']['declarations'])
    value['source_globals']['symbol_program']=program
    if program['schema']==source_symbol_program.SCHEMA:
        expressions=value['source_globals']['expressions']
        rows={r['source_symbol_row']:i for i,r in enumerate(expressions)}
        check(len(rows)==len(expressions),'ambiguous stable expression identity')
        for r in expressions:r['source_symbol_row']=rows[r['source_symbol_row']]
        for use in program['uses']:
            if use['kind']==1:
                check(use['row'] in rows,'omitted stable expression owner')
                use['row']=rows[use['row']]
        program['uses'].sort(key=lambda u:(u['kind'],u['row'],u['field'],u['operand']))
    sites={i:[] for i in range(len(program['symbols']))}
    for u in program['uses']:
        if u['kind']==3 or (u['kind']==2 and u['field']==0):
            sites[u['symbol']].append((u['kind'],u['row'],u['field'],u['operand']))
    keys=[(tuple(sorted(sites[i])),s['origin'],s['section'],s['offset'],s['declaration_kind'],s.get('declaration_key',s.get('declaration_ordinal')))
          for i,s in enumerate(program['symbols'])]
    check(all(sites.values()) and len(set(keys))==len(keys),'ambiguous canonical definition identity')
    order=sorted(range(len(keys)),key=lambda i:keys[i]);ids={old:new for new,old in enumerate(order)}
    program['symbols']=[program['symbols'][i] for i in order]
    for u in program['uses']:u['symbol']=ids[u['symbol']]
    return value

def assert_control_definition_equivalence(saved, clean):
    """Current support occurrences, not incidental discovery queue order.

    Every scalar field and duplicate matters. Source/program order remains an
    exact separate comparison; spans, dispatches and ownership remain exact.
    """
    from collections import Counter
    from amiga_reversing.tools import definition_checkpoint as dc
    check(saved.keys()==clean.keys(), 'control definition families differ')
    for family in saved:
        if family in {'facts','label_requests','labels'}:
            check(Counter(map(dc.canonical,saved[family]))==Counter(map(dc.canonical,clean[family])),
                  'saved '+family+' occurrence multiset differs from clean analysis')
        else:
            check(saved[family]==clean[family], 'saved '+family+' differs from clean analysis')


from amiga_reversing.tools.definition_resources import scoped as _resource_scoped


@_resource_scoped
def clean_reopen_agreement(session, *, dependency_kinds=(11,), observe=None, control_occurrences=False):
    """Independent full-analysis oracle, off the timed authoring path."""
    import contextlib
    import json

    from amiga_reversing.disasm import restoration_current
    from amiga_reversing.disasm.binary_source import resolve_target_binary_source
    from amiga_reversing.disasm.effective_metadata import effective_metadata_text
    from amiga_reversing.tools import definition_checkpoint as dc, definition_components as cc
    from tests.restore_workflow.fixture import ROOT, fresh_server

    expected = source(session)
    current = session.ready().get('authority') == 'current_definitions_review_v1'
    owner = restoration_current.open_current(session.fixture['root'], project_root=ROOT) if current else None
    document = owner.document() if current else None
    policy = (document['policy'] if current else json.loads(effective_metadata_text(
        session.fixture['root'], binary_source=resolve_target_binary_source(session.fixture['root'], ROOT))))
    # A disk project target is not the canonical member that owns these
    # definitions. Keep the accepted owner/context when independently solving
    # its bytes; the owner guard must still reject a substituted identity.
    clean, artifact, _ = dc.migrate(session.fixture['original'], policy,
        member=document['member'] if current else session.fixture['target'],
        source_revision='independent-workflow-control',
        load_address=document['context']['load_address'] if current else 0x1000,
        entry_address=document['context']['entry_address'] if current else 0x1000,
        capture_source_definitions=True,
        **({'disk_owner_binding':document['disk_owner_binding']} if current and 'disk_owner_binding' in document else {}))
    if current:check(clean['input']==document['input'],'independent oracle bytes differ from canonical owner')
    with contextlib.closing(artifact):
        clean_bodies=artifact._definition_owned_bodies
        text, _ = artifact.inline_source_text_with_profile()
        if observe is not None:
            observe(document, clean, artifact)
    check(expected.replace('\r\n', '\n').endswith(text), 'saved source differs from independent clean analysis')
    if current:
        if control_occurrences or getattr(owner.store,'backend',None)=='append-first' or owner.manifest['groups']['definitions/facts'].get('row_identity') == cc.CONTROL_SITES:
            assert_control_definition_equivalence(document['definitions'],clean['definitions'])
        from amiga_reversing.tools import source_symbol_program
        if source_symbol_program.present(document):
            from amiga_reversing.tools.source_definition_records import OwnedOutputReplacement
            output=OwnedOutputReplacement.full(owner,document,clean,{**clean['definitions'],'owned_body_output':clean_bodies}) if any(u['kind']=='bytes' for u in clean['source_selections']) else None
            clean=source_symbol_program.capture(clean,owned=output)
            # IDs are owner/revision-relative. Compare the complete native
            # definition/use graph modulo a bijective ID permutation, never
            # by spelling substitution or by dropping source fields.
            document=canonical_source_graph(document);clean=canonical_source_graph(clean)
        for name in ('source_globals', 'source_selections', 'source_presentation'):
            check(document[name] == clean[name], 'saved '+name+' differs from clean analysis')
        observed = lambda d: sorted(json.dumps(r, sort_keys=True) for r in d.get('source_dependencies', {}).get('rows', []) if r['kind'] in dependency_kinds)
        if document.get('source_dependencies', {}).get('observed_inputs_unavailable'):
            check(not observed(document), 'unrecomputed converged inputs were retained')
        else:
            check(observed(document) == observed(clean), 'saved converged inputs differ from clean analysis')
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
        evidence = session.call('inspect', section_index=0, source_offset=session.fixture.get('evidence_offset', 12))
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
    browse(session)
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
    return {'dependent_operand': 'record_values(pc)', 'exact_inverse': True,
            'timing':[{k:r[k] for k in ('seconds','durable_seconds','route_timing','semantic_job_seconds','native_stages') if k in r}
                      for r in session.requests if r.get('command_id')=='label.rename']}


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
        withdrawn=mutate(nested,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        text=source(nested)
        check('Pair_field_edited(a0)' not in text and '2(a0)' in text,
              'removing the used field did not retract the actual downstream operand')
        clean_reopen_agreement(nested)
        undo(nested,withdrawn['action'])
        renamed=mutate(nested,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        check('RenamedPair_field_edited(a0)' in source(nested) and 'Pair_field_edited(a0)' not in source(nested).replace('RenamedPair_field_edited(a0)',''),
              'type rename did not move the actual nominal consumer')
        clean_reopen_agreement(nested)
        undo(nested,renamed['action'])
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
    timed = independent_rebuild(session, review=False)
    proof = timed.pop('_proof')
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
    return {**timed, 'count': 2, 'stride': 4, 'consumer_offsets': [12, 22], 'exact_inverse': True,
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
    changed = mutate(session, 'target.code.seed', {'hunk':0,'addr':36,'name':'candidate_changed'})
    check('candidate_changed:' in source(session), 'code seed replacement left its prior name')
    clean_reopen_agreement(session)
    deleted = mutate(session, 'target.seed.remove', {'seed_id':result['action']['seed']['seed_id']})
    check(result['job']['reconciliation']['control_work']['admitted']==2 and
          deleted['job']['reconciliation']['control_work']['retracted']==2, 'native root work was not accounted')
    check(not session.call('query', kind='instructions', source_offset=36, end_offset=40)['items'],
          'removing the only code root did not retract its instructions')
    clean_reopen_agreement(session)
    undo(session, deleted['action'])
    undo(session, changed['action'])
    undo(session, result['action'])
    check(source(session) == before, 'code removal changed original source definitions')
    return {'instruction_bytes': ['7009', '4e75'], 'exact_inverse': True,
            'native_admission':result['job']['reconciliation'], 'native_retraction':deleted['job']['reconciliation']}


def code_labels(session):
    before = source(session)
    label = mutate(session, 'target.code_label.add', {'hunk': 0, 'addr': 22, 'name': 'helper_named'})
    check('helper_named' in source(session), 'explicit helper owner label absent')
    relabel = mutate(session, 'target.code_label.add', {'hunk':0,'addr':22,'name':'helper_changed'})
    check('helper_changed' in source(session) and 'helper_named' not in source(session), 'code-label replacement did not update caller')
    clean_reopen_agreement(session)
    removed = mutate(session, 'target.code_label.remove', {'label_id': label['action']['label']['label_id']})
    check('helper_named' not in source(session), 'removed helper label remains')
    undo(session, removed['action'])
    undo(session, relabel['action'])
    undo(session, label['action'])
    check(source(session) == before, 'code-label removal changed original source definitions')
    return {'caller_operand_add_change_remove':True,'exact_inverse':True,'admits_code':False}


def shared_code_reachability(session):
    before = source(session)
    note = mutate(session, 'comment.edit', {'text':'Independent root commentary.'}, offset=0)
    record = mutate(session, 'target.custom_struct.add', {'name':'SavedRecord','size':2,
        'fields':[{'name':'value','type':'WORD','offset':0,'size':2}]})
    data = mutate(session, 'target.data.seed', {'hunk':0,'addr':34,'end':38,'name':'saved_payload','unit':'word'})
    independent = source(session)
    check('SavedRecord_value' in independent, 'unrelated type is not represented in the fixture source')
    a = mutate(session, 'target.code.seed', {'hunk':0,'addr':10,'name':'root_a'})
    b = mutate(session, 'target.code.seed', {'hunk':0,'addr':18,'name':'root_b'})
    both = source(session)
    def offsets():
        return {r['source_offset'] for r in session.call('query',kind='instructions',source_offset=10,end_offset=34)['items']}
    check(offsets()=={10,12,16,18,20,24,26,30,32}, 'both root closures were not admitted')
    def callers():
        return {r['source_offset'] for r in session.call('query',kind='references',source_offset=26,direction='incoming')['items']}
    check({12,20} <= callers(), 'shared callee lacks both real callers')
    removed_a = mutate(session, 'target.seed.remove', {'seed_id':a['action']['seed']['seed_id']})
    check(removed_a['job']['reconciliation']['control_work']['retracted']==3, 'unique code retraction count differs')
    check(offsets()=={18,20,24,26,30,32}, 'unique root A code remained or shared code was removed')
    check(12 not in callers() and 20 in callers(), 'caller reference was not selectively retracted')
    check('saved_payload' in source(session) and 'Independent root commentary.' in source(session), 'unrelated source was lost')
    check('SavedRecord_value' in source(session), 'unrelated type was lost')
    clean_reopen_agreement(session)
    removed_b = mutate(session, 'target.seed.remove', {'seed_id':b['action']['seed']['seed_id']})
    check(not offsets() and not callers(), 'last-root removal retained orphan code or caller references')
    check(source(session)==independent, 'last-root removal changed unrelated accepted definitions')
    clean_reopen_agreement(session)
    undo(session,removed_b['action'])
    undo(session,removed_a['action'])
    check(source(session)==both, 'shared-root inverse did not restore both source states')
    for result in (b,a,data,record,note): undo(session,result['action'])
    check(source(session)==before, 'complete shared-root inverse differs')
    clean_reopen_agreement(session)
    return {'shared_callee':26,'unique_a':[10,12,16],'shared_retained':[26,30,32],
            'clean_reopen':True,'exact_inverse':True,'unrelated_definitions_preserved':True,
            'control_work':[r['job']['reconciliation'] for r in (a,b,removed_a,removed_b)]}


def data_definition_lifecycle(session):
    with project_fixture(source_path=SOURCE.with_name('ordinary-data.s')) as fixture:
        nested = type(session)(session.origin, fixture)
        nested.requests = session.requests
        if session.ready().get('authority') == 'current_definitions_review_v1':
            nested.call('state', migrate_current_definitions=True)
        nested.ready()
        baseline = source(nested)
        name = mutate(nested, 'target.data.name', {'hunk':0,'addr':12,'name':'named_values'})
        check('named_values(pc)' in source(nested), 'data name did not reach its reader')
        renamed = mutate(nested, 'target.data.name', {'hunk':0,'addr':12,'name':'updated_values'})
        check('updated_values(pc)' in source(nested) and 'named_values(pc)' not in source(nested), 'data name replacement did not retract')
        clean_reopen_agreement(nested)
        undo(nested, renamed['action'])
        undo(nested, name['action'])
        data = mutate(nested, 'target.data.seed', {'hunk':0,'addr':12,'end':20,'unit':'word','name':'word_values'})
        changed = mutate(nested, 'target.data.seed', {'hunk':0,'addr':12,'end':20,'unit':'long','name':'long_values'})
        check('long_values(pc)' in source(nested) and 'word_values(pc)' not in source(nested), 'primitive data change lost consumer')
        clean_reopen_agreement(nested)
        removed = mutate(nested, 'target.seed.remove', {'seed_id':data['action']['seed']['seed_id']})
        check('long_values' not in source(nested), 'data removal retained its derived reference')
        clean_reopen_agreement(nested)
        for result in (removed, changed, data): undo(nested, result['action'])
        text = mutate(nested, 'target.string.seed', {'hunk':0,'addr':20,'end':24,'name':'message_text'})
        check('message_text(pc)' in source(nested) and '"OK"' in source(nested), 'text definition was not readable/linked')
        text_changed = mutate(nested, 'target.string.seed', {'hunk':0,'addr':20,'end':24,'name':'updated_message'})
        clean_reopen_agreement(nested)
        text_removed = mutate(nested, 'target.seed.remove', {'seed_id':text['action']['seed']['seed_id']})
        check('updated_message' not in source(nested), 'text removal retained its source identity')
        for result in (text_removed, text_changed, text): undo(nested, result['action'])
        check(source(nested) == baseline, 'data/name/text exact inverse failed')
        clean_reopen_agreement(nested)
    return {'name_and_primitive_and_text':True,'clean_reopen':True,'exact_inverse':True}


def indirect_dependency_refusal(session):
    from tests.restore_workflow.fixture import nominal_pair_metadata
    fields = nominal_pair_metadata()
    fields['entry_register_seeds'] = ()
    with project_fixture(source_path=SOURCE.with_name('unknown-call.s'), metadata_fields=fields) as fixture:
        nested = type(session)(session.origin, fixture)
        nested.requests = session.requests
        nested.call('state', migrate_current_definitions=True)
        baseline = source(nested)
        revision = nested.ready()['revision']
        started = time.perf_counter()
        try:
            mutate(nested, 'target.code.register_seed.add', {'hunk':0,'addr':0,'register':'A3','struct_name':'Pair'})
        except OperationRefusal as exc:
            check('indirect control' in str(exc), 'unknown indirect refused without proving the intended boundary')
        else:
            raise AssertionError('opaque indirect was treated as a closed/no-effect call')
        seconds = time.perf_counter()-started
        check(nested.ready()['revision'] == revision and source(nested) == baseline, 'refusal changed accepted state')
    with project_fixture(source_path=SOURCE.with_name('unknown-new-root.s')) as fixture:
        nested = type(session)(session.origin, fixture)
        nested.requests = session.requests
        nested.call('state',migrate_current_definitions=True)
        before = source(nested)
        revision = nested.ready()['revision']
        started = time.perf_counter()
        try:
            mutate(nested,'target.code.seed',{'hunk':0,'addr':2,'name':'unknown_root'})
        except OperationRefusal as exc:
            check('indirect' in str(exc), 'new opaque root failed without its control boundary')
        else:
            raise AssertionError('newly admitted indirect root bypassed the conservative control guard')
        admission_refusal_seconds = time.perf_counter()-started
        check(nested.ready()['revision']==revision and source(nested)==before,'new-root refusal changed accepted state')
    return {'explicit_indirect_refusal':True,'new_indirect_root_refused':True,
            'state_preserved':True,'refusal_seconds':seconds,'admission_refusal_seconds':admission_refusal_seconds}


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


def independent_rebuild(session, *, review=True):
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
    if not review:
        return {**timings, '_proof': verified}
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
    # Current definitions must remain sufficient after one-time admission.
    for name in ('target_metadata.json','manual_actions.jsonl','decision_journal.jsonl'):
        (session.fixture['root']/name).unlink(missing_ok=True)
    first = mutate(session, 'comment.edit', {'text': 'First independent comment.'}, offset=12)
    second = mutate(session, 'comment.edit', {'text': 'Unrelated callee comment.'}, offset=22)
    undo(session, first['action'])
    started = time.perf_counter()
    with fresh_server() as (origin, work):
        reopened = type(session)(origin, session.fixture)
        reopened.ready()
        opened = time.perf_counter()
        text = source(reopened)
        check('First independent comment.' not in text, 'undone comment remained after restart')
        check('Unrelated callee comment.' in text, 'undo lost unrelated save')
        undo(reopened, second['action'])
        check(source(reopened) == before, 'durable inverse differs after restart')
        session.requests.extend(reopened.requests)
    check(not any(work.values()), 'saved reopen/edit replayed history or discovered whole member')
    # Same-size wrong originals and touched immutable-component corruption must
    # fail through the normal route, without moving the accepted HEAD.
    head = session.ready()['revision']
    original = session.fixture['original'].read_bytes()
    try:
        session.fixture['original'].write_bytes(bytes([original[0]^1])+original[1:])
        try: session.call('inspect',source_offset=12)
        except OperationRefusal as exc:
            check('original input' in str(exc) or 'append original changed' in str(exc),
                  'wrong original refused for unrelated reason: '+str(exc))
        else: raise AssertionError('wrong same-size original accepted')
    finally: session.fixture['original'].write_bytes(original)
    root=session.fixture['root']/'.restore-current'
    from amiga_reversing.disasm import restoration_current
    from amiga_reversing.tools import definition_resources as resources,definition_owned_program as owned
    from amiga_reversing.tools.definition_append_current import rk
    from tests.restore_workflow.fixture import ROOT
    with resources.operation():
        current=restoration_current.open_current(session.fixture['root'],project_root=ROOT)
        append_primary=getattr(current.store,'backend',None)=='append-first'
        if append_primary:
            key,_,cell=owned.at(current,0)
            check(cell[1]==0 and cell[3]==1,'corruption control did not select touched instruction')
            name=rk(current.owner,owned.GROUP,key)
            ref=current.store.find(current.tree,name)
            _,body=current.store.primary_header(name,ref)
            path=current.store.data
        else:
            root=current.store.root
            if owned.present(current):
                _,descriptor,cell=owned.at(current,0)
                check(cell[1]==0 and cell[3]==1,'component corruption control did not select instruction')
            else:
                group=current.manifest['groups']['source_selections']
                from amiga_reversing.tools.definition_components import PAGE
                descriptor=group['chunks'][f"{0:08x}:{0//group.get('page_size',PAGE):08x}"]
                rows=current._chunk('source_selections',descriptor)
                check(any(row.get('source_offset')==0 for _,row in rows),
                      'component corruption control did not select touched source row')
    if append_primary:
        check(session.ready()['revision']==head,'wrong-original refusal moved HEAD')
        check('instructions' in session.call('inspect',source_offset=0),'healthy touched-content positive control failed')
        with path.open('r+b') as stream:
            stream.seek(body.offset);saved=stream.read(body.size)
            try:
                stream.seek(body.offset);stream.write(bytes([saved[0]^1])+saved[1:]);stream.flush()
                try:session.call('inspect',source_offset=0)
                except OperationRefusal as exc:check('extent' in str(exc),'corrupt extent refused for unrelated reason: '+str(exc))
                else:raise AssertionError('corrupt touched primary source accepted')
                with fresh_server() as (origin,_):
                    reopened=type(session)(origin,session.fixture)
                    try:reopened.call('inspect',source_offset=0)
                    except OperationRefusal as exc:check('extent' in str(exc),'cold corrupt extent refused for unrelated reason: '+str(exc))
                    else:raise AssertionError('cold corrupt touched primary source accepted')
                    session.requests.extend(reopened.requests)
            finally:stream.seek(body.offset);stream.write(saved);stream.flush()
        check(session.ready()['revision']==head and source(session)==before,'refusal lost current primary')
        return {'unrelated_save_preserved':True,'fresh_process_exact_inverse':True,
                'history_unavailable':True,'no_replay_or_discovery':True,
                'wrong_input_and_corruption_refused':True,'actual_touched_content_corruption_refused':True,
                'healthy_content_accepted':True,'same_size_wrong_original_refused':True,
                'cold_corrupt_extent_refused':True,'cold_reopen_seconds':opened-started}
    # Corrupt the content actually consumed by the exact offset-0 view, not
    # an arbitrary metadata page or an obsolete revision-file observer.
    path=root/'objects'/(descriptor['sha256']+'.json')
    saved=path.read_bytes();mode=path.stat().st_mode & 0o777
    check(session.ready()['revision']==head,'wrong-original refusal moved HEAD')
    check('instructions' in session.call('inspect',source_offset=0),
          'healthy touched-content positive control failed')
    try:
        path.chmod(0o600);path.write_bytes(bytes([saved[0]^1])+saved[1:])
        try: session.call('inspect',source_offset=0)
        except OperationRefusal as exc: check('component' in str(exc),'corrupt object refused for unrelated reason')
        else: raise AssertionError('corrupt touched current definitions accepted')
    finally: path.write_bytes(saved);path.chmod(mode)
    check(session.ready()['revision']==head and source(session)==before,'refusal lost current definitions')
    return {'unrelated_save_preserved': True, 'fresh_process_exact_inverse': True,
            'history_unavailable':True,'no_replay_or_discovery':True,'wrong_input_and_corruption_refused':True,
            'actual_touched_content_corruption_refused':True,'healthy_content_accepted':True,
            'same_size_wrong_original_refused':True,
            'cold_reopen_seconds': opened-started}


def callers_shared_storage(session):
    before = source(session)
    types = [mutate(session, 'target.custom_struct.add', {'name':name, 'size':4,
        'fields':[{'name':field,'type':'WORD','offset':2,'size':2}]})
        for name,field in [('Pair','second'),('Other','other_second')]]
    def input_at(offset, register):
        result = session.call('query', kind='instruction_inputs', source_offset=offset)
        check(result.get('available') is True, 'no recorded converged input: optional/absent diagnostics are not proof')
        return next(r for r in result['items'] if r['register']==register)
    direct = session.call('query', kind='references', source_offset=14, direction='outgoing')
    check(any(r.get('target_offset')==24 for r in direct['items']), 'direct-call resolved control missing')
    seed = mutate(session, 'target.code.register_seed.add', {'hunk':0,'addr':24,'register':'A0','struct_name':'Pair'})
    check('Pair_second(a0)' in source(session) and input_at(24,'A0')['struct_name']=='Pair', 'routine input did not reach helper')
    changed = mutate(session, 'target.code.register_seed.add', {'hunk':0,'addr':24,'register':'A0','struct_name':'Other'})
    check('Other_other_second(a0)' in source(session) and 'Pair_second(a0)' not in source(session), 'input replacement did not retract old field')
    clean_reopen_agreement(session)
    removed = mutate(session, 'target.code.register_seed.remove', {'register_seed_id':seed['action']['register_seed']['register_seed_id']})
    check('Other_other_second(a0)' not in source(session), 'removed input retained a helper field')
    clean_reopen_agreement(session)
    for result in (removed, changed, seed): undo(session,result['action'])
    summary = mutate(session, 'target.function_summary.add', {'hunk':0,'callable_kind':'direct','entry_offset':24,
        'inputs':[{'location':{'kind':'register','register':'A0','width':4},'struct_name':'Pair'}]})
    check(input_at(24,'A0')['struct_name']=='Pair' and 'Pair_second(a0)' in source(session), 'call contract did not reach helper')
    summary_changed = mutate(session, 'target.function_summary.add', {'hunk':0,'callable_kind':'direct','entry_offset':24,
        'inputs':[{'location':{'kind':'register','register':'A0','width':4},'struct_name':'Other'}]})
    check('Other_other_second(a0)' in source(session), 'changed call contract was stale')
    summary_removed = mutate(session, 'target.function_summary.remove', {'function_summary_id':summary['action']['function_summary']['function_summary_id']})
    check('Other_other_second(a0)' not in source(session), 'removed call contract retained its operand')
    clean_reopen_agreement(session)
    for result in (summary_removed,summary_changed,summary): undo(session,result['action'])
    slot = mutate(session, 'target.absolute_storage_slot.add', {'address':0x102A,'size':4,
        'symbol':'active_record','storage_kind':'struct_pointer','pointer_struct':'Pair'})
    check('active_record' in session.call('inspect',source_offset=8)['instructions']['items'][0]['text'], 'slot did not reach load operand')
    check(input_at(18,'A2')['source_target'] is None, 'declared pointee role invented a physical pointer target')
    downstream = lambda: session.call('inspect',source_offset=18)['instructions']['items'][0]['text']
    check('Pair_second(a2)' not in downstream() and '2(a2)' in downstream(), 'storage declaration alone invented downstream pointer identity')
    clean_reopen_agreement(session)
    pointer_input = mutate(session, 'target.code.register_seed.add', {'hunk':0,'addr':12,'register':'A2','struct_name':'Pair'})
    identity = mutate(session, 'target.function_summary.add', {'hunk':0,'callable_kind':'direct','entry_offset':24,
        'inputs':[{'location':{'kind':'register','register':'A2','width':4},'value_kind':'abi_pointer'}],
        'results':[{'kind':'identity_input','location':{'kind':'register','register':'A2','width':4},'input_index':0}],
        'effects':{'schema_version':1,'registers':{'state':'explicit','locations':[
            {'location':{'kind':'register','register':f'{kind}{i}','width':4},
             'effect':'preserved' if kind=='A' and i in (2,7) else 'clobbered'}
            for kind in ('D','A') for i in range(8)]},'memory':{'state':'unknown'},'escapes':{'state':'unknown'}}})
    check('Pair_second(a2)' in downstream(), 'explicit call identity did not preserve loaded pointer role')
    clean_reopen_agreement(session)
    undo(session,identity['action'])
    undo(session,pointer_input['action'])
    check('Pair_second(a2)' not in downstream(), 'removing identity retained the dependent field')
    slot_changed = mutate(session, 'target.absolute_storage_slot.add', {'address':0x102A,'size':4,
        'symbol':'changed_record','storage_kind':'pointer'})
    check('changed_record' in session.call('inspect',source_offset=8)['instructions']['items'][0]['text'], 'slot replacement did not update load')
    slot_removed = mutate(session, 'target.absolute_storage_slot.remove', {'address':0x102A})
    check('changed_record' not in source(session), 'removed slot identity remained')
    clean_reopen_agreement(session)
    for result in (slot_removed,slot_changed,slot): undo(session,result['action'])
    for result in reversed(types): undo(session,result['action'])
    check(source(session)==before, 'caller/shared-storage inverse differs')
    clean_reopen_agreement(session)
    return {'resolved_direct_call':True,'recorded_input_model':True,'nominal_role_is_not_physical_target':True,
            'add_change_remove':True,'exact_inverse':True}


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
    """The same normal route must own the compound revision, never child HEADs."""
    import shutil
    import tempfile
    from pathlib import Path

    from tests.restore_workflow.fixture import ROOT
    from tests.test_disk_set import fixture as disk_fixture

    with tempfile.TemporaryDirectory() as tmp:
        destination = Path(tempfile.mkdtemp(prefix='restore_contract_disk_', dir=ROOT/'targets'))
        destination.rmdir()
        _, target, paths, _ = disk_fixture(Path(tmp),project_root=ROOT,target_name=destination.name)
        try:
            nested = type(session)(session.origin, disk_session_fixture(destination,paths))
            nested.requests = session.requests
            admitted = nested.call('state', migrate_current_definitions=True, media_paths=paths)
            check(admitted.get('authority') == 'current_definitions_review_v1',
                  'disk owner silently used replay instead of the replacement')
            check(set(admitted['owners']) == {'main','overlay','palette'}, 'canonical owner inventory differs')
            check(admitted.get('linked_views') == {'return_view':{'owner':'main','offset':2}}, 'normal disk state lacks the exact linked-view owner/offset mapping')
            base = admitted['revision']
            # The replacement must not reopen the legacy package, metadata,
            # source or journals. Only current definitions and originals remain.
            for child in destination.iterdir():
                if child.name=='.restore-current':continue
                if child.is_dir():shutil.rmtree(child)
                else:child.unlink()
            baseline_export=nested.call('export',revision=base)
            for member in ('main', 'overlay', 'return_view'):
                page = nested.call('query', kind='instructions', member_id=member, media_paths=paths, limit=1)
                check(page.get('authority') == 'current_definitions_review_v1', 'disk member left current definitions')
            row = nested.call('inspect', member_id='return_view', source_offset=0, media_paths=paths)
            check(row['canonical_owner']=='main' and row['owner_source_offset']==2, 'view coordinates not mapped to owner')
            changed = nested.call('interpret', member_id='return_view', expected_revision=base, media_paths=paths,
                command_id='comment.edit', parameters={'text':'Canonical linked return.'},
                context=row['commands']['context'], evidence={'reason':'Linked-view ownership control.',
                    'evidence_refs':[row['locator']['row_key']]})
            state = nested.call('state', media_paths=paths)
            check(changed['owner_revision']==state['owners']['main'],'saved response returned an older owner revision')
            frozen_export=nested.call('export',revision=base)
            check(frozen_export['revision']==base and frozen_export['package']==baseline_export['package'],
                  'frozen compound export followed newer owner state')
            check(state['owners']['main'] != admitted['owners']['main'], 'canonical owner not saved')
            check(state['owners']['overlay']==admitted['owners']['overlay'] and
                  state['owners']['palette']==admitted['owners']['palette'], 'unrelated owner changed')
            for member in ('main','return_view'):
                observed=nested.call('inspect',member_id=member,source_offset=2 if member=='main' else 0,media_paths=paths)
                check('Canonical linked return.' in str(observed), 'linked comment not visible in owner')
            overlay=nested.call('inspect',member_id='overlay',source_offset=2,media_paths=paths)
            check('Canonical linked return.' not in str(overlay), 'same-address overlay acquired linked edit')
            from tests.restore_workflow.fixture import fresh_server
            with fresh_server() as (origin, work):
                fresh=type(session)(origin,nested.fixture);fresh.requests=nested.requests
                reopened=fresh.call('inspect',member_id='return_view',source_offset=0,media_paths=paths)
                check('Canonical linked return.' in str(reopened), 'fresh process lost canonical save')
            check(not any(work.values()),'disk reopen replayed or discovered code')
            proof=nested.call('verify',expected_revision=state['revision'],media_paths=paths)
            check(proof['exact'] and proof['coverage']['complete'], 'frozen rebuilt media proof incomplete')
            check({k:v['sha256'] for k,v in proof['media'].items()}==
                  {k:hashlib.sha256(Path(v).read_bytes()).hexdigest() for k,v in paths.items()},
                  'replacement rebuilt image or opaque tail differs from authenticated originals')
            check(all(r['native_exact'] and r['vasm_exact'] for r in proof['members'].values()
                      if r['kind']=='independent_assembly'), 'replacement did not independently assemble owners')
            # Correct proof/action accepted; wrong owner and stale revisions are explicit controls.
            matching=nested.call('review',member_id='main',expected_revision=state['revision'],media_paths=paths,
                verification_id=proof['receipt_id'],action_id=changed['action']['action_id'],decision='accept',reason='Exact compound source proof.')
            check(matching['decision']['action']=='accept_fact','matching current proof refused')
            for body in (
                {'operation':'review','member_id':'overlay','expected_revision':state['revision'],
                 'verification_id':proof['receipt_id'],'action_id':changed['action']['action_id'],'decision':'accept','reason':'Wrong owner control.'},
                {'operation':'rollback','member_id':'main','expected_revision':base,'action_id':changed['action']['action_id']}):
                op=body.pop('operation')
                try:nested.call(op,media_paths=paths,**body)
                except OperationRefusal:pass
                else:raise AssertionError('wrong-owner/stale disk receipt accepted')
            inverse=nested.call('rollback',member_id='return_view',expected_revision=state['revision'],
                action_id=changed['action']['action_id'],media_paths=paths)
            check(inverse['revision']==base,'linked inverse did not restore exact compound revision')
            try:nested.call('review',member_id='main',expected_revision=base,media_paths=paths,
                verification_id=proof['receipt_id'],action_id=changed['action']['action_id'],decision='accept',reason='Stale proof control.')
            except OperationRefusal:pass
            else:raise AssertionError('old proof certified the restored revision')
            # Semantic edit must save, reopen and undo through the same normal writer too.
            row=nested.call('inspect',member_id='return_view',source_offset=0,media_paths=paths)
            edit=nested.call('interpret',member_id='return_view',expected_revision=base,media_paths=paths,
                command_id='target.code_label.add',parameters={'hunk':0,'addr':2,'name':'linked_return'},
                context=row['target_context'],evidence={'reason':'Canonical code-label control.','evidence_refs':[row['locator']['row_key']]})
            if edit.get('pending'):
                edit=nested.complete(edit,member_id='main')
            state=nested.call('state',media_paths=paths)
            label=nested.call('inspect',member_id='main',source_offset=2,row_kind='label',media_paths=paths)
            check('linked_return' in str(label),'semantic owner label did not save')
            semantic_revision=edit['revision']
            overlay_row=nested.call('inspect',member_id='overlay',source_offset=0,media_paths=paths)
            later=nested.call('interpret',member_id='overlay',expected_revision=state['revision'],media_paths=paths,
                command_id='comment.edit',parameters={'text':'Later unrelated overlay work.'},
                context=overlay_row['commands']['context'],evidence={'reason':'Historical job result control.',
                    'evidence_refs':[overlay_row['locator']['row_key']]})
            observed_job=nested.call('state',member_id='main',job_id=edit['job']['job_id'],media_paths=paths)
            check(observed_job['job']['result']['revision']==semantic_revision and observed_job['revision']==later['revision'],
                  'historical semantic result was relabelled as the newer project')
            check(observed_job['job']['discarded_work']==observed_job['job']['retried_work']==0,
                  'unrelated owner save discarded or retried the original job')
            inverse=nested.call('rollback',member_id='main',expected_revision=later['revision'],
                action_id=edit['action']['action_id'],media_paths=paths)
            check('Later unrelated overlay work.' in str(nested.call('inspect',member_id='overlay',source_offset=0,media_paths=paths)),
                  'selective semantic inverse lost the independent owner comment')
            nested.call('rollback',member_id='overlay',expected_revision=inverse['revision'],
                action_id=later['action']['action_id'],media_paths=paths)
            check(nested.call('state',media_paths=paths)['revision']==base,'semantic and independent owner inverses not exact')
            from tests.restore_workflow.extended import normal_atomic_publication
            atomic=normal_atomic_publication(nested)
            return {'linked_owner':'main','overlay_unchanged':True,'fresh_no_replay':True,
                    'source_assembled_media_exact':True,'stale_and_wrong_owner_refused':True,
                    'atomic_interruption_control':atomic['normal_cli'],'normal_interruption_stages':atomic['stages'],'semantic_save_inverse':True,'historical_job_revision_preserved':True,
                    'qualification_fixture':{'kind':'synthetic_disk_set',
                        'definition_source':'tests/test_disk_set.py',
                        'media':{k:{'size':Path(v).stat().st_size,'sha256':hashlib.sha256(Path(v).read_bytes()).hexdigest()}
                                 for k,v in paths.items()},'canonical_owners':['main','overlay','palette'],
                        'linked_views':{'return_view':{'owner':'main','offset':2,'size':2}}}}

        finally:
            shutil.rmtree(destination)


def cold_work_scale(session):
    from tests.restore_workflow.scaling import raw_scale
    return raw_scale(session)


def disk_work_scale(session):
    from tests.restore_workflow.scaling import disk_scale
    return disk_scale(session)


def disk_data_owner(session):
    from tests.restore_workflow.extended import data_owner
    return data_owner(session)


def retained_equates(session):
    from tests.restore_workflow.families import equates
    return equates(session)

def retained_rsset(session):
    from tests.restore_workflow.families import rsset
    return rsset(session)

def retained_layout_metadata(session):
    from tests.restore_workflow.families import layout_metadata
    return layout_metadata(session)

def retained_element_reference(session):
    from tests.restore_workflow.families import element_reference
    return element_reference(session)

def retained_execution_views(session):
    from tests.restore_workflow.families import views
    return views(session)

def retained_observation_views(session):
    from tests.restore_workflow.families import views
    return views(session,observation=True)

def retained_runtime_ranges(session):
    from tests.restore_workflow.families import observed_ranges
    return observed_ranges(session)

def retained_memory_regions(session):
    from tests.restore_workflow.families import memory_regions
    return memory_regions(session)

def retained_hardware_inputs(session):
    from tests.restore_workflow.families import hardware_inputs
    return hardware_inputs(session)

def retained_source_assets(session):
    from tests.restore_workflow.families import source_assets
    return source_assets(session)

def retained_output_policy(session):
    from tests.restore_workflow.families import output_policy
    return output_policy(session)

def retained_scoped_routes(session):
    from tests.restore_workflow.routing import scoped_elements
    return scoped_elements(session)

def retained_member_input(session):
    from tests.restore_workflow.extended import member_input
    return member_input(session)


def live_working_session(session):
    from tests.restore_workflow.working_session import working_session
    return working_session(session)


CASES = {**{name:globals()[name] for name in ('retained_equates','retained_rsset','retained_layout_metadata',
    'retained_element_reference','retained_execution_views','retained_observation_views','retained_runtime_ranges',
    'retained_memory_regions','retained_hardware_inputs','retained_source_assets','retained_output_policy',
    'retained_scoped_routes','retained_member_input')},'ordinary_work_scale':cold_work_scale, 'references': references, 'rename': rename,
         'comments': comments, 'types_create_change_remove': types,
         'layouts_create_change_remove': layouts, 'record_binding': record_binding,
         'code_data_decisions': code_data, 'code_label_lifecycle':code_labels, 'shared_code_reachability':shared_code_reachability, 'data_definition_lifecycle': data_definition_lifecycle,
         'indirect_dependency_refusal': indirect_dependency_refusal, 'disk_work_scale':disk_work_scale,'disk_data_owner':disk_data_owner,
         'durable_undo_reopen': durable_undo,
         'callers_shared_storage': callers_shared_storage,
         'concurrent_unrelated': concurrent_unrelated,
         'concurrent_conflict': concurrent_conflict,
         'concurrent_semantic_independent': concurrent_semantic_independent,
         'frozen_verification_overlap': frozen_verification,
         'disk_set_replacement': disk_set_replacement,
         'live_working_session':live_working_session}

from tests.restore_workflow.retained_routes import seed_primitives,export_transport
CASES.update(retained_seed_primitives=seed_primitives,retained_export_transport=export_transport)

from tests.restore_workflow.record_ranges import record_ranges
CASES["retained_record_ranges"] = record_ranges

from tests.restore_workflow.disk_record_ranges import disk_record_ranges
CASES["disk_record_ranges"] = disk_record_ranges

from tests.restore_workflow.review_notes import portable_review_notes
CASES["portable_review_notes"] = portable_review_notes

from tests.restore_workflow.string_selections import string_selections
CASES["retained_string_selections"] = string_selections

from tests.restore_workflow.asset_pointer_selections import asset_pointer_selections
CASES['retained_asset_pointer_selections'] = asset_pointer_selections

from tests.restore_workflow.code_selections import code_selections
CASES['retained_code_selections'] = code_selections

from tests.restore_workflow.atomic_reviews import atomic_reviews
CASES['retained_atomic_reviews'] = atomic_reviews

from tests.restore_workflow.local_scope_plans import local_scope_plans
CASES['retained_local_scope_plans'] = local_scope_plans

from tests.restore_workflow.publication import frozen_build
CASES['retained_frozen_build'] = frozen_build

from tests.restore_workflow.allocation_plans import allocation_plans
CASES["retained_allocation_plan"] = allocation_plans

from tests.restore_workflow.evidence_operations import behaviour_and_probe
CASES['native_evidence_operations'] = behaviour_and_probe

from tests.restore_workflow.legacy_compatibility import legacy_publication_consumers
CASES['legacy_publication_consumers'] = legacy_publication_consumers

from tests.restore_workflow.predicate_review import authored_predicate_review
from tests.restore_workflow.machine_probe import raw_machine_probe,disk_machine_probe_case
CASES.update(authored_predicate_review=authored_predicate_review,
    machine_probe_raw=raw_machine_probe,machine_probe_disk=disk_machine_probe_case)
