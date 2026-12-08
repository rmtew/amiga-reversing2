"""Assertions over the normal client protocol, shared by old/new implementations.

No private workbench commands are accepted as a substitute. A refusal is a red
case with its exact returned reason, never an omitted interaction.
"""
import hashlib
import subprocess
import tempfile
from pathlib import Path

from amiga_reversing.disasm.manual_action_catalog import target_action_catalog
from tests.restore_workflow.fixture import ROOT, fresh_server


class ContractFailure(AssertionError):
    def __init__(self, reason, evidence):
        super().__init__(reason)
        self.evidence = evidence


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def source(session):
    result = session.call('export')
    check(isinstance(result.get('source_text'), str), 'export did not supply source_text')
    return result['source_text']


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
    return {'incoming_counts': observed}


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
    undo(session, renamed['action'])
    check(source(session) == before, 'rename inverse did not restore exact source')
    return {'dependent_operand': 'record_values(pc)', 'exact_inverse': True}


def comments(session):
    before = source(session)
    first = mutate(session, 'comment.edit', {'text': 'Public fixture reads first word.'}, offset=12)
    check('Public fixture reads first word.' in source(session), 'first comment absent from rendered view')
    second = mutate(session, 'comment.edit', {'text': 'Public fixture reads a word.'}, offset=12)
    text = source(session)
    check('Public fixture reads a word.' in text, 'replacement absent')
    check('Public fixture reads first word.' not in text, 'replacement retained old text')
    undo(session, second['action'])
    check('Public fixture reads first word.' in source(session), 'replacement undo lost prior comment')
    undo(session, first['action'])
    check(source(session) == before, 'last-comment removal did not restore exact source')
    return {'first_replace_last': True, 'exact_inverse': True}


def types(session):
    before = source(session)
    created = mutate(session, 'target.custom_struct.add', {'name': 'Pair', 'size': 4,
        'fields': [{'name': 'first', 'type': 'WORD', 'offset': 0, 'size': 2},
                   {'name': 'second', 'type': 'WORD', 'offset': 2, 'size': 2}]})
    check('Pair' in source(session), 'created record declaration absent')
    changed = mutate(session, 'target.custom_struct_field.rename',
                     {'struct_name': 'Pair', 'offset': 2, 'name': 'other'})
    check('other' in source(session), 'changed record field absent')
    removed = mutate(session, 'target.custom_struct.remove', {'name': 'Pair'})
    check('Pair' not in source(session), 'removed record declaration remains')
    for result in (removed, changed, created):
        undo(session, result['action'])
    check(source(session) == before, 'type add/change/remove inverse mismatch')
    return {'exact_inverse': True}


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
    removed = mutate(session, 'target.data_block.layout.remove', {'layout_id': 'pairs'})
    for result in (removed, resized, renamed, created):
        undo(session, result['action'])
    check(source(session) == before, 'layout inverse mismatch')
    return {'exact_inverse': True}


def record_binding(session):
    before = source(session)
    operations = []
    operations.append(mutate(session, 'target.custom_struct.add', {'name': 'Pair', 'size': 4,
        'fields': [{'name': 'first', 'type': 'WORD', 'offset': 0, 'size': 2},
                   {'name': 'second', 'type': 'WORD', 'offset': 2, 'size': 2}]}))
    operations.append(mutate(session, 'target.data_block.layout.create', {'layout_id': 'pairs',
        'hunk': 0, 'source_start': 28, 'source_end': 36, 'name': 'record_pairs', 'default_unit': 'word'}))
    operations.append(mutate(session, 'target.data_block.element.set', {'layout_id': 'pairs',
        'offset': 0, 'width': 8, 'kind': 'array', 'array_count': 2, 'array_stride': 4,
        'binding_kind': 'custom_struct', 'type_id': 'Pair'}))
    text = source(session)
    check('Pair_second(a0)' in text, 'callee second-field consumer did not become symbolic')
    # A zero displacement may be omitted by the existing renderer. The
    # nonzero callee operand is the discriminating add/retraction assertion.
    check('(a0),d0' in text, 'caller first-word read changed')
    for operation in reversed(operations):
        undo(session, operation['action'])
    check(source(session) == before, 'binding removal did not withdraw exact dependents')
    return {'count': 2, 'stride': 4, 'consumer_offsets': [12, 22], 'exact_inverse': True}


def code_data(session):
    before = source(session)
    result = mutate(session, 'target.code.seed', {'hunk': 0, 'addr': 36, 'name': 'candidate_entry'})
    instructions = session.call('query', kind='instructions', section_index=0, source_offset=36, end_offset=40)
    check([r['bytes'] for r in instructions['items']] == ['7009', '4e75'], 'code decision did not discover referenced body')
    undo(session, result['action'])
    check(source(session) == before, 'code removal changed original source definitions')
    return {'instruction_bytes': ['7009', '4e75'], 'exact_inverse': True}


def frozen_export(session):
    before = source(session)
    revision = session.ready()['revision']
    mutate(session, 'comment.edit', {'text': 'Newer than frozen export.'}, offset=12)
    # Same request in old/new. Legacy rejects it rather than silently exporting HEAD.
    result = session.call('export', revision=revision)
    check(result.get('revision') == revision, 'frozen export has no exact revision binding')
    check(result.get('source_text') == before, 'frozen export drifted to newer current definitions')
    check('Newer than frozen export.' in source(session), 'frozen export lost the newer foreground save')
    return {'revision': revision}


def independent_rebuild(session):
    text = source(session)
    from amiga_reversing.disasm import c_backend
    native, _ = c_backend.assemble_platform_source_text_with_c_backend('amiga-raw', text, project_root=ROOT)
    check(native == session.fixture['raw'], 'native source rebuild differs from original')
    with tempfile.TemporaryDirectory(prefix='restore-contract-oracle-') as temporary:
        path = Path(temporary)
        (path/'fixture.s').write_text(text)
        process = subprocess.run([str(ROOT/'tools/vasmm68k_mot.exe'), '-Fbin', '-quiet',
                                  '-o', str(path/'fixture.bin'), str(path/'fixture.s')],
                                 capture_output=True, text=True, timeout=30)
        check(process.returncode == 0, f'independent assembler refused: {process.stderr}')
        check((path/'fixture.bin').read_bytes() == session.fixture['raw'], 'independent rebuild differs from original')
    return {'native_byte_exact': True, 'vasm_byte_exact': True, 'size': len(native),
            'limit': 'not a frozen-revision media receipt; frozen overlap tested separately'}


def saved_open(session):
    mutate(session, 'comment.edit', {'text': 'Survives fresh process reopen.'}, offset=12)
    before = source(session)
    revision = session.ready()['revision']
    with fresh_server() as (origin, counts):
        reopened = type(session)(origin, session.fixture)
        state = reopened.ready()
        check(state['revision'] == revision, 'fresh process changed saved revision')
        check(source(reopened) == before, 'fresh process lost current source definitions')
        session.requests.extend(reopened.requests)
    if counts['whole_member_builds']:
        raise ContractFailure('ordinary saved reopen reran whole-member construction', counts)
    return {**counts, 'exact_source_reopen': True}


def durable_undo(session):
    before = source(session)
    first = mutate(session, 'comment.edit', {'text': 'First independent comment.'}, offset=12)
    second = mutate(session, 'comment.edit', {'text': 'Unrelated callee comment.'}, offset=22)
    undo(session, first['action'])
    with fresh_server() as (origin, _):
        reopened = type(session)(origin, session.fixture)
        reopened.ready()
        text = source(reopened)
        check('First independent comment.' not in text, 'undone comment remained after restart')
        check('Unrelated callee comment.' in text, 'undo lost unrelated save')
        undo(reopened, second['action'])
        check(source(reopened) == before, 'durable inverse differs after restart')
        session.requests.extend(reopened.requests)
    return {'unrelated_save_preserved': True, 'fresh_process_exact_inverse': True}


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
    from tests.restore_workflow.concurrency import overlap
    return overlap(session, conflicting=True)


def frozen_verification(session):
    from tests.restore_workflow.concurrency import overlap
    return overlap(session, verification=True)


CASES = {'browse_render': browse, 'references': references, 'rename': rename,
         'comments': comments, 'types_create_change_remove': types,
         'layouts_create_change_remove': layouts, 'record_binding': record_binding,
         'code_data_decisions': code_data, 'frozen_export': frozen_export,
         'independent_rebuild': independent_rebuild,
         'saved_open_reopen': saved_open, 'durable_undo_reopen': durable_undo,
         'callers_shared_storage': callers_shared_storage,
         'concurrent_unrelated': concurrent_unrelated,
         'concurrent_conflict': concurrent_conflict,
         'frozen_verification_overlap': frozen_verification}
