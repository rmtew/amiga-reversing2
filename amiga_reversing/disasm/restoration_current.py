"""Review integration of current definitions through the normal Restore route.

There is no alternate client or renderer here. Explicit one-time admission is
opt-in on a disposable raw project; afterwards only current definitions and
the authenticated original are read. Unimplemented normal operations refuse
rather than falling back to history replay. Production projects are unchanged.
"""
from __future__ import annotations
from amiga_reversing.tools.definition_resources import scoped as resource_scoped


import contextlib
import hashlib
import json
import tempfile
from pathlib import Path

from amiga_reversing.disasm.behaviour_validation import LoadedSource

STORE_DIRECTORY = '.restore-current'
LOADED_SOURCE = LoadedSource(__file__)


def installed(directory):
    return (Path(directory)/STORE_DIRECTORY/'HEAD').is_file()


def _source(directory, project_root):
    from amiga_reversing.disasm.binary_source import (
        RawAddressModel,
        RawBinarySource,
        resolve_target_binary_source,
    )
    source = resolve_target_binary_source(directory, project_root)
    if not isinstance(source, RawBinarySource):
        raise ValueError('current-definition admission currently requires a raw owner; disk-set migration remains unsupported')
    if source.address_model is not RawAddressModel.RUNTIME_ABSOLUTE or source.code_start_offset != 0:
        raise ValueError('unsupported current-definition raw address context; local offsets or prefixed code need explicit admission')
    return source


def admit(directory, *, project_root,source_routing=None,expected_revision=None):
    """The only legacy read. It may replay once and run whole-member discovery."""
    from amiga_reversing.disasm.effective_metadata import effective_metadata_text
    from amiga_reversing.disasm.target_history import target_lock
    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.tools.definition_revisions import RevisionStore

    directory = Path(directory)
    if source_routing not in (None,'source-routes-v2'):raise ValueError('unsupported source routing admission')
    if not directory.is_dir() or directory.parent.resolve() != (Path(project_root)/'targets').resolve():
        raise ValueError('current-definition admission currently requires one existing top-level raw project')
    with target_lock(directory):
        store = RevisionStore(directory/STORE_DIRECTORY)
        if store.resolve_head() is not None:
            current = open_current(directory, project_root=project_root)
            if expected_revision is not None:_require(current,expected_revision)
            if source_routing is not None:
                migrated=current.migrate_source_routing(expected_revision=current.revision)
                return {'revision':migrated.revision,'prior_revision':current.revision,
                    'migration':source_routing,'source_routing':source_routing,
                    'semantic_analysis_runs':0,'one_time_history_read':False,'review_only':True}
            migrated = current.migrate_metadata(expected_revision=current.revision)
            return {'revision':migrated.revision,'prior_revision':current.revision,
                    'migration':'indexed_owner_metadata','semantic_analysis_runs':0,
                    'one_time_history_read':False,'review_only':True}
        if expected_revision is not None:
            raise ValueError('stale admission: no saved revision exists')
        source = _source(directory, project_root)
        text = effective_metadata_text(directory, binary_source=source)
        policy = json.loads(text) if text else {}
        from amiga_reversing.tools.definition_callable_imports import imports
        if imports(policy):raise ValueError('author callable imports only after authenticated canonical project admission')
        document, artifact, elapsed = dc.migrate(
            source.path, policy, member=directory.name,
            source_revision=hashlib.sha256(text.encode()).hexdigest(),
            load_address=source.load_address, entry_address=source.entrypoint,
            capture_source_definitions=True)
        owned_bodies=artifact._definition_owned_bodies
        artifact.close()
        from .manual_actions import load_manual_projection
        from .restoration_current_notes import migrate
        projection=load_manual_projection(directory,binary_source=source)
        document=migrate(document,projection)
        from .restoration_legacy_audit import migrate as migrate_audit
        document=migrate_audit(document,directory,projection)
        from .restoration_current_evidence import migrate as migrate_behaviour
        document=migrate_behaviour(document,directory.name,directory)
        current = store.import_current(document, source.path, expected_parent=None, capture_type_inputs=True,owned_bodies=owned_bodies)
        if source_routing is not None:current=current.migrate_source_routing(expected_revision=current.revision)
        return {'admission_seconds': elapsed, 'revision': current.revision,
                **({'source_routing':source_routing} if source_routing is not None else {}),
                'one_time_history_read': True, 'review_only': True}


def open_current(directory, *, project_root, revision=None):
    from . import restoration_append as append
    if append.installed(directory):
        return append.open_frozen(directory,project_root,selection=revision)
    from amiga_reversing.tools.definition_revisions import RevisionStore
    source = _source(Path(directory), project_root)
    store = RevisionStore(Path(directory)/STORE_DIRECTORY)
    pinned = revision if revision is not None else store.current_root()
    if pinned is None:
        raise ValueError('current definitions not admitted')
    current = store.open_current(source.path, revision=pinned)
    from amiga_reversing.tools.definition_callable_imports import imports,policy
    if imports(policy(current,kind='import')):raise ValueError('canonical callable input requires its current disk project')
    header = current.manifest['header']
    if (header['member'] != Path(directory).name or
            header['context']['load_address'] != source.load_address or
            header['context']['entry_address'] != source.entrypoint):
        raise ValueError('current-definition project/source binding changed')
    return current


def _revision(current):
    from amiga_reversing.tools.definition_publication_outcome import PublishedOutcome
    if isinstance(current,PublishedOutcome):return current.revision_fields()
    return {'revision': current.revision, 'subject_revision': current.revision,
            **({'owner_revision':current.owner_revision,'canonical_owner':current.manifest['header']['member']}
               if getattr(current.store,'project',None) is not None and hasattr(current,'owner_revision') else {}),
            'authority': 'current_definitions_review_v1',
            'tool_authority':current.tool_authority or {'kind':'mutable'},
            **({'input_authority':current.input_authority} if getattr(current,'input_authority',None) is not None else {})}


def _require(current, expected):
    if expected != current.revision:
        raise ValueError('stale_revision: refresh the normal current-definition view and retry')


def _comment(current, offset):
    from amiga_reversing.tools.definition_comment_edit import comment_at
    return comment_at(current,offset)


def _save_comment(current, offset, text):
    old = _comment(current, offset)
    if text is None:
        if old is None:
            raise ValueError('current comment absent')
        return current.remove_comment(offset=offset, expected_revision=current.revision)
    if old is None:
        return current.add_comment(offset=offset, text=text, expected_revision=current.revision)
    return current.replace_comment(offset=offset, text=text, expected_revision=current.revision)


# Scoped commands pass through the existing row/range codecs, then the same
# current owner reducer. This map declares qualified operations, not aliases to
# the replay dispatcher. Exact selected contexts are revalidated before use.
SCOPED_OWNERS = {
    'range.data_block.layout.create': 'target.data_block.layout.create',
    'range.data_block.element.remove': 'target.data_block.element.set',
    'range.data_block.element.represent': 'target.data_block.element.set',
    'range.data_block.records.declare': 'target.data_block.element.set',
    'range.data_block.record_list.declare': 'target.data_block.element.set',
    'row.data_block.element.set': 'target.data_block.element.set',
    'row.data_block.element.bind_type': 'target.data_block.element.set',
    'row.data_block.element.clear_type': 'target.data_block.element.set',
    'range.data_block.element.set': 'target.data_block.element.set',
    'row.data_block.layout.describe': 'target.data_block.layout.describe',
    'row.data_block.element.interpret_ref': 'target.data_block.element.interpret_ref',
}


SCOPED_SEEDS=frozenset(selection+'.seed.data.'+role for selection in ('row','range')
    for role in ('raw','named','byte','word','long','scalar_table','lookup_table','string','named_string','length_prefixed_string','string_control_stream','bitmap','sound_sample','opaque_data','sprite','copper_list','palette','pointer_table','audio_table')) | {'row.seed.code','range.seed.code'}


def _selected_seed_intents(current,target_id,command,context,parameters,refs):
    from amiga_reversing.disasm.manual_action_catalog import listing_catalog_manual_payload,listing_range_catalog_manual_payload,target_catalog_manual_payload
    from amiga_reversing.disasm.restoration_definition_intents import SelectedSeed
    if not isinstance(context,dict) or context.get('kind') not in {'row','range'}:
        raise ValueError('selected seed requires exact row or range scope')
    kind=context['kind'];key='locator' if kind=='row' else 'locators'
    if set(context)!={'kind',key}:raise ValueError('unknown selected seed context fields')
    locators=[context[key]] if kind=='row' else context[key]
    if not isinstance(locators,list) or not 1<=len(locators)<=512:raise ValueError('selected seed needs a bounded source selection')
    code = command in {'row.seed.code','range.seed.code'}
    allowed=set() if code else {'name','end'} if command=='range.seed.data.named_string' else {'name'}
    if parameters is not None and (not isinstance(parameters,dict) or set(parameters)-allowed):
        raise ValueError('selected seed defaults cannot be overridden by hidden parameters')
    if command.endswith('.named_string'):
        if not isinstance(parameters,dict) or not isinstance(parameters.get('name'),str) or not parameters['name'].strip():
            raise ValueError('named string requires its explicit source name')
        if kind=='range' and type(parameters.get('end')) is not int:
            raise ValueError('named range string requires an explicit integer end')
    rows=[]
    for locator in locators:
        if not isinstance(locator,dict):raise ValueError('invalid selected seed locator')
        row,expected,_=_row(current,target_id,{'source_offset':locator.get('start_offset'),'row_kind':locator.get('kind')})
        if locator!=expected:raise ValueError('stale_locator: refresh selected seed context')
        row['row_index']=len(rows);rows.append(row)
    if len({row['row_key'] for row in rows})!=len(rows):
        raise ValueError('ambiguous selected source: repeated row locator')
    if refs!=[row['row_key'] for row in rows]:raise ValueError('selected seed requires exact source evidence')
    payloads=([listing_catalog_manual_payload(rows[0],command,parameters=parameters)] if kind=='row'
              else listing_range_catalog_manual_payload(rows,command,parameters=parameters))
    result=[]
    for action,payload in payloads:
        seed=payload.get('seed',{})
        if code:
            if (action!='create_manual_seed' or seed.get('kind')!='code' or seed.get('hunk')!=0
                    or not any(r['kind'] in {'label','instruction'} and r['start_offset']==seed.get('addr') for r in rows)):
                raise ValueError('code selection requires an exact current instruction or label entry')
            # The catalog asserts entries, not that every selected byte is code.
            # Ordinary native root reachability owns discovery and references.
            result.append(('target.code.seed',SelectedSeed(payload)))
            continue
        if action!='create_manual_seed' or seed.get('kind')!='data' or seed.get('hunk')!=0:
            raise ValueError('selected primitive must remain a current-member data seed')
        covered=[r for r in rows if r['start_offset']<seed['end'] and seed['addr']<r['end_offset']]
        if (not covered or any(r['kind']!='data' for r in covered) or
            covered[0]['start_offset']!=seed['addr'] or
            (covered[-1]['end_offset']!=seed['end'] and not
             (command=='range.seed.data.named_string' and seed['end']<=covered[-1]['end_offset'])) or
            any(a['end_offset']!=b['start_offset'] for a,b in zip(covered,covered[1:]))):
            raise ValueError('selected seed crosses an unsupported source boundary')
        # Reuse the canonical primitive extent/unit check without replacing
        # the scoped role or name. Required defaults cannot be overridden.
        target_catalog_manual_payload('target.data.seed',{'hunk':seed['hunk'],'addr':seed['addr'],
            'end':seed['end'],'unit':('long' if seed['unit']=='pointer' else seed['unit']),'name':seed.get('name') or 'selected_data'})
        normalized='target.data.name' if command.endswith('.named') else 'target.data.seed'
        result.append((normalized,SelectedSeed(payload)))
    return result


def _scoped_owner_intents(current, target_id, command, context, parameters, refs):
    from amiga_reversing.disasm.manual_action_catalog import (
        listing_catalog_manual_payload, listing_range_catalog_manual_payload,
    )
    if not isinstance(context, dict) or context.get('kind') not in {'row', 'range'}:
        raise ValueError('scoped owner edit requires an exact row or range context')
    kind = context['kind']
    locators = [context.get('locator')] if kind == 'row' else context.get('locators')
    if not isinstance(locators, list) or not locators or len(locators) > 512:
        raise ValueError('scoped owner selection must be bounded and nonempty')
    if set(context) != {'kind', 'locator' if kind == 'row' else 'locators'}:
        raise ValueError('unsupported scoped owner context')
    rows = []
    for index, locator in enumerate(locators):
        if not isinstance(locator, dict):
            raise ValueError('invalid scoped owner locator')
        row, expected, _ = _row(current, target_id, {
            'source_offset': locator.get('start_offset'), 'row_kind': locator.get('kind')})
        if locator != expected:
            raise ValueError('stale_locator: reload the exact current source selection')
        row['row_index'] = index
        rows.append(row)
    if refs != [row['row_key'] for row in rows]:
        raise ValueError('scoped owner edit requires its exact selected source evidence')
    if kind == 'row':
        payloads = [listing_catalog_manual_payload(rows[0], command, parameters=parameters)]
    else:
        payloads = listing_range_catalog_manual_payload(rows, command, parameters=parameters)
    composed = command in {
        'range.data_block.layout.create', 'range.data_block.element.remove',
        'range.data_block.element.represent', 'range.data_block.records.declare',
        'range.data_block.record_list.declare'}
    if composed:
        from .restoration_owner_definitions import SelectedOwner
        # Revalidate each codec-owned extent, including all list partitions.
        # New-owner declarations may carry a dependent initial record, but the
        # whole result remains one atomic semantic transaction.
        selected_owners = {r['active_data_block_layout']['layout_id']: r['active_data_block_layout']
                           for r in rows if r.get('active_data_block_layout')}
        result = []
        for action, payload in payloads:
            if action == 'create_manual_data_block_layout':
                owner = payload['data_block_layout']
                if (any(r.get('active_data_block_layout') for r in rows
                        if r['start_offset'] < owner['source_end'] and owner['source_start'] < r['end_offset'])
                        or owner['source_start'] < rows[0]['start_offset'] or owner['source_end'] > rows[-1]['end_offset']):
                    raise ValueError('new owner exceeds the exact unowned selection')
            else:
                elements = payload.get('data_block_elements') or [payload['data_block_element']]
                layout_id = elements[0]['layout_id']
                owner = selected_owners.get(layout_id)
                if owner is None:
                    owner = next((p['data_block_layout'] for a,p in payloads
                                  if a == 'create_manual_data_block_layout' and p['data_block_layout']['layout_id'] == layout_id), None)
                if owner is None:
                    raise ValueError('record range requires a selected owner')
                elements = payload.get('data_block_elements') or [payload['data_block_element']]
                for element in elements:
                    start = owner['source_start'] + element['offset']
                    width = element.get('width', 1)
                    if action in {'remove_manual_data_block_element','represent_manual_data_block_element'}:
                        existing = next((e for e in owner.get('elements', []) if e['offset'] == element['offset']), None)
                        if existing is not None:
                            width = max(width, existing['width'])
                    if (element['layout_id'] != owner['layout_id'] or not
                            rows[0]['start_offset'] <= start < start+width <= rows[-1]['end_offset']):
                        raise ValueError('scoped element exceeds the exact selected owner range')
            result.append((SCOPED_OWNERS[command], SelectedOwner(action, payload)))
        return result
    result = []
    for _, payload in payloads:
        value = next(payload[key] for key in (
            'data_block_layout', 'data_block_element', 'data_block_interpreted_ref') if key in payload)
        value = dict(value)
        # The row codec resolves this exact boundary. Do not let supplied
        # identity parameters redirect it to a different owner or source span.
        owner = rows[0].get('active_data_block_layout')
        if owner is None or value['layout_id'] != owner['layout_id']:
            raise ValueError('scoped owner identity differs from the selected source owner')
        if 'offset' in value:
            start = owner['source_start'] + value['offset']
            width = value.get('width', rows[-1]['end_offset'] - rows[0]['start_offset'])
            if not rows[0]['start_offset'] <= start < start+width <= rows[-1]['end_offset']:
                raise ValueError('scoped element lies outside the exact selected source boundaries')
        binding = value.pop('type_binding', None)
        if binding:
            if binding.get('binding_kind') != 'custom_struct' or any(key.startswith('record_') for key in binding):
                raise ValueError('wider scoped binding requires composed record admission')
            value.update(binding_kind=binding['binding_kind'], type_id=binding['bound_type_id'])
        result.append((SCOPED_OWNERS[command], value))
    return result


def _interpret(current, target_id, body):
    from amiga_reversing.disasm.manual_action_catalog import (
        listing_catalog_manual_payload,
    )
    _require(current, body.get('expected_revision'))
    from amiga_reversing.disasm import restoration_current_semantics as semantics
    from amiga_reversing.disasm import restoration_current_notes as notes
    if body.get('command_id') in notes.COMMANDS:
        return notes.interpret(current,target_id,body)
    if body.get('command_id') in semantics.COMMANDS or body.get('command_id') in SCOPED_OWNERS or body.get('command_id') in SCOPED_SEEDS:
        return _semantic_interpret(current, target_id, body)
    if body.get('command_id') == 'label.rename':
        return _semantic_interpret(current, target_id, body)
    if body.get('command_id') != 'comment.edit':
        raise ValueError('current-definition catalog mutation not yet implemented: '+str(body.get('command_id')))
    context = body.get('context', {})
    locator = context.get('locator', {})
    inspected = _inspect(current, target_id, {'source_offset': locator.get('start_offset'), 'row_kind': locator.get('kind')})
    if context != inspected['commands']['context']:
        raise ValueError('stale_locator: obtain a current normal inspect context')
    evidence = body.get('evidence', {})
    if (not str(evidence.get('reason', '')).strip()
            or evidence.get('evidence_refs', evidence.get('source_evidence_refs')) != [inspected['locator']['row_key']]):
        raise ValueError('comment requires its exact current source evidence')
    _, payload = listing_catalog_manual_payload(inspected['source_definition_row'], 'comment.edit',
                                               parameters=body.get('parameters'))
    comment = payload['comment']
    if 'replace_imported_comment' in body.get('parameters', {}):
        raise ValueError('explicit imported-comment replacement needs its owner binding; unsupported here')
    changed = _save_comment(current, locator['start_offset'], comment['text'])
    token = changed.commit_profile.get('action_id',f'definition-comment:{current.revision}:{changed.revision}:{locator["start_offset"]}')
    return {**_revision(changed), 'action': {'action_id': token, 'kind': 'current_comment'},
            'semantic_analysis_runs': 0, 'commit_profile': changed.commit_profile}


def _semantic_interpret(current, target_id, body):
    return _semantic_batch(current, target_id, {'entries': [body]}, single=True)


def _semantic_batch(current, target_id, body, *, single=False):
    from amiga_reversing.disasm import restoration_current_semantics as semantics
    from amiga_reversing.disasm.manual_action_catalog import (
        listing_catalog_manual_payload,
        target_action_catalog,
    )
    entries = body.get('entries')
    if not isinstance(entries, list) or not entries or len(entries) > 128:
        raise ValueError('semantic batch requires a bounded nonempty entry list')
    intents, comments = [], []
    # Only comment/rename consumers need to retain a source row. Other
    # evidence keeps its canonical key, not a display-sized row per reference.
    # There are at most len(entries) retained contexts, even for a long evidence
    # list. All rows still come from the same authenticated request revision.
    context_refs = set()
    for entry in entries:
        if not isinstance(entry,dict) or entry.get('command_id') not in {'comment.edit','label.rename'}:continue
        evidence=entry.get('evidence',{})
        if not isinstance(evidence,dict):continue
        refs=evidence.get('evidence_refs',evidence.get('source_evidence_refs'))
        if isinstance(refs,list) and len(refs)==1 and isinstance(refs[0],str):context_refs.add(refs[0])
    validated_refs, validated_rows = set(), {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError('invalid semantic entry')
        command, context = entry.get('command_id'), entry.get('context')
        evidence = entry.get('evidence', {})
        refs = evidence.get('evidence_refs', evidence.get('source_evidence_refs'))
        if not str(evidence.get('reason', '')).strip() or not isinstance(refs, list) or not refs:
            raise ValueError('semantic edit requires current source evidence')
        for ref in refs:
            try:
                section, offset, kind = ref.split(':')
                if section != 's0':
                    raise ValueError('wrong section')
                if ref not in validated_refs:
                    # Resolve evidence against this immutable request revision
                    # once. Display catalogs/review-note lists are not inputs
                    # to mutation validation; the normal row producer supplies
                    # the exact locator and accepted source facts.
                    row, locator, _ = _row(current, target_id, {'source_offset': int(offset, 16), 'row_kind': kind})
                    if ref != locator['row_key']:
                        raise ValueError('semantic evidence mismatch')
                    validated_refs.add(ref)
                    if ref in context_refs:validated_rows[ref] = (row, locator)
            except (ValueError, AttributeError) as exc:
                raise ValueError('semantic edit requires an exact accepted source row') from exc
        if command == 'label.rename':
            from amiga_reversing.disasm.listing_context import (
                selected_listing_element_context,
            )
            if len(refs)!=1:
                raise ValueError('stale_locator: rename requires its exact current label')
            row, locator = validated_rows[refs[0]]
            if locator['kind']!='label' or context != {'kind':'row','locator':locator}:
                raise ValueError('stale_locator: rename requires its exact current label')
            selected = selected_listing_element_context(row, {'element_kind': 'label'})
            _, payload = listing_catalog_manual_payload(row, command, element_context=selected,
                                                        parameters=entry.get('parameters'))
            intents.append((command, payload))
        elif command in SCOPED_SEEDS:
            intents.extend(_selected_seed_intents(current,target_id,command,context,entry.get('parameters'),refs))
        elif command in SCOPED_OWNERS:
            intents.extend(_scoped_owner_intents(current, target_id, command, context, entry.get('parameters'), refs))
        elif command in semantics.COMMANDS:
            if context != {'kind': 'target'} or not any(
                    item['action_id'] == command for item in target_action_catalog()):
                raise ValueError('semantic edit requires the current target catalog context')
            intents.append((command, entry.get('parameters')))
        elif command == 'comment.edit':
            if len(refs)!=1:
                raise ValueError('stale_locator: batch comment needs its exact current row')
            row, locator = validated_rows[refs[0]]
            if context != {'kind':'row','locator':locator}:
                raise ValueError('stale_locator: batch comment needs its exact current row')
            if 'replace_imported_comment' in entry.get('parameters', {}):
                raise ValueError('imported comment replacement is unsupported')
            _, payload = listing_catalog_manual_payload(row, command,
                                                        parameters=entry.get('parameters'))
            comments.append((locator['start_offset'], payload['comment']['text']))
        else:
            raise ValueError('current-definition batch mutation not yet implemented: '+str(command))
    if not intents:
        raise ValueError('lexical-only batch dispatch not yet qualified')
    directory = getattr(current.store, "target_directory", current.store.root.parent)
    source = getattr(current.store, "bound_source", None) or _source(directory, directory.parent.parent)
    job = semantics.start(current, directory, source, intents, comments=comments,
                          single=single, entry_count=len(entries))
    return {**_revision(current), 'pending': True, 'job': job,
            'saved': False, 'current_evidence':False, 'evidence_scope':'pending_proposal',
            'semantic_analysis_runs': 0}


def _rollback(current, body):
    _require(current, body.get('expected_revision'))
    token = body.get('action_id', '')
    if token.startswith('definition-note:') and not body.get('redo',False):
        from .restoration_current_notes import undo
        return undo(current,token)
    if token.startswith(('definition-semantic:', 'definition-semantic-with-comments:')) and not body.get('redo', False):
        from amiga_reversing.disasm import restoration_current_semantics as semantics
        try:
            tag, before, after = token.split(':')
        except ValueError as exc:
            raise ValueError('invalid semantic inverse receipt') from exc
        directory = getattr(current.store, "target_directory", current.store.root.parent)
        changed = semantics.undo(current, before, after, restore_comments=tag.endswith('-with-comments'),
                                 directory=directory, source=getattr(current.store, "bound_source", None) or _source(directory, directory.parent.parent))
        return {**_revision(changed), 'semantic_analysis_runs': int('scalar_type_inverse' in changed.commit_profile),
                **({'reconciliation':changed.commit_profile['scalar_type_inverse']} if 'scalar_type_inverse' in changed.commit_profile else {})}
    try:
        tag, before, after, offset = body['action_id'].split(':')
        offset = int(offset)
    except (KeyError, ValueError, AttributeError) as exc:
        raise ValueError('rollback requires the current-definition edit receipt') from exc
    if tag != 'definition-comment' or body.get('redo', False):
        raise ValueError('unsupported current-definition inverse')
    previous = current.store.open_current(current.original, revision=before)
    saved = current.store.open_current(current.original, revision=after)
    if previous.manifest['header'] != current.manifest['header'] or saved.manifest['header'] != current.manifest['header']:
        raise ValueError('inverse subject mismatch')
    if _comment(current, offset) != _comment(saved, offset):
        raise ValueError('conflicting_undo: this comment changed; preserve current work and refresh')
    changed = _save_comment(current, offset, _comment(previous, offset))
    return {**_revision(changed), 'semantic_analysis_runs': 0}


def _instruction(current, offset):
    with contextlib.closing(current.view()) as view:
        result = view.query(offset, expected_revision=current.revision, rendered=True)
    span = result.get('accepted_instruction_span')
    if span is None or span['offset'] != offset:
        raise ValueError('not an exact accepted instruction boundary')
    return {'section_index': 0, 'source_offset': offset, 'size': span['size'],
            'bytes': current.raw[offset:offset+span['size']].hex(),
            'text': result['rendered_instruction'].strip(),
            'operand_facts': result['instruction_evidence'].get('operand_facts', []),
            'typed_accesses_available': False,
            **({'source_input_view':result['source_input_view']} if result.get('source_input_view') else {}),
            'unknowns': ['Optional native diagnostics are not loaded by this source view.']}


def _array_record_end(current, unit, offset):
    """Logical row bounds from an accepted fixed array, not a byte heuristic.

    Keep the parent source definition on the response. Source emission remains
    its original aggregate unit; browsing exposes only proved record starts.
    """
    from amiga_reversing.disasm.record_arrays import validate_record_array_geometry
    if unit['kind'] != 'structured_data' or 'policy/data_block_layouts' not in current.manifest['groups']:
        return None
    records = {r['name']: r for r in current.value('policy/custom_structs')} if 'policy/custom_structs' in current.manifest['groups'] else {}
    ends = []
    for owner in current.value('policy/data_block_layouts'):
        if owner['hunk'] != 0:
            continue
        for element in owner['elements']:
            binding = element.get('type_binding') or {}
            record = records.get(binding.get('bound_type_id'))
            if element['kind'] != 'array' or binding.get('binding_kind') != 'custom_struct' or record is None:
                continue
            start = owner['source_start'] + element['offset']
            end = start + element['width']
            if not start <= offset < end:
                continue
            validate_record_array_geometry(element, record, owner)
            stride = element['array_stride']
            if (offset-start) % stride or unit['source_offset'] > start or unit['source_offset']+unit['source_size'] < end:
                continue
            ends.append(offset+stride)
    if len(ends) > 1:
        raise ValueError('ambiguous accepted array record boundary')
    return ends[0] if ends else None


def _row(current, target_id, body):
    offset = body.get('source_offset')
    if body.get('section_index', 0) != 0 or type(offset) is not int or not 0 <= offset < len(current.raw):
        raise ValueError('inspect requires exact source coordinates in the current member')
    kind = body.get('row_kind', 'instruction')
    if kind == 'label':
        if 'source_globals/symbol_program' in current.manifest['groups']:
            from amiga_reversing.tools.source_symbol_program import label_at
            selected,names=label_at(current,offset);labels=[{**selected,**names}]
        elif getattr(current.store,'backend',None)=='append-first':
            from amiga_reversing.tools.definition_owned_program import key
            name='source_globals/labels';identity=key(0,offset)
            descriptor=current.manifest['groups'][name]['chunks'].get(identity)
            labels=[] if descriptor is None else current.record(name,identity,descriptor=descriptor)
        else:
            labels = [r for r in current.value('source_globals/labels') if r.get('source_offset', 0) == offset]
        if len(labels) != 1:
            raise ValueError('explicit label selection required for ambiguous source labels')
        # A storage label and its runtime alias are one admitted definition,
        # not two competing owners or a reason to rerun discovery.
        label = labels[0]
        name = label.get('storage_name') or label['name']
        if getattr(current.store,'backend',None)=='append-first':
            from amiga_reversing.tools.definition_owned_program import key
            path='policy/absolute_code_labels';identity=key(0,label.get('runtime_address',offset))
            descriptor=current.manifest['groups'][path]['chunks'].get(identity)
            runtime_rows=[] if descriptor is None else [current.record(path,identity,descriptor=descriptor)]
        else:runtime_rows = current.value('policy/absolute_code_labels') if 'policy/absolute_code_labels' in current.manifest['groups'] else []
        runtime_owner = any(r['name'] == name and r['addr'] == label.get('runtime_address') for r in runtime_rows)
        source_name = bool(label.get('storage_name')) or (not label.get('name_is_generated') and not runtime_owner)
        row = {'kind': 'label', 'label': name, 'text': name+':', 'end_offset': offset,
               'canonical_label': name, 'canonical_label_address_domain': 'source' if source_name else 'runtime',
               'canonical_label_address': offset if source_name else label['runtime_address'],
               'canonical_label_hunk': 0}
        if source_name and 'source_globals/symbol_program' in current.manifest['groups']:
            from amiga_reversing.tools.source_symbol_program import policy_rows_at
            declarations=[r for family in ('seeded_code_labels','seeded_code_entrypoints','seeded_entities')
                          for r in policy_rows_at(current,family,offset)]
        elif source_name and getattr(current.store,'backend',None)=='append-first':
            from amiga_reversing.tools import definition_policy_records as policies,definition_physical_policy as physical
            path='policy/seeded_code_labels';identity=key(0,offset)
            descriptor=current.manifest['groups'][path]['chunks'].get(identity)
            declarations=([] if descriptor is None else [current.record(path,identity,descriptor=descriptor)])
            declarations+=policies.coordinate_rows(current,'seeded_code_entrypoints',offset,offset+1)
            declarations+=physical.intersect(current,'seeded_entities',0,offset,offset+1)
        else:
            declarations = runtime_rows if not source_name else [
                r for family in ('seeded_code_labels', 'seeded_code_entrypoints', 'seeded_entities')
                if 'policy/'+family in current.manifest['groups'] for r in current.value('policy/'+family)
                if r.get('hunk') in (None, 0)]
        address = offset if source_name else label['runtime_address']
        comments = {r['comment'] for r in declarations
                    if r.get('name') == name and r.get('addr') == address and r.get('comment')}
        if len(comments) == 1:
            row['source_label_comment'] = next(iter(comments))
        elif comments:
            row['source_label_comment_ambiguous'] = True
        instructions = []
    elif kind == 'data':
        from amiga_reversing.tools import definition_owned_program as primary
        if primary.present(current):
            _,_,value=primary.SourceRead.open(current).point(offset)
            units=[primary.unit(value)]
        elif 'source_globals/symbol_program' in current.manifest['groups']:
            from amiga_reversing.tools.source_symbol_program import source_unit_at
            _,_,_,(_,selected)=source_unit_at(current,offset);units=[selected]
        else:
            group=current.manifest['groups']['source_selections']
            if group['kind']!='paged-list':raise ValueError('data source selections require an address partition')
            units=[unit for descriptor in group['chunks'].values()
                   if descriptor['start']<=offset<descriptor['end']
                   for _,unit in current._chunk('source_selections',descriptor)
                   if unit['section_index']==0 and unit['source_offset']<=offset<unit['source_offset']+unit['source_size']]
        if len(units)!=1 or units[0]['kind']=='instruction':
            raise ValueError('not an exact accepted data boundary')
        unit=units[0]
        record_end = _array_record_end(current, unit, offset)
        if offset != unit['source_offset'] and record_end is None:
            raise ValueError('not an exact accepted data boundary')
        end = record_end if record_end is not None else offset+unit['source_size']
        if not offset<end<=len(current.raw):
            raise ValueError('accepted data extent outside authenticated owner')
        # Browse the accepted definition. Do not reinterpret bytes, invent an
        # instruction or present a placeholder as rendered assembly. The full
        # source uses the same existing native emitter through frozen export.
        row={'kind':'data','text':'','end_offset':end,
             'accepted_source_definition':dict(unit),'rendered_text_available':False}
        instructions=[]
    else:
        instruction = _instruction(current, offset)
        row = {'kind': 'instruction', 'text': instruction['text'], 'bytes': instruction['bytes'],
               'end_offset': offset+instruction['size']}
        instructions = [instruction]
    if row['kind'] == 'data':
        row['bytes'] = current.raw[offset:row['end_offset']].hex()
        owners = [owner for owner in current.value('policy/data_block_layouts')
                  if owner['hunk'] == 0 and owner['source_start'] <= offset
                  and row['end_offset'] <= owner['source_end']] if 'policy/data_block_layouts' in current.manifest['groups'] else []
        if len(owners) > 1:
            raise ValueError('ambiguous current data owner at selected source boundary')
        if owners:
            row['active_data_block_layout'] = owners[0]
    annotation = _comment(current, offset)
    if annotation is not None:
        row['comment_text'] = annotation
    key = f's0:{offset:08X}:{row["kind"]}'
    row.update(section_index=0, addr=offset, start_offset=offset, stable_key=key, row_key=key)
    locator = {'target_id': target_id, 'projection_hash': current.revision, 'row_key': key,
               'section_index': 0, 'start_offset': offset, 'end_offset': row['end_offset'],
               'kind': row['kind']}
    return row, locator, instructions


def _commands(actions, context):
    from amiga_reversing.disasm.restoration_current_semantics import COMMANDS
    result = []
    for action in actions:
        from .restoration_current_notes import COMMANDS as NOTE_COMMANDS
        supported = action['action_id'] in {'comment.edit', 'target.source_export', 'label.rename'} | COMMANDS | SCOPED_OWNERS.keys() | SCOPED_SEEDS | NOTE_COMMANDS
        if action['action_id'] in SCOPED_SEEDS:
            locators=([context.get('locator',{})] if context.get('kind')=='row' else context.get('locators',[]))
            kinds={'instruction','label'} if action['action_id'] in {'row.seed.code','range.seed.code'} else {'data'}
            supported=supported and any(r.get('kind') in kinds for r in locators)
        result.append({**action, 'command_id': action['action_id'],
                       'enabled': bool(action.get('enabled', True)) and supported,
                       'appends_to_manual_action_log': False, 'durable_store': 'current_definitions',
                       'target_context': context,
                       **({'unavailable_reason': 'Current-definition dispatch not implemented; no legacy replay fallback.'} if not supported else {})})
    return result


def _row_actions(row):
    from amiga_reversing.disasm.manual_action_catalog import (
        listing_element_action_catalog,
        listing_row_action_catalog,
    )
    actions = listing_row_action_catalog(row)
    if row['kind'] == 'label':
        actions += [a for a in listing_element_action_catalog(row, {'element_kind': 'label'})
                    if a['action_id'] == 'label.rename']
    return actions


def _inspect(current, target_id, body):
    if type(body.get('include_outgoing_references',False)) is not bool:
        raise ValueError('include_outgoing_references must be boolean')
    row, locator, instructions = _row(current, target_id, body)
    context = {'kind': 'row', 'locator': locator}
    commands = _commands(_row_actions(row), context)
    from .restoration_current_notes import query
    observed=[n for n in query(current)['items'] if n['addr']==row['start_offset'] or
              n['target_kind']=='range' and n['addr']<=row['start_offset']<n.get('end',n['addr'])]
    result = {**_revision(current), 'locator': locator,
            'instructions': {'items': instructions},
            'commands': {'context': {'kind': 'row', 'locator': locator}, 'commands': commands},
            'source_definition_row': row,'review_notes':observed,
            'unknowns': ['Only accepted source definitions are loaded; native full diagnostics remain optional.']}
    if body.get('include_outgoing_references'):
        result['outgoing_references'] = _references(current, {
            'kind':'references','section_index':body.get('section_index',0),
            'source_offset':body['source_offset'],'direction':'outgoing','limit':25})
    return result


def _check_inspect(current, *, held_pin=None):
    """Both views share one final integrity check; current also checks HEAD.

    An explicit held pin is committed and exact, but grants no currency claim.

    No protection is retained across requests. The existing operation frame
    authenticates its exact consumed files/tool at the shared read boundary.
    """
    from amiga_reversing.tools.definition_resources import before_publish
    if held_pin is not None:
        from amiga_reversing.tools.definition_root_selection import RootPin
        if (type(held_pin) is not RootPin or getattr(current.store,'backend',None)!='append-first'
                or current.root_binding!=held_pin):raise ValueError('held inspect exact pin differs')
    with current.store._lock(exclusive=False):
        project = getattr(current.store,'project',None)
        if project is not None:
            if held_pin is None and project.store._head_unlocked()!=project.revision:
                raise ValueError('stale_revision: project moved during current inspect')
            project.validate_inputs()
        elif held_pin is None and current.store._head_unlocked()!=current.revision:
            raise ValueError('stale_revision: owner moved during current inspect')
        if (held_pin is None and getattr(current.store,'backend',None)=='append-first' and
                current.store.current_root()!=current.root_binding):
            raise ValueError('stale_revision: exact append generation moved during current inspect')
        before_publish()


def _check_current_inspect(current):
    return _check_inspect(current)


@resource_scoped
def catalog(directory, target_id, parameters, *, project_root):
    LOADED_SOURCE.require_current()
    from . import restoration_append as append
    if append.installed(directory):return append.catalog(directory,target_id,parameters,project_root=project_root)
    from amiga_reversing.disasm import restoration_current_disk as disk
    if disk.is_current(directory):
        return disk.catalog(directory,target_id,parameters,project_root=project_root)
    current = open_current(directory, project_root=project_root)
    return _catalog(current,target_id,parameters)


def _check_source_locator_bounds(locator,bounds):
    if not isinstance(locator,dict):
        raise ValueError('invalid current-definition source locator')
    start,end=locator.get('start_offset'),locator.get('end_offset')
    if type(start) is not int or type(end) is not int:
        raise ValueError('source selection outside selected disk view')
    # An admitted label locates a byte; it does not own an empty data range.
    point=locator.get('kind')=='label' and start==end
    if not (bounds[0] <= start < bounds[1] and
            (point or start < end <= bounds[1])):
        raise ValueError('source selection outside selected disk view')


def _check_source_context_bounds(context,bounds):
    if not isinstance(context,dict) or context.get('kind') not in {'row','range'}:
        return  # Target contexts have their separate canonical-owner admission.
    locators=[context.get('locator')] if context['kind']=='row' else context.get('locators')
    if not isinstance(locators,list) or not 1<=len(locators)<=512:
        raise ValueError('bounded source selection requires exact locators')
    for locator in locators:
        _check_source_locator_bounds(locator,bounds)


def _catalog(current,target_id,parameters,*,source_bounds=None):
    from amiga_reversing.disasm.manual_action_catalog import listing_range_action_catalog,target_action_catalog
    kind = parameters.get('context')
    if kind == 'target':
        context, actions = {'kind': 'target'}, target_action_catalog()
    elif kind in {'row', 'range'}:
        locators = json.loads(parameters.get('locators', '[]')) if kind == 'range' else [json.loads(parameters.get('locator', '{}'))]
        if not isinstance(locators, list) or not locators or len(locators) > 512:
            raise ValueError('catalog needs a bounded exact locator selection')
        rows = []
        for ordinal, locator in enumerate(locators):
            if not isinstance(locator, dict):
                raise ValueError('invalid current-definition locator')
            if source_bounds is not None:
                _check_source_locator_bounds(locator,source_bounds)
            row, expected, _ = _row(current, target_id, {'source_offset': locator.get('start_offset'), 'row_kind': locator.get('kind')})
            if locator != expected:
                raise ValueError('stale_locator: reload the current revision')
            row['row_index'] = ordinal  # Selection order, not a generated source line.
            rows.append(row)
        context = {'kind': kind, **({'locators': locators} if kind == 'range' else {'locator': locators[0]})}
        actions = listing_range_action_catalog(rows) if kind == 'range' else _row_actions(rows[0])
    else:
        raise ValueError('current-definition catalog context not implemented: '+str(kind))
    return {**_revision(current), 'context': context, 'commands': _commands(actions, context),
            'scope': 'accepted current definitions; unsupported dispatch is disabled explicitly'}


@resource_scoped
def export(directory, target_id, parameters, *, project_root):
    LOADED_SOURCE.require_current()
    from amiga_reversing.disasm import restoration_current_disk as disk
    from . import restoration_append as append
    from .disk_set import is_disk_set
    admitted=append.open_frozen(directory,project_root,selection=parameters.get('revision')) if append.installed(directory) else None
    if (admitted is not None and getattr(admitted.store,'project',None) is not None) or (admitted is None and disk.is_current(directory)):
        return disk.export(directory,target_id,parameters,project_root=project_root,current=admitted)
    from amiga_reversing.disasm.source_export import (
        _join_header_and_source,
        _source_export_header,
    )
    from amiga_reversing.tools import source_definition_records as sr

    allowed = {'revision', 'assembler_profile', 'binary_assets', 'minimum_asset_size', 'structure_macros'}
    if set(parameters)-allowed:
        raise ValueError('unsupported current-definition export options')
    if parameters.get('assembler_profile', 'vasm') != 'vasm' or parameters.get('structure_macros', 'false') not in (False, 'false'):
        raise ValueError('current-definition export currently supports canonical vasm output only')
    current = admitted or open_current(directory, project_root=project_root, revision=parameters.get('revision'))
    output_policy=(current.value('policy/source_output_policy') if 'policy/source_output_policy' in current.manifest['groups'] else {})
    binary_assets = parameters.get('binary_assets', output_policy.get('mode')=='binary_assets')
    if not (type(binary_assets) is bool or type(binary_assets) is str and binary_assets in ('false', 'true')):
        raise ValueError('binary_assets must be boolean')
    binary_assets = binary_assets in (True, 'true')
    minimum_asset_size = parameters.get('minimum_asset_size', output_policy.get('minimum_asset_size',256))
    if isinstance(minimum_asset_size, str) and minimum_asset_size.isascii() and minimum_asset_size.isdecimal():
        minimum_asset_size = int(minimum_asset_size)
    if type(minimum_asset_size) is not int or not 1 <= minimum_asset_size <= 0xFFFFFFFF:
        raise ValueError('minimum_asset_size must be 1..4294967295')
    policy = {key.removeprefix('policy/'): current.value(key) for key in current.manifest['groups'] if key.startswith('policy/')}
    metadata_hash = hashlib.sha256((json.dumps(policy, sort_keys=True, indent=2)+'\n').encode()).hexdigest()
    with sr.source_resource(current, current.original) as artifact:
        # Existing single native source-definition renderer, no semantic analyser.
        text, profile = artifact.inline_source_text_with_profile()
        native_package = artifact.source_package_payload(minimum_asset_size) if binary_assets else None
    header = _source_export_header(target_id, assembler_profile='vasm', metadata_hash=metadata_hash,
                                   target_identity_sha256=current.manifest['header']['input']['sha256'])
    payload = {**_revision(current), 'source_text': _join_header_and_source(header, text, assembler_profile='vasm'),
            'status': 'ok', 'target': target_id, 'metadata_hash': metadata_hash,
            'target_identity_sha256': current.manifest['header']['input']['sha256'],
            'filename': target_id+'-vasm.s', 'assembler_profile': 'vasm', 'header': header,
            'listing_profile': profile, 'non_verification': True,
            'semantic_analysis_runs': 0}
    if native_package is not None:
        from amiga_reversing.disasm.source_export import _attach_native_source_package
        _attach_native_source_package(payload, native_package, minimum_asset_size=minimum_asset_size,
                                      include_root=Path(project_root)/'ext/amiga_includes/ndk_2.0/include')
    return payload


def _verify(current, target_id, *, project_root, directory, options, rendering=None):
    """Freeze definitions for the canonical gate; never lease the live owner."""
    from amiga_reversing.disasm import restoration_verification as verification
    from amiga_reversing.disasm.binary_source import (
        resolve_target_binary_source,
        write_source_descriptor,
    )
    from amiga_reversing.tools import source_definition_records as sr

    verification.LOADED_SOURCE.require_current()
    allowed={'operation','expected_revision','binary_assets','minimum_asset_size','assembler_profile','structure_macros'}
    if set(options)-allowed:raise ValueError('unsupported current-definition verification options')
    if rendering is None:
        exported=export(directory,target_id,{**{k:v for k,v in options.items() if k not in {'operation','expected_revision'}},
                                            'revision':current.root_binding or current.revision},project_root=project_root)
        from amiga_reversing.disasm.source_rendering import SourceRenderingResult
        rendering=SourceRenderingResult(status='ok',source_text=exported['source_text'],
            listing_profile=exported['listing_profile'],workflow_profile={},metadata_hash=exported['metadata_hash'],
            target_identity_sha256=exported['target_identity_sha256'],source_package=exported.get('package'))
    policy = {key.removeprefix('policy/'): current.value(key)
              for key in current.manifest['groups'] if key.startswith('policy/')}
    # The legacy verification envelope requires provenance on entry comments;
    # the portable lexical lane intentionally needs only position and text.
    # Bind missing envelope provenance to this definition, never a fake journal.
    policy['entry_comments'] = [
        {'seed_origin': 'manual_analysis', 'review_status': 'seeded',
         'citation': f'current_definition:{current.revision}:entry_comments:{row["addr"]}', **row}
        for row in policy.get('entry_comments', [])]
    # The existing verifier still expects a project and policy file. Materialize
    # only that small input envelope, not history, a copied project or analysis.
    # Tools/SDK are the exact existing tools; original bytes are never copied.
    with tempfile.TemporaryDirectory(prefix='restore-current-proof-') as folder:
        root = Path(folder)
        for name in ('src', 'tools', 'ext'):
            (root/name).symlink_to(Path(project_root)/name, target_is_directory=True)
        owner = root/'targets'/target_id
        owner.mkdir(parents=True)
        metadata = owner/'target_metadata.json'
        metadata.write_text(json.dumps(policy))
        write_source_descriptor(owner, {'kind': 'raw_binary', 'path': str(current.original),
            'address_model': 'runtime_absolute',
            'load_address': current.manifest['header']['context']['load_address'],
            'entrypoint': current.manifest['header']['context']['entry_address'], 'code_start_offset': 0})
        binary_source = resolve_target_binary_source(owner, root)
        result = verification.verify_rendered(target_id, current.revision, rendering, current.raw,
                                              verification_project_root=root,
                                              current_definition_identity=_verification_identity(current),
                                              current_definition_root_pin=_verification_root_pin(current))
        current._fresh_export_subject(current.original)
        current.authenticate_objects()
        verification.LOADED_SOURCE.require_current()
        return {**_revision(current), **result, 'frozen_revision': current.revision}


def _verification_root_pin(current):
    from amiga_reversing.tools.definition_root_selection import subject_pin
    return subject_pin(current)


def _verification_identity(current):
    return {**{key: current.manifest['header'][key]
            for key in ('schema', 'member', 'input', 'context', 'backend_sha256')},
            **({'tool_authority':current.tool_authority} if current.tool_authority is not None else {})}


def _source_references(current, *, outgoing_source=None):
    """Read accepted source decisions, not speculative facts or relocation anchors."""
    from amiga_reversing.tools import definition_owned_program as primary,definition_physical_policy as physical
    if (outgoing_source is not None and primary.present(current) and
            'source_globals/symbol_program' not in current.manifest['groups'] and
            physical.authority_present(current.manifest['groups'].get(physical.GROUP))):
        refs_group=current.manifest['groups'].get('policy/manual_runtime_address_refs')
        if refs_group is None or refs_group['kind']=='value' and current._chunk('policy/manual_runtime_address_refs',refs_group['object']) in (None,[]):
            physical.require(current)
            _,_,value=primary.SourceRead.open(current).point(outgoing_source)
            unit=primary.unit(value)
            layouts=physical.intersect(current,'data_block_layouts',0,outgoing_source,outgoing_source+1)
            yield from _source_reference_records(current,[unit],value[5],layout_rows=layouts,runtime_rows=[])
            return
    if 'source_globals/symbol_program' in current.manifest['groups']:
        from amiga_reversing.tools import source_symbol_program as symbols
        from amiga_reversing.tools import definition_owned_program as primary
        if outgoing_source is not None and primary.present(current):
            _,_,cell=primary.at(current,outgoing_source)
            from amiga_reversing.tools.definition_policy_records import require as require_policy
            if not require_policy(current):
                symbols.require_binding({'source_globals':{'symbol_program':current.manifest['groups'][symbols.GROUP]['header']},'policy':symbols.policy(current)})
            row=primary.unit(cell)
            units=[]
            if row['source_offset']==outgoing_source and row['kind']=='instruction':
                units=[{**row,'instruction_definition':symbols.selected(current,4,row['source_symbol_row'],instruction=row['instruction_definition'])}]
            expressions=(symbols.selected(current,1,row['source_symbol_row'],expression=row)
                for row in cell[5] if row.get('source_offset',0)==outgoing_source)
            yield from _source_reference_records(current,units,expressions)
            return
        if outgoing_source is not None:
            from amiga_reversing.tools import definition_components as cc
            from amiga_reversing.tools.definition_record_view import _rows
            expression_group=current.manifest['groups']['source_globals/expressions']
            bucket=f'{0:08x}:{outgoing_source//cc.PAGE:08x}:0'
            # Unknown or interleaved representations retain the complete reader.
            if expression_group['kind']=='ordered-list' and expression_group['chunks'].get(bucket[:-1]+'1') is None:
                # Preserve the full reader's semantic-policy freshness guard.
                # These are authored definitions, not whole source/analysis DTOs.
                from amiga_reversing.tools.definition_policy_records import require as require_policy
                if not require_policy(current):symbols.require_binding({'source_globals':{'symbol_program':current.manifest['groups'][symbols.GROUP]['header']},'policy':symbols.policy(current)})
                class Selected:
                    manifest={'header':current.manifest['header'],'groups':{
                        key:current.manifest['groups'][key] for key in ('policy/data_block_layouts','policy/manual_runtime_address_refs')
                        if key in current.manifest['groups']}}
                    def value(self,name):return current.value(name)
                    def _iter_rows(self,name):
                        if name=='source_selections':
                            for row in _rows(current,name,outgoing_source,outgoing_source+1):
                                if row['source_offset']!=outgoing_source:continue
                                if row['kind']=='instruction':
                                    row={**row,'instruction_definition':symbols.selected(current,4,row['source_symbol_row'],instruction=row['instruction_definition'])}
                                yield row
                        elif name=='source_globals/expressions':
                            desc=expression_group['chunks'].get(bucket)
                            if desc is None:return
                            order=cc.order_keys(current.store.root,expression_group)
                            ordinal=sum(expression_group['chunks'][key]['count'] for key in order[:order.index(bucket)])
                            for index,row in enumerate(current._chunk(name,desc)):
                                if row.get('source_section_index',0)==0 and row.get('source_offset',0)==outgoing_source:
                                    yield symbols.selected(current,1,row.get('source_symbol_row',ordinal+index),expression=row)
                        else:raise ValueError('unknown selected reference family')
                yield from _source_references(Selected())
                return
        document=symbols.resolved(current.document())
        class Resolved:
            manifest={**current.manifest,'groups':{name:group for name,group in current.manifest['groups'].items() if name!='source_globals/symbol_program'}}
            def value(self,name):
                value=document
                for part in name.split('/'):value=value[part]
                return value
            def _iter_rows(self,name):return iter(self.value(name))
        yield from _source_references(Resolved())
        return
    if primary.present(current):
        # Incoming/unanchored enumeration is explicitly broad. It reads the
        # same complete owned cells as frozen emission, never retired families
        # or a reconstructed policy/source document. Keep native use ordering.
        units,expressions=primary.interchange(current)
        yield from _source_reference_records(current,units,expressions)
    else:
        yield from _source_reference_records(current,current._iter_rows('source_selections'),
            current._iter_rows('source_globals/expressions'))


def _source_reference_records(current,units,expressions,*,layout_rows=None,runtime_rows=None):
    """Extract references from the accepted producer records, not family aliases."""
    import ctypes as C

    from amiga_reversing.tools import source_definition_records as sr
    from amiga_reversing.tools.definition_revisions import _pin_decoder

    layouts = (current.value('policy/data_block_layouts') if 'policy/data_block_layouts' in current.manifest['groups'] else []) if layout_rows is None else layout_rows
    owner_refs = {ref['data_block_ref_id']: ref for owner in layouts
                  for element in owner['elements'] if (ref := element.get('reference_interpretation'))}
    reference_cells = {(owner['hunk'], owner['source_start']+ref['offset'], ref['target_hunk'], ref['target_offset']): ref
                       for owner in layouts for element in owner['elements']
                       if (ref := element.get('reference_interpretation'))}
    for row in units:
        instruction = row.get('instruction_definition')
        if row['kind'] != 'instruction' or instruction is None:
            continue
        for access in instruction.get('symbol_accesses', []):
            has_target = bool(access.get('has_target'))
            yield {'section_index': row['section_index'], 'source_offset': row['source_offset'],
                   'target_section_index': access.get('target_section_index', 0) if has_target else None,
                   'target_offset': access.get('target_offset', 0) if has_target else None,
                   'symbol': access.get('symbol_name', ''), 'operand_index': access.get('operand_index', 0),
                   'comment_only': bool(access.get('comment_only')), 'kind': 'symbol_reference',
                   'provenance': 'typed_operand'}
    # Use the renderer's own predicate, including its domain/width/part checks.
    # No planner, whole-member decode or analyser is constructed for this query.
    predicate = None
    emitted_data_targets = set()
    for row in expressions:
        if predicate is None:
            dll, _ = _pin_decoder(current.manifest['header']['backend_sha256'])
            predicate = dll.m68k_render_planned_expression_is_source_pointer
            predicate.argtypes, predicate.restype = [C.POINTER(sr.Expression)], C.c_int
        expression = sr._record(sr.Expression, dict(row))
        key = (row.get('source_section_index', 0), row.get('source_offset', 0), row.get('target_section_index', 0), row.get('target_offset', 0))
        owned = reference_cells.get(key, {})
        # The emitter's manual-symbol path explicitly consumes this accepted
        # runtime expression (render_asm_manual_symbol_representation). Its
        # physical edge comes from the admitted owner, never a numeric guess.
        owned_runtime = (row.get('reason') == 'source_bound_runtime_reference'
                         and row.get('has_target') and owned.get('reference_kind') == 'absolute'
                         and row.get('pointer_width') == owned.get('width')
                         and row.get('logical_address') == owned.get('source_value'))
        if predicate(C.byref(expression)) or owned_runtime:
            mode = owned.get('xref_generation_mode', 'bidirectional')
            if mode == 'none':
                continue
            emitted_data_targets.add(key)
            yield {'section_index': row.get('source_section_index', 0), 'source_offset': row.get('source_offset', 0),
                   'target_section_index': row.get('target_section_index', 0), 'target_offset': row.get('target_offset', 0),
                   'symbol': row['target_symbol'], 'operand_index': None, 'comment_only': False,
                   'kind': 'symbol_reference', 'provenance': 'typed_data_pointer', 'xref_generation_mode': mode,
                   **{key: row.get(key, 0) for key in ('pointer_width', 'pointer_address_domain', 'pointer_value_part')}}

    if 'policy/manual_runtime_address_refs' in current.manifest['groups']:
        from amiga_reversing.disasm.effective_metadata import _data_block_interpreted_ref_symbol
        for ref in (current.value('policy/manual_runtime_address_refs') if runtime_rows is None else runtime_rows):
            if ref.get('owner_kind') != 'data_block_interpreted_ref' or ref.get('xref_generation_mode') == 'none':
                continue
            if (ref.get('hunk') or 0, ref['addr'], ref['target_hunk'], ref['target_offset']) in emitted_data_targets:
                continue
            yield {'section_index': ref.get('hunk') or 0, 'source_offset': ref['addr'],
                   'target_section_index': ref['target_hunk'], 'target_offset': ref['target_offset'],
                   'symbol': _data_block_interpreted_ref_symbol(owner_refs.get(ref.get('owner_id'), {})) or '',
                   'operand_index': None, 'comment_only': False,
                   'kind': 'symbol_reference', 'provenance': 'accepted_data_owner_reference',
                   'xref_generation_mode': ref.get('xref_generation_mode', 'bidirectional')}


def _definitions(current, body):
    from amiga_reversing.disasm.target_metadata import TargetMetadata
    if set(body)-{'operation','kind','path','expected_revision'}:
        raise ValueError('unsupported current-definition filter')
    path=body.get('path')
    if not isinstance(path,str) or not path.startswith('policy/') or path.count('/')!=1:
        raise ValueError('definitions require an exact current policy family')
    family=path.removeprefix('policy/')
    field=TargetMetadata.__dataclass_fields__.get(family)
    if field is None:
        raise ValueError('unknown current policy family')
    if path in current.manifest['groups']:
        values=current.value(path)
        if family=='source_output_policy' and isinstance(values,dict):values=[values]
        if not isinstance(values,list):raise ValueError('definition query requires a collection family')
    elif field.default==():values=[]  # Exact absence in this immutable revision.
    else:raise ValueError('definition query requires a collection family')
    return {**_revision(current),'available':True,'path':path,'items':values}


def _memory_regions(current,body):
    """Read the exact saved native reference report, never reconstruct on browse."""
    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.disasm.restoration import _envelope,_page,_pagination
    if set(body)-{'operation','kind','expected_revision','limit','cursor','offset'}:
        raise ValueError('memory regions support only revision-pinned pagination')
    filters=_read_scope(current,{'kind':'memory_regions'})
    offset,limit=_pagination(body,current.revision,filters)
    if any(name in current.manifest['groups'] for name in ('source_record_views','source_routine_inputs','source_expression_ownership')):
        raise ValueError('analysis_not_ready: native memory-region references do not cover this revision')
    # The saved report and its source fingerprint consume the same canonical
    # snapshot as rendering, on both stores. Retired family names are not an
    # alternate representation of accepted cells.
    subject,_=current._source_snapshot(current.original)
    policy={k:v for k,v in subject['policy'].items() if k!='entry_comments'}
    items=[]
    if policy.get('memory_regions'):
        report=subject.get('source_dependencies',{})
        if (report.get('schema')!='restore-source-dependencies-v1' or
                report.get('input')!=current.manifest['header']['input'] or
                report.get('backend_sha256')!=current.manifest['header']['backend_sha256'] or
                report.get('policy_sha256')!=dc.sha(dc.canonical(policy)) or
                'memory_regions' not in report or
                any(name in current.manifest['groups'] for name in ('source_record_views','source_routine_inputs','source_expression_ownership'))):
            raise ValueError('analysis_not_ready: native memory-region references do not cover this revision')
        from amiga_reversing.tools.source_definition_records import memory_region_source_identity
        if report.get('memory_region_source_sha256')!=memory_region_source_identity(subject):
            raise ValueError('analysis_not_ready: accepted source references changed after region analysis')
        items=report['memory_regions']['items']
    return _envelope(_page(items,offset,limit,'accepted native memory-region references',[
        'Region declarations are authored assumptions, not runtime observations.',
        'Reference closure excludes unclassified bytes, future callbacks and unmodeled IRQ/alias lifetimes.',
        'A declaration or absent reference does not prove initialization, free memory or safe relocation.']),_revision(current),filters)


def _observed_inputs(current, body):
    """Read recorded converged inputs, never infer an unknown from omission."""
    from amiga_reversing.tools import definition_checkpoint as dc
    if set(body)-{'operation','kind','source_offset','section_index','expected_revision'}:
        raise ValueError('unsupported recorded-input filter')
    offset = body.get('source_offset')
    if body.get('section_index', 0) != 0 or type(offset) is not int:
        raise ValueError('input query requires exact current-member source coordinates')
    _instruction(current, offset)
    if 'source_dependencies' not in current.manifest['groups']:
        return {**_revision(current), 'available':False, 'items':[], 'reason':'No recorded converged input.'}
    from amiga_reversing.tools import definition_owned_program as primary
    local_rows=current.manifest['groups'].get('source_dependency_rows')
    group=(current._chunk('source_dependencies',current.manifest['groups']['source_dependencies']['object'])
           if local_rows or primary.present(current) else current.value('source_dependencies'))
    if group.get('observed_inputs_unavailable'):
        return {**_revision(current), 'available':False, 'items':[], 'reason':group['observed_inputs_unavailable']}
    if any(start<=offset<end for start,end in group.get('unavailable_ranges',[])):
        return {**_revision(current),'available':False,'items':[], 'reason':'Scoped source update withdrew this optional converged observation.'}
    if primary.observation_authority(current,group):
        policy_matches=True
    elif group.get('physical_policy_binding') is not None:
        from amiga_reversing.tools.definition_physical_policy import dependency_binding_current
        policy_matches=dependency_binding_current(current,group)
    elif group.get('component_bound'):
        policy_matches=group.get('scope_epoch_identity')==dc.sha(dc.canonical(current.manifest['groups'].get('source_scope_epoch')))
    else:
        policy = {name.removeprefix('policy/'): current.value(name) for name in current.manifest['groups']
                  if name.startswith('policy/') and name!='policy/entry_comments'}
        policy_matches=group.get('policy_sha256')==dc.sha(dc.canonical(policy))
    if (group.get('schema')!='restore-source-dependencies-v1' or
            group.get('input')!=current.manifest['header']['input'] or
            group.get('backend_sha256')!=current.manifest['header']['backend_sha256'] or
            not policy_matches or
            any(name in current.manifest['groups'] for name in (
                'source_record_views','source_routine_inputs','source_expression_ownership'))):
        return {**_revision(current), 'available':False, 'items':[], 'reason':'Recorded input does not cover current semantic definitions.'}
    from amiga_reversing.tools.source_definition_records import dependency_rows_at
    all_rows=(dependency_rows_at(current,0,offset) if primary.present(current) or local_rows and local_rows.get('schema')==primary.SCHEMA else
        [r for d in local_rows['chunks'].values() if d['start']<=offset<d['end']
         for r in current._chunk('source_dependency_rows',d)] if local_rows else group['rows'])
    rows = [r for r in all_rows if r['kind']==11 and r['section']==0 and r['consumer']==offset]
    items = {}
    for row in rows:
        value = {'register':'A'+str(row['register_index']), 'struct_name':row['result_name'],
                 'pointer_value_known_in_model':bool(row['pointer_value_known']),
                 'source_target':{'section_index':row['target_section'],'source_offset':row['target']}
                     if row['has_source_root'] else None,
                 'array_count':row['array_count'],'array_index':row['array_index'],'byte_cursor':row['byte_cursor']}
        domain=json.loads(row['hardware_inputs_json']) if row.get('hardware_inputs_json') else None
        value['hardware_domain_available']=bool(row.get('hardware_input_available'))
        value['hardware_domain']=domain
        value['hardware_indexed']=None
        if value['hardware_domain_available'] and domain:
            # A declared coordinate system may describe a solved finite domain
            # only at its declared entry and when both native sets agree.
            # Marginal sets downstream do not prove their original correlation.
            matches=[]
            for seed in (current.value('policy/entry_register_seeds') if 'policy/entry_register_seeds' in current.manifest['groups'] else []):
                declared=seed.get('hardware_indexed')
                if seed.get('register')!=value['register'] or seed.get('entry_offset')!=offset or not declared:continue
                words=domain['data_registers'][declared['index_register']]
                offsets=domain['byte_offsets']
                if (domain['base_symbol']==declared['base_symbol'] and words['values']==declared['index_values'] and
                    offsets['values']==[x*declared['stride'] for x in words['values']] and
                    offsets['requires_input_contract'] and words['requires_input_contract']):
                    if declared not in matches:matches.append(declared)
            if len(matches)==1:value['hardware_indexed']=matches[0]
        if value['register'] in items and items[value['register']]!=value:
            raise ValueError('ambiguous recorded register input')
        items[value['register']] = value
    return {**_revision(current), 'available':bool(rows), 'items':list(items.values()),
            'scope':'Recorded converged memory-operand inputs; nominal type, physical target and runtime observation are distinct.',
            **({'reason':'No converged memory-operand input was recorded.'} if not rows else {})}


def _references(current, body):
    from amiga_reversing.disasm.restoration import _envelope, _page, _pagination

    keys = {'kind', 'section_index', 'source_offset', 'symbol', 'direction'}
    if set(body)-keys-{'operation', 'expected_revision', 'limit', 'cursor', 'offset'}:
        raise ValueError('unsupported current-definition reference filter')
    filters = _read_scope(current,{key: value for key, value in body.items() if key in keys})
    page_offset, limit = _pagination(body, current.revision, filters)
    section, offset = body.get('section_index', 0), body.get('source_offset')
    symbol, direction = body.get('symbol'), body.get('direction', 'both')
    if (type(section) is not int or section != 0 or
            ('source_offset' in body and (type(offset) is not int or not 0 <= offset < len(current.raw))) or
            direction not in ('incoming', 'outgoing', 'both')):
        raise ValueError('references require exact current-member coordinates and a valid direction')
    if 'symbol' in body and (not isinstance(symbol, str) or not symbol or len(symbol) > 256):
        raise ValueError('symbol must be a nonempty string of at most 256 characters')
    items = []
    reference_scope='accepted_owner'
    if (getattr(current.store,'backend',None)=='append-first' and direction=='incoming' and offset is not None):
        from amiga_reversing.tools.definition_binding_program import incoming_sources
        from amiga_reversing.tools.definition_binding_program import state as binding_state
        from amiga_reversing.tools import definition_physical_policy as physical
        state=binding_state(current)
        if state is not None and state.get('source_names')=='complete' and state.get('runtime_references')=='complete_empty':
            cells=incoming_sources(current,section,offset,symbol=symbol)
            from amiga_reversing.tools.definition_owned_program import unit
            layouts={}
            for cell in cells:
                for row in physical.intersect(current,'data_block_layouts',section,cell[1],cell[1]+cell[2]):
                    layouts[repr(row)]=row
            records=_source_reference_records(current,[unit(c) for c in cells],[e for c in cells for e in c[5]],layout_rows=list(layouts.values()),runtime_rows=[])
            reference_scope='selected_owned_bindings'
        else:
            # Same accepted primary and reader, deliberately wider: saved
            # runtime/alias records are known, but their selected reverse
            # coverage is not certified. Never substitute an empty result.
            records=_source_references(current)
            reference_scope='complete_owner_for_unclassified_reverse_domain'
    else:records=_source_references(current,outgoing_source=offset if direction=='outgoing' else None)
    for row in records:
        if direction == 'incoming' and row.get('xref_generation_mode') == 'source_only':
            continue
        if symbol is not None and row['symbol'] != symbol:
            continue
        incoming = row.get('xref_generation_mode') != 'source_only' and row['target_section_index'] == section and (offset is None or row['target_offset'] == offset)
        outgoing = row['section_index'] == section and (offset is None or row['source_offset'] == offset)
        # Without a coordinate anchor, include nominal symbols whose physical
        # target is unknown, exactly as the existing native query does.
        if 'section_index' not in body and offset is None:
            items.append(row)
            continue
        if (direction in ('incoming', 'both') and incoming) or (direction in ('outgoing', 'both') and outgoing):
            items.append(row)
    result=_envelope(_page(items, page_offset, limit, 'accepted source operands and pointer expressions',
                          ['Only accepted source operands, pointer expressions and explicit owner runtime references are included.',
                           'Missing inbound references do not prove dead or unexecuted code.']),
                     _revision(current), filters)
    result['reference_scope']=reference_scope
    return result


def _read_scope(current,filters):
    """Opaque pagination binds the same owner and pin as the actual reader."""
    pin=current.root_binding
    return {'query':filters,'owner':current.manifest['header']['member'],
            'pin':pin.record() if pin is not None else None}


def _query(current,body):
    """Canonical read dispatch shared by retained and accepted-primary stores."""
    kind=body.get('kind')
    readers={'definitions':_definitions,'references':_references,
             'memory_regions':_memory_regions,'instruction_inputs':_observed_inputs}
    if kind in readers:return readers[kind](current,body)
    if kind=='instructions':return _instructions(current,body)
    raise ValueError('current-definition query not yet implemented: '+str(kind))


def _instructions(current,body):
    if set(body)-{'operation','kind','expected_revision','section_index','source_offset','end_offset','limit'}:
        raise ValueError('unsupported current instruction filter')
    start,end=body.get('source_offset',0),body.get('end_offset',len(current.raw))
    limit=body.get('limit')
    if limit is not None and (type(limit) is not int or not 1<=limit<=512):raise ValueError('instruction limit must be1..512')
    if (body.get('section_index',0)!=0 or type(start) is not int or type(end) is not int
            or not 0<=start<end<=len(current.raw)):
        raise ValueError('instructions require a valid current-member half-open range')
    from amiga_reversing.tools import definition_owned_program as primary
    if primary.present(current):
        units=(primary.unit(value) for _,_,value in primary.SourceRead.open(current).range(start,end))
    else:units=current._iter_rows('source_selections')
    offsets=[]
    for unit in units:
        if unit['kind']=='instruction' and start<=unit['source_offset']<end:
            offsets.append(unit['source_offset'])
            if limit is not None and len(offsets)==limit:break
            if len(offsets)>512:raise ValueError('instruction query exceeds bounded view; select at most 512 accepted instructions')
    return {**_revision(current),'items':[_instruction(current,offset) for offset in offsets]}


def _review_identity(current):
    return {'owner_identity':_verification_identity(current),'source_bounds':[0,len(current.raw)]}


def _allocation_plan(current, body):
    """Declared geometry over exact accepted source, never an allocator witness."""
    from amiga_reversing.tools.source_definition_records import source_resource
    if set(body)-{'operation','expected_revision','region_id','layout_id','actual_base'}:
        raise ValueError('unsupported allocation plan options')
    _require(current,body.get('expected_revision'))
    if getattr(current.store,'backend',None)=='append-first':
        from amiga_reversing.tools.definition_allocation_inputs import plan
        planning_work={}
        proposal=plan(current,body.get('region_id'),body.get('layout_id'),body.get('actual_base'),work=planning_work)
        _check_current_inspect(current)
    else:
        with source_resource(current,current.original) as artifact:
            artifact._fresh_export_inputs()
            proposal=artifact.runtime_allocation_plan(body.get('region_id'),body.get('layout_id'),body.get('actual_base'))
            artifact._fresh_export_inputs()
        with current.store._lock(exclusive=False):
            if current.store._head_unlocked()!=current.revision:
                raise ValueError('stale_revision: source moved during allocation planning')
    return {**_revision(current),**({'planning_work':planning_work} if getattr(current.store,'backend',None)=='append-first' else {}),**({'definition_root_pin':current.root_binding.record()} if getattr(current,'root_binding',None) is not None else {}),'plan':proposal,'source_definitions_changed':False,
            'runtime_observation':False,'semantic_analysis_runs':0}


def _behaviour(current,target_id,body):
    from . import restoration_verification as verification
    if set(body)-{'operation','expected_revision','contract_id','previous_receipt_id','manifest','capture'}:
        raise ValueError('unsupported current behaviour options')
    if body.get('manifest') is not None or body.get('capture') is not None:
        raise ValueError('native CPU profile does not accept external captures or derived manifests')
    _require(current,body.get('expected_revision'))
    result=verification.run_behaviour(target_id,current.revision,body,current=current)
    current._fresh_export_subject(current.original)
    if getattr(current.store,'backend',None)=='append-first':
        _check_current_inspect(current)
    else:
        current.authenticate_objects()
        with current.store._lock(exclusive=False):
            if current.store._head_unlocked()!=current.revision:raise ValueError('stale_revision: source changed during evidence evaluation')
    return {**_revision(current),**result,'source_definitions_changed':False}


def _probe(current,target_id,body):
    from . import restoration_verification as verification
    if set(body)-{'operation','expected_revision','question','scenario','verification_id'}:
        raise ValueError('unsupported current probe options')
    _require(current,body.get('expected_revision'))
    saved=verification.load_receipt(target_id,body.get('verification_id'))
    result=verification.run_probe(target_id,current.revision,body.get('question'),body.get('scenario'),saved,current=current)
    current._fresh_export_subject(current.original)
    if getattr(current.store,'backend',None)=='append-first':_check_current_inspect(current)
    else:current.authenticate_objects()
    with current.store._lock(exclusive=False):
        is_current=current.store._head_unlocked()==current.revision
        if 'source_binding' not in result and not is_current:
            raise ValueError('stale_revision: source changed during native probe')
    return {**_revision(current),**result,'source_definitions_changed':False,
            'frozen_revision':current.revision,'is_current':is_current}


def _review(current,target_id,body,*,batch=False):
    """One proof, every selection validated, one receipt under the writer protocol."""
    if body.get('review_scope')=='bounded_predicate':
        if batch:raise ValueError('bounded predicate review selects one explicit context')
        from .restoration_predicate_review import review
        return review(current,target_id,body)
    from . import restoration_current_reviews as reviews
    from . import restoration_verification as verification
    verification.LOADED_SOURCE.require_current()
    ids,reason=reviews.request(body,batch=batch)
    _require(current,body.get('expected_revision'))
    with current.store._lock(exclusive=False):
        if current.store._head_unlocked()!=current.revision:raise ValueError('stale_revision: review subject moved')
        try:
            saved=verification._verified_receipt(target_id,current.revision,{'receipt_id':body.get('verification_id')},current=current)
        except ValueError as exc:
            if 'Verification subject is stale' in str(exc):
                raise ValueError('stale_verification: proof does not match current source subject') from exc
            raise
        if (saved.get('current_definition_identity')!=_verification_identity(current)
                or saved.get('original_sha256')!=current.manifest['header']['input']['sha256']):
            raise ValueError('stale_verification: proof does not match current source subject')
        reviews.selections(current,ids,bounds=(0,len(current.raw)))
        if getattr(current.store,'backend',None)=='append-first':_check_current_inspect(current)
        current.store.open_current(current.original,revision=current.root_binding or current.revision)
        return {**_revision(current),**reviews.publish(target_id,current.revision,_review_identity(current),ids,reason,saved,batch=batch)}


@resource_scoped
def execute(directory, target_id, body, *, project_root):
    LOADED_SOURCE.require_current()
    from amiga_reversing.disasm import restoration_current_disk as disk
    from amiga_reversing.disasm.disk_set import is_disk_set
    from . import restoration_append as append
    if body.get('storage_backend')=='append-first' or append.installed(directory):
        return append.execute(directory,target_id,body,project_root=project_root)
    if 'read_scope' in body or 'definition_root_pin' in body:
        raise ValueError('explicit held inspect requires the admitted append reader')
    if disk.is_current(directory) or (body.get('migrate_current_definitions') is True and is_disk_set(directory)):
        if 'source_routing' in body:raise ValueError('source routing candidate requires a canonical raw owner; disk admission is unqualified')
        return disk.execute(directory,target_id,body,project_root=project_root)
    operation = body.get('operation')
    if 'tool_authority' in body:
        if operation!='state' or body.get('migrate_current_definitions'):
            raise ValueError('native authority is a separate explicit state transition')
        from .restoration_current_authority import set_tool_authority
        set_tool_authority(directory,body,project_root)
        body={k:v for k,v in body.items() if k not in ('tool_authority','expected_revision')}
    if 'source_routing' in body and not (operation=='state' and body.get('migrate_current_definitions') is True):
        raise ValueError('source routing requires explicit admission')
    if operation == 'state' and body.get('migrate_current_definitions') is True:
        if installed(directory) and 'expected_revision' in body:
            _require(open_current(directory, project_root=project_root), body['expected_revision'])
        receipt = admit(directory, project_root=project_root,source_routing=body.get('source_routing'),expected_revision=body.get('expected_revision'))
        if receipt.get('migration') in ('indexed_owner_metadata','source-routes-v2'):
            body = {k:v for k,v in body.items() if k != 'expected_revision'}
    else:
        receipt = None
    current = open_current(directory, project_root=project_root)
    if 'expected_revision' in body:
        _require(current, body['expected_revision'])
    if 'source_globals/symbol_program' in current.manifest['groups']:
        if operation not in {'state','export','verify','inspect','interpret','interpret_batch','rollback'} and not(operation=='query' and body.get('kind') in {'definitions','references'}):
            raise ValueError('canonical source normal operation not yet qualified; frozen export remains supported')
    if operation == 'state':
        from amiga_reversing.disasm.restoration_current_semantics import job
        return {**_revision(current), 'ready': True, 'job': job(current, body.get('job_id')),
                'admission': receipt, 'semantic_analysis_runs': 0}
    if operation == 'inspect':
        if body.get('include_outgoing_references'):_require(current,body.get('expected_revision'))
        result = _inspect(current, target_id, body)
        if body.get('include_outgoing_references'):_check_current_inspect(current)
        return result
    if operation == 'history':
        from .restoration_legacy_audit import history
        return {**history(current,body), **_revision(current)}
    if operation=='plan_local_scopes':
        from .restoration_current_scopes import raw
        return raw(current,target_id,body)
    if operation=='allocation_plan':
        return _allocation_plan(current,body)
    if operation=='behaviour':
        return _behaviour(current,target_id,body)
    if operation=='probe':
        return _probe(current,target_id,body)
    if operation == 'interpret':
        return _interpret(current, target_id, body)
    if operation == 'interpret_batch':
        _require(current, body.get('expected_revision'))
        return _semantic_batch(current, target_id, body)
    if operation == 'rollback':
        return _rollback(current, body)
    if operation == 'verify':
        _require(current, body.get('expected_revision'))
        return _verify(current, target_id, project_root=project_root,directory=directory,options=body)
    if operation in {'review','review_batch'}:
        return _review(current,target_id,body,batch=operation=='review_batch')
    if operation=='query' and body.get('kind')=='review_receipt':
        from .restoration_current_reviews import read
        return {**_revision(current),**read(target_id,body,current.revision,_review_identity(current))}
    if operation == 'query' and body.get('kind') == 'source_diff':
        from amiga_reversing.tools.definition_source_diff import compare
        if set(body)-{'operation','kind','base_revision','revision','expected_revision'}:
            raise ValueError('unsupported source diff filter')
        if not isinstance(body.get('base_revision'),str) or not isinstance(body.get('revision'),str):
            raise ValueError('source diff requires two explicit immutable revisions')
        before=open_current(directory,project_root=project_root,revision=body['base_revision'])
        after=open_current(directory,project_root=project_root,revision=body['revision'])
        return compare(before,after)
    if operation == 'query' and body.get('kind') == 'review_notes':
        from .restoration_current_notes import query
        return query(current,body)
    if operation == 'query':return _query(current,body)
    raise ValueError(f'current-definition normal operation not yet implemented: {operation}')
