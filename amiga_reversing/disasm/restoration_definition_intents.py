"""Current assertion changes using the normal catalog, reducer and codecs.

Only the current canonical definitions are inputs. Logical identities identify
assertions, never journal events; Git/revisions retain history. Discovery and
source reconciliation belong to the existing native solver, not this reducer.
"""
import json
from dataclasses import replace
from pathlib import Path

from amiga_reversing.disasm import effective_metadata as em
from amiga_reversing.disasm.assembler_profiles import load_assembler_profile
from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
from amiga_reversing.disasm.manual_actions import (
    ManualActionKind,
    _ManualAction,
    _reduce_action_records,
    build_target_identity,
    validate_manual_action_payload,
)
from amiga_reversing.disasm.target_metadata import (
    TargetMetadata,
    target_metadata_json_payload,
)

COMMANDS = frozenset({'target.code.seed','target.data.seed','target.string.seed','target.data.name',
    'target.seed.remove','target.code_label.add','target.code_label.remove',
    'target.code.register_seed.add','target.code.register_seed.remove',
    'target.absolute_storage_slot.add','target.absolute_storage_slot.remove',
    'target.function_summary.add','target.function_summary.remove'})


def _point(row):
    return row.hunk or 0, row.addr


def _register(row):
    return row.hunk or 0, row.entry_offset, row.register


def _data_scope(metadata, value):
    """Scalar/text edits may not absorb another owner or refine an asset."""
    def structured(row):
        return (row.struct_name or row.field_name or row.pointer_struct or
                row.subtype not in (None, 'raw', 'data', 'scalar_table', 'string'))
    if structured(value):
        raise ValueError('wider data ownership required: structured or intentional asset')
    start, end = value.addr, value.end or value.addr+1
    for prior in metadata.seeded_entities:
        if (prior.hunk or 0) != (value.hunk or 0):
            continue
        if prior.addr < end and start < (prior.end or prior.addr+1):
            if structured(prior):
                raise ValueError('wider data ownership required: overlapping structured or intentional asset')
            if prior.addr != start:
                raise ValueError('wider data ownership required: overlapping current data assertion')


def reduce(directory, policy, command, parameters, *, source, identity, spans, size):
    if command not in COMMANDS:
        raise ValueError('unsupported current definition family')
    metadata = TargetMetadata.from_dict(policy)
    if metadata.data_block_layouts:
        raise ValueError('wider assertion reconciliation required: physical owners')
    kind, payload = target_catalog_manual_payload(command, parameters)
    validate_manual_action_payload(payload)
    binding = build_target_identity(source)
    projection = _reduce_action_records(Path(directory), pinned_target_identity=binding,
        current_target_identity=binding, binary_source=source, stronger_metadata=metadata,
        assembler_profile=load_assembler_profile('vasm'), actions=[_ManualAction(
            identity,1,'current-definition',ManualActionKind(kind),payload)],review_items=[])
    if projection.review_items:
        raise ValueError('current assertion requires conflict resolution')
    family, value, key, delete, public = None, None, None, False, payload
    if command in {'target.code.seed','target.data.seed','target.string.seed','target.data.name'}:
        seed = projection.seeds[0]
        code = command == 'target.code.seed'
        family = 'seeded_code_entrypoints' if code else 'seeded_entities'
        value = (em._manual_seed_to_code_entrypoint if code else em._manual_seed_to_data_entity)(seed)
        key = _point
        if value is None or value.hunk != 0 or not 0 <= value.addr < size or (getattr(value,'end',None) or size)>size:
            raise ValueError('current seed lies outside the authenticated source')
        if code and not any(r['section_index']==0 and r['offset']==value.addr for r in spans):
            raise ValueError('control_admission_required: new code root is outside the accepted CFG')
        if not code and any(r['offset'] < (value.end or value.addr+1) and value.addr < r['offset']+r['size'] for r in spans):
            raise ValueError('control_admission_required: data decision would withdraw accepted instructions')
        value = replace(value, source_id='current_definition', citation=identity)
        public = {**payload,'seed':{'seed_id':seed['seed_id']}}
    elif command == 'target.seed.remove':
        matches = [(f,row) for f in ('seeded_entities','seeded_code_entrypoints') for row in getattr(metadata,f)
                   if row.source_locator=='ManualSeed:'+payload['seed_id']]
        if len(matches)!=1:
            raise ValueError('seed removal requires one existing assertion identity')
        family,value = matches[0]
        key,delete = _point,True
        if family=='seeded_code_entrypoints':
            raise ValueError('control_admission_required: code-root retraction needs its reachability contribution')
    elif command.startswith('target.code_label.'):
        family,key = 'seeded_code_labels',_point
        if command.endswith('.add'):
            label = {**projection.labels[0],'_current_definition_intent':True}
            if str(label.get('scope')) not in {'global','ManualLabelScope.GLOBAL'}:
                raise ValueError('wider label ownership required: local declaration')
            value = em._manual_label_to_code_label(label, metadata, projection.labels)
        else:
            matches = [r for r in metadata.seeded_code_labels if r.source_locator=='ManualLabel:'+payload['label_id']]
            if len(matches)!=1: raise ValueError('label removal requires one existing assertion identity')
            value,delete = matches[0],True
    elif command.startswith('target.code.register_seed.'):
        family,key = 'entry_register_seeds',_register
        if command.endswith('.add'):
            value = em._manual_register_seed_to_metadata(projection.register_seeds[0])
            if value is None or value.struct_name not in {r.name for r in metadata.custom_structs}:
                raise ValueError('register input requires an existing named type')
            if not any(r['section_index']==0 and r['offset']==value.entry_offset for r in spans):
                raise ValueError('register input requires an accepted instruction boundary')
        else:
            def logical(row):
                if row.entry_offset is None: return None
                _, data = target_catalog_manual_payload('target.code.register_seed.add', {'hunk':row.hunk or 0,
                    'addr':row.entry_offset,'register':row.register,'struct_name':row.struct_name or 'unknown'})
                return data['register_seed']['register_seed_id']
            matches = [r for r in metadata.entry_register_seeds if logical(r)==payload['register_seed_id']]
            if len(matches)!=1: raise ValueError('register removal requires one existing assertion identity')
            value,delete = matches[0],True
    elif command.startswith('target.absolute_storage_slot.'):
        family,key = 'absolute_storage_slots',lambda row:row.address
        if command.endswith('.add'):
            value = em._manual_absolute_storage_slot_to_metadata(projection.absolute_storage_slots[0])
            if value.pointer_struct and value.pointer_struct not in {r.name for r in metadata.custom_structs}:
                raise ValueError('storage declaration requires an existing pointee type')
        else:
            matches = [r for r in metadata.absolute_storage_slots if r.address==payload['absolute_storage_slot']['address']]
            if len(matches)!=1: raise ValueError('storage removal requires one existing assertion identity')
            value,delete = matches[0],True
    else:
        family,key = 'function_summaries',lambda row:row.function_summary_id
        if command.endswith('.add'):
            value = em._manual_function_summary_to_metadata(projection.function_summaries[0])
            if value is None or value.callable_kind!='direct' or not any(r['offset']==value.entry_offset for r in spans):
                raise ValueError('call contract requires an accepted direct routine')
        else:
            matches = [r for r in metadata.function_summaries if r.function_summary_id==payload['function_summary_id']]
            if len(matches)!=1: raise ValueError('summary removal requires one existing assertion identity')
            value,delete = matches[0],True
    rows = list(getattr(metadata,family))
    if family == 'seeded_entities':
        _data_scope(metadata, value)
    if not delete and hasattr(value, 'citation'):
        value = replace(value, citation=identity)
    matches = [i for i,r in enumerate(rows) if key(r)==key(value)]
    if len(matches)>1: raise ValueError('ambiguous current assertion ownership')
    if family=='seeded_entities' and matches:
        prior = rows[matches[0]]
        if prior.struct_name or prior.field_name or prior.subtype in {'bitmap','sound_sample','opaque_data'}:
            raise ValueError('wider data ownership required: structured or intentional asset')
        if command=='target.data.name':
            value = replace(prior,name=value.name)
    if matches:
        prior = rows[matches[0]]
        if not delete and hasattr(value,'comment') and not value.comment:
            value = replace(value,comment=prior.comment)
        if delete: rows.pop(matches[0])
        else: rows[matches[0]]=value
    elif delete:
        raise ValueError('current assertion disappeared')
    else:
        rows.append(value)
    candidate = replace(metadata,**{family:tuple(rows)})
    wire = target_metadata_json_payload(candidate, selected_fields=[family])
    original = target_metadata_json_payload(metadata, selected_fields=[family])
    raw = policy.get(family,[])
    if len(raw)!=len(original[family]) or any(set(r)-set(original[family][i]) for i,r in enumerate(raw)):
        raise ValueError('current assertion codec cannot preserve unknown source-defining columns')
    return json.loads(json.dumps(wire)), public
