"""Current assertion changes using the normal catalog, reducer and codecs.

Only the current canonical definitions are inputs. Logical identities identify
assertions, never journal events; Git/revisions retain history. Discovery and
source reconciliation belong to the existing native solver, not this reducer.
"""
import json
from dataclasses import dataclass, fields, replace
from pathlib import Path

from amiga_reversing.disasm import effective_metadata as em
from amiga_reversing.disasm import restoration_runtime_definitions as runtime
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

DECLARATIONS = frozenset({'target.equate.add','target.equate.edit','target.equate.represent',
    'target.equate.rename','target.equate.remove','target.rsset_region.add','target.rsset_region.edit',
    'target.rsset_region.rename','target.rsset_region.remove'})


COMMANDS = DECLARATIONS | runtime.COMMANDS | frozenset({'target.source_output.configure','target.code.seed','target.data.seed','target.string.seed','target.data.name',
    'target.seed.remove','target.code_label.add','target.code_label.remove',
    'target.code.register_seed.add','target.code.register_seed.remove','target.code.hardware_indexed_input.add',
    'target.absolute_storage_slot.add','target.absolute_storage_slot.remove',
    'target.function_summary.add','target.function_summary.remove'})


@dataclass(frozen=True)
class SelectedSeed:
    """Internal catalog result after exact source-selection validation.

    JSON clients cannot supply this type. It carries no inferred fields or
    legacy state; the ordinary seed codec/reducer still validates its contents.
    """
    payload: dict


def _point(row):
    return row.hunk or 0, row.addr


def _register(row):
    return row.hunk or 0, row.entry_offset, row.register


def _data_scope(metadata, value, *, selected=False):
    """Selected formats cannot absorb another owner or refine an asset."""
    def structured(row):
        return (row.struct_name or row.field_name or row.pointer_struct or
                row.subtype not in (None, 'raw', 'data', 'scalar_table', 'lookup_table', 'string', 'length_prefixed_string', 'string_control_stream'))
    # A scoped format declaration can classify previously primitive data; it
    # does not admit refining another structured/asset assertion or owner.
    selected_role = selected and value.subtype in {
        'bitmap','sound_sample','opaque_data','sprite','copper_list','palette','pointer_table','audio_table'}
    if structured(value) and not selected_role:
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


def reduce(directory, policy, command, parameters, *, source, identity, spans, size,accepted_owner=None):
    if command not in COMMANDS:
        raise ValueError('unsupported current definition family')
    if command in runtime.COMMANDS:
        return runtime.reduce(directory, policy, command, parameters, source=source, identity=identity, size=size)
    if command=='target.source_output.configure':
        _,payload=target_catalog_manual_payload(command,parameters)
        return {'source_output_policy':payload['source_output_policy']},payload
    metadata = TargetMetadata.from_dict(policy)
    if metadata.data_block_layouts:
        raise ValueError('wider assertion reconciliation required: physical owners')
    from amiga_reversing.tools.definition_callable_imports import ResolvedCallableImport
    if isinstance(parameters,ResolvedCallableImport):
        if command!='target.function_summary.add':raise ValueError('resolved callable input cannot redirect another definition family')
        kind,payload='create_manual_function_summary',{'function_summary':dict(parameters)}
    elif isinstance(parameters,SelectedSeed):
        if command not in {'target.code.seed','target.data.seed','target.data.name'}:
            raise ValueError('selected seed cannot redirect another definition family')
        kind,payload='create_manual_seed',parameters.payload
        if payload.get('seed',{}).get('kind')!=('code' if command=='target.code.seed' else 'data'):
            raise ValueError('selected seed kind disagrees with its current reducer')
    else:
        kind, payload = target_catalog_manual_payload(command, parameters)
    validate_manual_action_payload(payload)
    if command in DECLARATIONS:
        payload = _declaration_payload(metadata,command,payload,identity)
    binding = build_target_identity(source)
    projection = _reduce_action_records(Path(directory), pinned_target_identity=binding,
        current_target_identity=binding, binary_source=source, stronger_metadata=metadata,
        assembler_profile=load_assembler_profile('vasm'), actions=[_ManualAction(
            identity,1,'current-definition',ManualActionKind(kind),payload)],review_items=[])
    if projection.review_items:
        raise ValueError('current assertion requires conflict resolution')
    if command in DECLARATIONS:
        candidate=em._apply_manual_seed_projection(Path(directory),metadata,projection=projection,binary_source=source,accepted_owner=accepted_owner)
        from .authored_subjects import transition
        candidate=TargetMetadata.from_dict(transition(policy,target_metadata_json_payload(candidate),command,parameters,owner=accepted_owner))
        allowed=({'target_equates','manual_representations'} if command.startswith('target.equate.')
                 else {'rsset_layout_regions'})
        changed=[field.name for field in fields(TargetMetadata) if getattr(candidate,field.name)!=getattr(metadata,field.name)]
        if set(changed)-allowed:
            raise ValueError('wider declaration reconciliation required: additional definition family changed')
        return _definition_fields(policy,metadata,candidate,changed),payload
    family, value, key, delete, public = None, None, None, False, payload
    if command in {'target.code.seed','target.data.seed','target.string.seed','target.data.name'}:
        seed = projection.seeds[0]
        code = command == 'target.code.seed'
        family = 'seeded_code_entrypoints' if code else 'seeded_entities'
        value = (em._manual_seed_to_code_entrypoint if code else em._manual_seed_to_data_entity)(seed)
        if isinstance(parameters,SelectedSeed) and value is not None:
            value=replace(value,source_id='current_definition')
        key = _point
        if value is None or value.hunk != 0 or not 0 <= value.addr < size or (getattr(value,'end',None) or size)>size:
            raise ValueError('current seed lies outside the authenticated source')
        if code and any((r.hunk or 0)==0 and r.addr<=value.addr<(r.end or r.addr+1)
                        for r in metadata.seeded_entities):
            raise ValueError('code root overlaps an existing data assertion; retract that owner first')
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
    elif command.startswith('target.code_label.'):
        family,key = 'seeded_code_labels',_point
        if command.endswith('.add'):
            label = {**projection.labels[0],'_current_definition_intent':True}
            if str(label.get('scope')) not in {'global','ManualLabelScope.GLOBAL'}:
                raise ValueError('wider label ownership required: local declaration')
            value = em._manual_label_to_code_label(label, metadata, projection.labels)
            # A required interior label can withdraw an accepted instruction.
            # This source-label reducer does not own control re-admission;
            # refuse before saving an unrenderable accepted definition set.
            if any(r['section_index']==(value.hunk or 0) and
                   r['offset'] < value.addr < r['offset']+r['size'] for r in spans):
                raise ValueError('wider control analysis required: label splits an accepted instruction')
        else:
            matches = [r for r in metadata.seeded_code_labels if r.source_locator=='ManualLabel:'+payload['label_id']]
            if len(matches)!=1: raise ValueError('label removal requires one existing assertion identity')
            value,delete = matches[0],True
    elif command.startswith('target.code.register_seed.') or command=='target.code.hardware_indexed_input.add':
        family,key = 'entry_register_seeds',_register
        if command.endswith('.add'):
            value = em._manual_register_seed_to_metadata(projection.register_seeds[0])
            if value is None or (value.kind.value!='hardware_indexed' and value.struct_name not in {r.name for r in metadata.custom_structs}):
                raise ValueError('register input requires an existing named type')
            if not any(r['section_index']==0 and r['offset']==value.entry_offset for r in spans):
                raise ValueError('register input requires an accepted instruction boundary')
        else:
            def logical(row):
                if row.kind.value=='hardware_indexed':return row.source_evidence_id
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
            if value is None or (value.callable_kind!='import' and (value.callable_kind!='direct' or
                    not any(r['section_index']==value.hunk and r['offset']==value.entry_offset for r in spans))):
                raise ValueError('call contract requires an accepted direct routine')
            if value.callable_kind=='import' and not any(r['section_index']==value.hunk and r['offset']==value.call_site for r in spans):
                raise ValueError('callable import requires an accepted caller site')
        else:
            matches = [r for r in metadata.function_summaries if r.function_summary_id==payload['function_summary_id']]
            if len(matches)!=1: raise ValueError('summary removal requires one existing assertion identity')
            value,delete = matches[0],True
    rows = list(getattr(metadata,family))
    if family == 'seeded_entities':
        _data_scope(metadata, value, selected=isinstance(parameters,SelectedSeed))
    if command=='target.code.hardware_indexed_input.add':
        value=replace(value,source_evidence_id=payload['register_seed']['register_seed_id'])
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
        if not delete and isinstance(parameters,SelectedSeed) and value.name is None:
            value=replace(value,name=prior.name)
        if not delete and hasattr(value,'comment') and not value.comment:
            value = replace(value,comment=prior.comment)
        if delete: rows.pop(matches[0])
        else: rows[matches[0]]=value
    elif delete:
        raise ValueError('current assertion disappeared')
    else:
        rows.append(value)
    candidate = replace(metadata,**{family:tuple(rows)})
    return _definition_fields(policy,metadata,candidate,[family]), public


def _definition_fields(policy,metadata,candidate,families):
    from .authored_subjects import bind_policy,require_policy
    subjects=[row.get('authored_subject') for row in policy.get('custom_structs',[]) if row.get('authored_subject')]
    if subjects:
        owner=subjects[0]['producer']['owner'];require_policy(policy,owner)
        accepted=bind_policy(target_metadata_json_payload(candidate),owner)
        candidate=TargetMetadata.from_dict(accepted)
    wire=target_metadata_json_payload(candidate,selected_fields=families)
    original=target_metadata_json_payload(metadata,selected_fields=families)
    for family in families:
        raw=policy.get(family,[])
        if len(raw)!=len(original[family]) or any(set(r)-set(original[family][i]) for i,r in enumerate(raw)):
            raise ValueError('current assertion codec cannot preserve unknown source-defining columns')
    return json.loads(json.dumps(wire))


def _declaration_payload(metadata,command,payload,identity):
    """Exact existing declaration identity, then the shared projector does it.

    No source text substitution or constant-to-instruction guesswork. Composite
    expression ownership remains outside this admitted declaration boundary.
    """
    import copy
    payload=copy.deepcopy(payload)
    equate=command.startswith('target.equate.')
    name='target_equate' if equate else 'rsset_layout_region'
    value=payload[name]
    if equate:
        key=value.get('previous_name',value['name'])
        matches=[row for row in metadata.target_equates if row.name==key]
    else:
        key=em._manual_rsset_layout_region_key(value)
        matches=[row for row in metadata.rsset_layout_regions
                 if (row.layout_name or 'app',row.base_symbol or '__amiga_app_base__',row.offset)==key]
    if len(matches)>1:raise ValueError('ambiguous current declaration identity')
    if command.endswith('.add'):
        if matches:raise ValueError('current declaration already exists; choose an explicit edit')
    elif not matches:raise ValueError('current declaration does not exist')
    prior=matches[0] if matches else None
    attributes=(('comment','value_representation','value_expression','group','address_domain','extent_bytes') if equate
                else ('layout_name','base_symbol','sizeof_symbol','storage_kind','struct_name','pointer_struct',
                      'semantic_type','parser_role','parser_routine','parse_order'))
    if prior and command.endswith(('.edit','.represent','.rename')):
        for field in attributes:
            previous=getattr(prior,field)
            if field not in value and previous is not None:
                value[field]=getattr(previous,'value',previous)
    if equate and command.endswith('.rename') and any(row.name==value['name'] and row.name!=key for row in metadata.target_equates):
        raise ValueError('declaration rename would replace another owner')
    if equate:
        if value.get('value_expression') is not None or any(
                row.symbol and not row.symbol.isidentifier() for row in metadata.manual_representations):
            raise ValueError('wider declaration reconciliation required: composite source expressions')
        if not command.endswith('.add') and any(row.value_expression for row in metadata.target_equates):
            raise ValueError('wider declaration reconciliation required: authored expression dependencies')
        if prior and command.endswith(('.edit','.represent')) and value['value']!=prior.value and any(
                row.symbol==prior.name for row in metadata.manual_representations):
            raise ValueError('declaration value has an explicit source consumer; retract that reference first')
    else:
        if prior and (prior.struct_name or prior.pointer_struct or prior.storage_kind):
            raise ValueError('wider declaration reconciliation required: typed storage')
        if not command.endswith('.remove'):
            candidate=em._manual_rsset_layout_region_to_metadata(value)
            if candidate is None:raise ValueError('invalid current declaration')
            if candidate.struct_name or candidate.pointer_struct or candidate.storage_kind:
                raise ValueError('wider declaration reconciliation required: typed storage')
            if candidate.size is None:raise ValueError('bounded RSSET declaration requires an explicit size')
            for row in metadata.rsset_layout_regions:
                namespace=(row.layout_name or 'app',row.base_symbol or '__amiga_app_base__')
                if namespace!=key[:2] or row.offset==key[2]:continue
                if row.size is None:raise ValueError('wider declaration reconciliation required: unknown neighboring extent')
                if row.offset<candidate.offset+candidate.size and candidate.offset<row.offset+row.size:
                    raise ValueError('RSSET declaration overlaps another owner')
    if command.endswith(('.add','.edit','.represent')) or not equate and command.endswith('.rename'):
        value.update({('target_equate_id' if equate else 'rsset_layout_region_id'):identity.removeprefix('current_definition:'),'_current_definition_intent':True})
    return payload
