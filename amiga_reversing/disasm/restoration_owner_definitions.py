"""Independent current assertions and deterministic data-owner composition.

The portable input group retains assertions which an effective wire projection
can merge/cover. It contains definitions, never binary data or operation history.
Normal layout edits use the same reducer and projector as legacy admission.
"""
import json
from dataclasses import dataclass

from amiga_reversing.tools import definition_checkpoint as dc

GROUP = 'source_policy_inputs'
SCHEMA = 'restore-independent-data-policy-v1'
FAMILIES = ('seeded_entities', 'manual_representations', 'target_equates',
            'manual_runtime_address_refs', 'manual_data_references')
COMMANDS = frozenset({'target.data_block.layout.create', 'target.data_block.layout.rename',
                     'target.data_block.layout.resize', 'target.data_block.layout.remove',
                     'target.data_block.element.set', 'target.data_block.layout.describe',
                     'target.data_block.elements.rename', 'target.data_block.element.interpret_ref'})


@dataclass(frozen=True)
class SelectedOwner:
    """Validated row/range codec result, never accepted from JSON clients."""
    action: str
    payload: dict

    def get(self, key, default=None):
        values = self.payload.get('data_block_elements') or [self.payload.get(
            'data_block_layout', self.payload.get('data_block_element', {}))]
        return values[0].get(key, default)


def fingerprint(policy):
    return dc.sha(dc.canonical({name: policy.get(name, []) for name in FAMILIES}))


def _known_columns(raw_fields, normalized_fields):
    for family in FAMILIES:
        raw, normalized = raw_fields.get(family, []), normalized_fields[family]
        if len(raw) != len(normalized) or any(set(row) - set(normalized[index]) for index, row in enumerate(raw)):
            raise ValueError('wider owner composition required: unknown definition columns in '+family)


def _known_owner_columns(raw, normalized):
    before, after = raw.get('data_block_layouts', []), normalized.get('data_block_layouts', [])
    if len(before) != len(after):
        raise ValueError('unknown owner definition columns')
    for owner, parsed in zip(before, after):
        if set(owner)-set(parsed):
            raise ValueError('unknown owner definition columns')
        elements, accepted = owner.get('elements', []), parsed['elements']
        if len(elements) != len(accepted) or any(set(row)-set(accepted[i]) for i,row in enumerate(elements)):
            raise ValueError('unknown element definition columns')


def validate(document):
    group = document.get(GROUP)
    if group is None:
        return
    if (not isinstance(group, dict) or set(group) != {
            'schema', 'input', 'backend_sha256', 'independent', 'projected_sha256'} or
            group['schema'] != SCHEMA or group['input'] != document['input'] or
            group['backend_sha256'] != document['backend_sha256'] or
            set(group['independent']) != set(FAMILIES) or
            group['projected_sha256'] != fingerprint(document['policy'])):
        raise ValueError('stale or incompatible independent data definitions')


def apply(document, directory, source, command, parameters, *, intent_identity,accepted_owner=None):
    from amiga_reversing.disasm.effective_metadata import (
        reduce_definition_layout_intent,
    )
    from amiga_reversing.disasm.target_metadata import (
        TargetMetadata,
        target_metadata_json_payload,
    )

    validate(document)
    policy = document['policy']
    group = document.get(GROUP)
    if group is None:
        if policy.get('data_block_layouts'):
            raise ValueError('wider migration required: imported owners lack independent assertion provenance')
        group = {'schema': SCHEMA, 'input': document['input'],
                 'backend_sha256': document['backend_sha256'],
                 'independent': {key: policy.get(key, []) for key in FAMILIES}}
    metadata = TargetMetadata.from_dict(policy)
    old = target_metadata_json_payload(metadata)
    # Do not erase a future native/source-defining column that this Python
    # owner projector cannot represent. Missing optional defaults may normalize;
    # unrecognized authored definitions must instead take an explicit fallback.
    _known_columns(policy, old)
    _known_owner_columns(policy, old)
    independent = TargetMetadata.from_dict({**policy, **group['independent']})
    _known_columns(group['independent'], target_metadata_json_payload(independent, selected_fields=FAMILIES))
    candidate = reduce_definition_layout_intent(directory, metadata, command, parameters,
        binary_source=source, intent_identity=intent_identity,
        independent_fields={key: getattr(independent, key) for key in FAMILIES},accepted_owner=accepted_owner)
    wire = target_metadata_json_payload(candidate)
    owned = {*FAMILIES, 'data_block_layouts'}
    if isinstance(parameters, SelectedOwner) and parameters.action in {
            'declare_manual_record_array', 'extend_manual_record_array', 'declare_manual_record_list'}:
        for raw, normalized in zip(policy.get('custom_structs', []), old['custom_structs']):
            if set(raw)-set(normalized) or any(set(f)-set(n) for f,n in zip(raw.get('fields', []),normalized['fields'])):
                raise ValueError('wider record composition required: unknown type definition columns')
        owned.add('custom_structs')

    if any(wire[key] != old[key] for key in old if key not in owned):
        raise ValueError('wider owner composition required: additional definition family changed')
    result = {**document, 'policy': {**policy, **json.loads(dc.canonical({key: wire[key] for key in owned}))}}
    if candidate.data_block_layouts:
        result[GROUP] = {**group, 'projected_sha256': fingerprint(result['policy'])}
    else:
        result.pop(GROUP, None)
    check_scope(result, source=source)
    return result


def check_scope(document, *, source=None):
    from amiga_reversing.disasm.record_arrays import validate_record_array_geometry
    from amiga_reversing.disasm.restoration_current_semantics import _check_type_scope
    records = {row['name']: row for row in document['policy'].get('custom_structs', [])}
    for owner in document['policy'].get('data_block_layouts', []):
        if (owner['hunk'] != 0 or owner['source_end'] > document['input']['size'] or
                owner.get('runtime_start') is not None or owner.get('pointer_table') is not None):
            raise ValueError('wider owner analysis required: runtime or pointer-table ownership')
        if any(span['section_index'] == 0 and span['offset'] < owner['source_end'] and
               owner['source_start'] < span['offset']+span['size']
               for span in document['definitions']['spans']):
            raise ValueError('wider owner analysis required: owner intersects accepted code')
        for element in owner['elements']:
            binding = element.get('type_binding')
            if element.get('reference_interpretation'):
                _check_reference(document, owner, element, source)
            if not binding:
                continue
            if binding.get('binding_kind') != 'custom_struct':
                raise ValueError('wider owner analysis required: non-scalar or composed binding')
            record = records.get(binding.get('bound_type_id'))
            if record is None:
                raise ValueError('record binding requires an existing current type')
            _check_type_scope({'custom_structs': []}, {'custom_structs': [record]})
            validate_record_array_geometry(element, record, owner)
            if binding.get('record_contract') is not None:
                from amiga_reversing.disasm.record_arrays import record_shape
                if binding['record_contract'] != record_shape(record):
                    raise ValueError('composed record differs from its current nominal type')


def _check_reference(document, owner, element, source):
    """Qualify one exact absolute cell against authenticated canonical bytes.

    Displacement/linked domains need their existing wider admission. A declared
    literal alone never certifies the bytes or the target's runtime mapping.
    """
    from amiga_reversing.disasm.binary_source import read_binary_source_bytes
    ref = element['reference_interpretation']
    if (source is None or ref.get('reference_kind') != 'absolute' or
            ref.get('target_hunk') != 0 or ref.get('width') not in (1, 2, 4) or
            ref.get('offset') != element['offset'] or ref.get('width') != element['width']):
        raise ValueError('wider owner analysis required: reference domain')
    start = owner['source_start'] + ref['offset']
    width = ref['width']
    raw = read_binary_source_bytes(source)
    target = ref['target_offset']
    if not (owner['source_start'] <= start < start+width <= owner['source_end'] <= len(raw)
            and 0 <= target < len(raw)):
        raise ValueError('interpreted reference lies outside the authenticated source owner')
    actual = int.from_bytes(raw[start:start+width], 'big')
    if actual != ref['source_value']:
        raise ValueError('interpreted reference source literal differs from authenticated bytes')
    expected = target + document['context']['load_address'] if ref.get('runtime_address') is not None else target
    if actual != expected:
        raise ValueError('interpreted reference target does not match its authenticated address domain')


def compose(document, directory, source):
    """Materialize the current independent assertions and owner list once.

    Used after a dependency-checked owner merge or inverse. No authored action,
    replay, source inference or prior effective projection supplies its inputs.
    """
    from dataclasses import replace
    from pathlib import Path

    from amiga_reversing.disasm.assembler_profiles import load_assembler_profile
    from amiga_reversing.disasm.effective_metadata import _apply_manual_seed_projection
    from amiga_reversing.disasm.manual_actions import (
        _reduce_action_records,
        build_target_identity,
    )
    from amiga_reversing.disasm.target_metadata import (
        TargetMetadata,
        target_metadata_json_payload,
    )

    group = document.get(GROUP)
    if group is None:
        raise ValueError('dependency_conflict: missing independent owner definitions')
    # The lexical writer owns compact comment rows. Do not reinterpret or
    # normalize that unrelated component through the metadata authoring codec.
    parse_policy = {**document['policy'], 'entry_comments': []}
    metadata = TargetMetadata.from_dict(parse_policy)
    _known_columns(document['policy'], target_metadata_json_payload(metadata))
    _known_owner_columns(document['policy'], target_metadata_json_payload(metadata))
    independent = TargetMetadata.from_dict({**parse_policy, **group['independent']})
    _known_columns(group['independent'], target_metadata_json_payload(independent, selected_fields=FAMILIES))
    identity = build_target_identity(source)
    projection = _reduce_action_records(Path(directory), pinned_target_identity=identity,
        current_target_identity=identity, binary_source=source, stronger_metadata=metadata,
        assembler_profile=load_assembler_profile('vasm'), canonical_layouts=document['policy']['data_block_layouts'],
        actions=[], review_items=[])
    inputs = replace(metadata, **{key: getattr(independent, key) for key in FAMILIES})
    result = _apply_manual_seed_projection(Path(directory), inputs, projection=projection,
        binary_source=source, materialize_current_owners=True)
    wire = target_metadata_json_payload(result)
    owned = {*FAMILIES, 'data_block_layouts'}
    policy = {**document['policy'], **json.loads(dc.canonical({key: wire[key] for key in owned}))}
    from .authored_subjects import transition
    policy=transition(document['policy'],policy,'owner.compose',{})
    output = {**document, 'policy': policy, GROUP: {**group, 'projected_sha256': fingerprint(policy)}}
    check_scope(output, source=source)
    return output


def rebind_type_identities(before, candidate, names, directory, source):
    """Keep independent assertions and materialized owner rows in agreement.

    The shared definition reducer moved references, not bytes or geometry.
    Recompose supported owners from their existing independent inputs. Missing
    provenance and unsupported record contracts still refuse explicitly.
    """
    validate(before)
    group=before.get(GROUP)
    if group is None:
        if before['policy'].get('data_block_layouts'):
            raise ValueError('wider migration required: type consumer owners lack independent assertion provenance')
        return candidate
    from amiga_reversing.disasm.target_metadata import (
        TargetMetadata, rename_custom_type_identities, target_metadata_json_payload,
    )
    independent=TargetMetadata.from_dict({**before['policy'],**group['independent']})
    normalized=target_metadata_json_payload(independent,selected_fields=FAMILIES)
    _known_columns(group['independent'],normalized)
    moved=rename_custom_type_identities(independent,names)
    result={**candidate,GROUP:{**group,
        'independent':json.loads(dc.canonical(target_metadata_json_payload(moved,selected_fields=FAMILIES))),
        'projected_sha256':fingerprint(candidate['policy'])}}
    return compose(result,directory,source)


def apply_independent_seed(document,directory,source,command,parameters,*,identity,spans,size):
    """Apply an independent seed without flattening neighbouring owners.

    The normal seed reducer owns assertions; the existing owner composer then
    derives their combined policy. No derived owner field is fed back as a new
    independent assertion or silently overwritten by the seed.
    """
    from . import restoration_definition_intents as definitions
    validate(document)
    if GROUP not in document or not isinstance(parameters,definitions.SelectedSeed):
        raise ValueError('wider assertion reconciliation required: independent ownership unavailable')
    seed=parameters.payload['seed'];start=seed['addr'];end=seed.get('end',start+1)
    if command not in {'target.code.seed','target.data.seed','target.data.name'} or any(
            o['hunk']==seed['hunk'] and o['source_start']<end and start<o['source_end']
            for o in document['policy']['data_block_layouts']):
        raise ValueError('selected assertion overlaps a physical source owner')
    group=document[GROUP]
    independent_policy={**document['policy'],**group['independent'],'data_block_layouts':[]}
    changed,details=definitions.reduce(directory,independent_policy,command,parameters,source=source,
        identity=identity,spans=spans,size=size)
    if set(changed)-(set(FAMILIES)|{'seeded_code_entrypoints'}):
        raise ValueError('independent literal changed another definition family')
    # Code roots are already independent authoritative policy, not derived
    # data-owner assertions. Keep that boundary through owner recomposition.
    independent={key:value for key,value in changed.items() if key in FAMILIES}
    other={key:value for key,value in changed.items() if key not in FAMILIES}
    result=compose({**document,'policy':{**document['policy'],**other},
        GROUP:{**group,'independent':{**group['independent'],**independent}}},directory,source)
    return result,details
