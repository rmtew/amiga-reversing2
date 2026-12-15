from __future__ import annotations

import hashlib
import json
import re
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, fields, replace
from functools import lru_cache
from pathlib import Path
from typing import cast

from amiga_reversing.disasm.behaviour_validation import LoadedSource
from amiga_reversing.disasm.binary_source import (
    BinarySource,
    DiskEntryBinarySource,
    RawAddressModel,
    RawBinarySource,
    resolve_target_binary_source,
)
from amiga_reversing.disasm.decision_journal import decision_journal_report
from amiga_reversing.disasm.manual_actions import (
    ManualActionLogProjection,
    ManualLabelScope,
    ManualSeedKind,
    ManualSeedMode,
    ReviewItemKind,
    load_manual_projection,
    manual_representation_owner_key,
)
from amiga_reversing.disasm.source_numbers import parse_source_int
from amiga_reversing.disasm.target_metadata import (
    AbsoluteCodeLabelMetadata,
    AbsoluteStorageSlotMetadata,
    CustomStructFieldMetadata,
    CustomStructMetadata,
    DataBlockElementKind,
    DataBlockElementMetadata,
    DataBlockLayoutMetadata,
    EntryCommentMetadata,
    EntryRegisterSeedKind,
    EntryRegisterSeedMetadata,
    ExecutionViewMetadata,
    FunctionSummaryMetadata,
    ManualDataReferenceMetadata,
    ManualRepresentationMetadata,
    ManualRepresentationStyle,
    ManualRuntimeAddressRefMetadata,
    RssetLayoutRegionMetadata,
    RssetLayoutStorageKind,
    RssetUseSiteBindingMetadata,
    SeededCodeEntrypointMetadata,
    SeededCodeLabelMetadata,
    SeededEntityMetadata,
    SourceOutputPolicyMetadata,
    SuppressedSeededItemMetadata,
    TargetEquateMetadata,
    TargetMetadata,
    TargetMetadataReviewStatus,
    TargetMetadataSeedOrigin,
    apply_suppressed_seeded_items,
    load_target_metadata,
    target_metadata_json_payload,
    validate_base_displacement_owner,
    validate_base_displacement_range,
    validate_base_displacement_reference,
    validate_data_pointer_table,
)

LOADED_SOURCE = LoadedSource(__file__)


def effective_target_metadata(
    target_dir: Path, *, include_decision_journal: bool = True,
    pending_actions: Sequence[dict[str, object]] = (),
    binary_source: BinarySource | None = None,
) -> TargetMetadata | None:
    metadata, _projection = _effective_metadata_with_manual_projection(
        target_dir, include_decision_journal=include_decision_journal,
        pending_actions=pending_actions, binary_source=binary_source,
    )
    return metadata


def _effective_metadata_with_manual_projection(
    target_dir: Path, *, include_decision_journal: bool,
    pending_actions: Sequence[dict[str, object]], binary_source: BinarySource | None,
) -> tuple[TargetMetadata | None, ManualActionLogProjection]:
    """Share one fresh replay between metadata and its auxiliary wire facts.

    Stronger metadata contributes conflict diagnostics, not different auxiliary
    views/layouts. Keep that checked projection for both consumers, without a
    cache that could outlive this call or hide a later edit/pending action.
    """
    metadata = load_target_metadata(target_dir)
    binary_source = binary_source or resolve_target_binary_source(target_dir)
    projection = load_manual_projection(
        target_dir, binary_source=binary_source,
        stronger_metadata=metadata, pending_actions=pending_actions,
    )
    metadata = _apply_manual_seed_projection(target_dir, metadata, projection=projection, binary_source=binary_source)
    if include_decision_journal:
        metadata = _apply_decision_journal_projection(target_dir, metadata)
    return metadata, projection


def _manual_seed_int(seed: Mapping[str, object], field_name: str) -> int | None:
    value = seed.get(field_name)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return parse_source_int(value)
        except ValueError:
            return None
    return None


def _parse_manual_seed_range(seed: dict[str, object]) -> tuple[int, int, int | None] | None:
    hunk = _manual_seed_int(seed, "hunk") or 0
    addr = _manual_seed_int(seed, "addr")
    end = _manual_seed_int(seed, "end")
    if addr is not None:
        return hunk, addr, end
    raw_range = seed.get("range")
    if not isinstance(raw_range, str):
        return None
    range_text = raw_range.strip()
    if ":" in range_text:
        hunk_text, range_text = range_text.split(":", 1)
        if hunk_text.lower().startswith("h"):
            try:
                hunk = parse_source_int(hunk_text[1:])
            except ValueError:
                return None
    if ".." in range_text:
        start_text, end_text = range_text.split("..", 1)
        try:
            return hunk, parse_source_int(start_text), parse_source_int(end_text)
        except ValueError:
            return None
    try:
        return hunk, parse_source_int(range_text), None
    except ValueError:
        return None


def _manual_seed_text(seed: Mapping[str, object], field_name: str) -> str | None:
    value = seed.get(field_name)
    return value if isinstance(value, str) and value else None


def _mapping_sequence(value: object) -> list[Mapping[str, object]]:
    if isinstance(value, str) or not isinstance(value, list | tuple):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _manual_seed_name(seed: dict[str, object]) -> str:
    name = _manual_seed_text(seed, "name")
    if name is not None:
        return name
    seed_id = _manual_seed_text(seed, "seed_id") or "unnamed"
    safe = "".join(char if char.isalnum() or char == "_" else "_" for char in seed_id)
    return f"manual_seed_{safe}"


def _manual_seed_citation(seed: dict[str, object]) -> str:
    seed_id = _manual_seed_text(seed, "seed_id") or "unnamed"
    return f"manual_action_log:{seed_id}"


def _manual_seed_source_locator(seed: dict[str, object]) -> str:
    seed_id = _manual_seed_text(seed, "seed_id") or "unnamed"
    return f"ManualSeed:{seed_id}"


def _manual_label_source_locator(label: dict[str, object]) -> str:
    label_id = _manual_seed_text(label, "label_id") or "unnamed"
    owner = label.get('owner_id') or label.get('owner_label_id')
    return f"ManualLabel:{label_id}" + (f";scope_owner={owner}" if owner else "")


def _manual_comment_source_locator(comment: dict[str, object]) -> str:
    comment_id = _manual_seed_text(comment, "comment_id") or "unnamed"
    return f"ManualComment:{comment_id}"


def _manual_representation_source_locator(representation: dict[str, object]) -> str:
    representation_id = _manual_seed_text(representation, "representation_id") or "unnamed"
    return f"ManualRepresentation:{representation_id}"


def _manual_semantic_hint_source_locator(hint: dict[str, object]) -> str:
    hint_id = _manual_seed_text(hint, "semantic_hint_id") or "unnamed"
    return f"ManualSemanticHint:{hint_id}"


def _manual_action_citation(action_object: Mapping[str, object], id_field: str) -> str:
    action_id = _manual_seed_text(action_object, id_field) or "unnamed"
    if action_object.get('_current_definition_intent') is True:
        return 'current_definition:'+action_id
    return f"manual_action_log:{action_id}"


def reduce_definition_layout_intent(target_dir, metadata, command_id, parameters, *,
                                    binary_source, intent_identity, independent_fields,accepted_owner=None):
    """Compose one current owner intent using the ordinary reducer/projector.

    Independent fields are current definitions, not a prior effective snapshot
    to expand again. The normal projector derives all active owner contributions
    once. Imported merged owners need a one-time provenance migration first.
    """
    import copy

    from amiga_reversing.disasm.assembler_profiles import load_assembler_profile
    from amiga_reversing.disasm.manual_action_catalog import (
        target_catalog_manual_payload,
    )
    from amiga_reversing.disasm.manual_actions import (
        ManualActionKind,
        _ManualAction,
        _reduce_action_records,
        build_target_identity,
        validate_manual_action_payload,
    )

    allowed = {'target.data_block.layout.create', 'target.data_block.layout.rename',
               'target.data_block.layout.resize', 'target.data_block.layout.remove',
               'target.data_block.element.set', 'target.data_block.layout.describe',
               'target.data_block.elements.rename', 'target.data_block.element.interpret_ref'}
    if command_id not in allowed:
        raise ValueError('current owner command family is not qualified')
    if not re.fullmatch(r'current_definition:[0-9a-f]{64}', intent_identity):
        raise ValueError('current owner intent requires an immutable definition identity')
    from .restoration_owner_definitions import SelectedOwner
    if isinstance(parameters, SelectedOwner):
        kind, payload = parameters.action, parameters.payload
        if kind not in {'create_manual_data_block_layout', 'remove_manual_data_block_element',
                        'represent_manual_data_block_element', 'declare_manual_record_array',
                        'extend_manual_record_array', 'declare_manual_record_list'}:
            raise ValueError('unqualified selected owner action')
    else:
        kind, payload = target_catalog_manual_payload(command_id, parameters)
    validate_manual_action_payload(payload)
    payload = copy.deepcopy(payload)
    values = (payload.get('data_block_elements') or payload.get('data_block_element_renames') or
              [next(payload[key] for key in ('data_block_layout', 'data_block_element', 'data_block_interpreted_ref') if key in payload)])
    for value in values:
        matches = [row for row in metadata.data_block_layouts if row.layout_id == value['layout_id']]
        if len(matches) > 1:
            raise ValueError('ambiguous current layout owner')
        owner = matches[0] if matches else None
        if kind != 'create_manual_data_block_layout' and owner is None:
            raise ValueError('current layout owner does not exist')
    value = values[0]
    if (kind == 'create_manual_data_block_layout') == (owner is not None):
        raise ValueError('current layout owner already exists' if owner else 'current layout owner does not exist')
    if command_id not in {'target.data_block.layout.resize', 'target.data_block.elements.rename'}:
        value['_current_definition_intent'] = True
    identity = build_target_identity(binary_source)
    projection = _reduce_action_records(
        Path(target_dir), pinned_target_identity=identity, current_target_identity=identity,
        binary_source=binary_source, stronger_metadata=metadata,
        assembler_profile=load_assembler_profile('vasm'),
        canonical_layouts=[asdict(row) for row in metadata.data_block_layouts],
        actions=[_ManualAction(intent_identity, 1, 'current-definition', ManualActionKind(kind), payload)],
        review_items=[])
    if projection.review_items:
        raise ValueError('current owner intent requires conflict resolution')
    inputs = replace(metadata, **independent_fields)
    candidate = _apply_manual_seed_projection(Path(target_dir), inputs, projection=projection, binary_source=binary_source,
        accepted_owner=accepted_owner, accepted_declarations=metadata)
    # Layout elements and their projected physical definitions are authored
    # type consumers too. Bind them at the shared reducer boundary, before
    # native production, using the same subjects as ordinary type operations.
    # Accepted readers must never repair missing bindings after publication.
    from .authored_subjects import transition
    candidate_payload=transition(target_metadata_json_payload(metadata),
        target_metadata_json_payload(candidate),command_id,parameters,owner=accepted_owner,
        created_definitions={row['name'] for row in projection.custom_structs
                             if row.get('bounded_record_declaration')})
    return TargetMetadata.from_dict(candidate_payload)


def reduce_definition_type_intent(target_dir, metadata, command_id, parameters, *,
                                  binary_source, intent_identity, accepted_owner=None):
    """Reduce one current type intent with the existing authoring semantics.

    This returns proposed definition fields, not accepted analysis or a save.
    The caller must invalidate/recompute their source dependents before commit.
    No history, persisted metadata, source planner or analysis is read here.
    Unknown effective-policy extensions stay outside this codec's ownership.
    """
    import copy
    import re

    from amiga_reversing.disasm.assembler_profiles import load_assembler_profile
    from amiga_reversing.disasm.manual_action_catalog import (
        target_catalog_manual_payload,
    )
    from amiga_reversing.disasm.manual_actions import (
        ManualActionKind,
        _ManualAction,
        _reduce_action_records,
        build_target_identity,
        validate_manual_action_payload,
    )
    from amiga_reversing.disasm.target_metadata import target_metadata_json_payload

    if not isinstance(metadata, TargetMetadata):
        raise TypeError('current type intent requires canonical current definitions')
    if not isinstance(intent_identity, str) or not re.fullmatch(r'current_definition:[0-9a-f]{64}', intent_identity):
        raise ValueError('current type intent requires an immutable definition identity')
    allowed = {
        'target.custom_struct.add', 'target.custom_struct.edit', 'target.custom_struct.rename', 'target.custom_struct.remove',
        'target.custom_struct_field.add', 'target.custom_struct_field.edit',
        'target.custom_struct_field.rename', 'target.custom_struct_field.remove',
    }
    if command_id not in allowed:
        raise ValueError('current-definition reducer has not qualified this command family')
    kind, payload = target_catalog_manual_payload(command_id, parameters)
    validate_manual_action_payload(payload)
    payload = copy.deepcopy(payload)
    if command_id in {'target.custom_struct.add', 'target.custom_struct.edit'}:
        exists = any(row.name == payload['custom_struct']['name'] for row in metadata.custom_structs)
        if command_id.endswith('.add') and exists:
            raise ValueError('current type already exists; choose an explicit change')
        if command_id.endswith('.edit') and not exists:
            raise ValueError('current type owner does not exist')
        payload['custom_struct'].update(custom_struct_id=intent_identity, _current_definition_intent=True)
    else:
        value = payload.get('custom_struct', payload.get('custom_struct_field', {}))
        name = value.get('previous_name', value.get('struct_name', value.get('name')))
        owner = next((row for row in metadata.custom_structs if row.name == name), None)
        if owner is None:
            raise ValueError('current type owner does not exist')
        if command_id == 'target.custom_struct.rename' and any(
                row.name == value['name'] and row.name != owner.name for row in metadata.custom_structs):
            raise ValueError('current type rename would replace another owner')
        if ('custom_struct_field' in payload and command_id != 'target.custom_struct_field.add'
                and not any(field.offset == value.get('offset') for field in owner.fields)):
            raise ValueError('current type field does not exist')
    identity = build_target_identity(binary_source)
    projection = _reduce_action_records(
        Path(target_dir), pinned_target_identity=identity, current_target_identity=identity,
        binary_source=binary_source, stronger_metadata=metadata,
        assembler_profile=load_assembler_profile('vasm'),
        actions=[_ManualAction(intent_identity, 1, 'current-definition', ManualActionKind(kind), payload)],
        review_items=[])
    if projection.review_items:
        raise ValueError('current definition intent requires conflict resolution')
    structs, reference_shapes, renamed_fields = _apply_custom_type_definitions(metadata.custom_structs, projection)
    candidate = replace(metadata,
        custom_structs=tuple({row.name: row for row in structs}.values()),
        seeded_entities=tuple(_rename_seeded_custom_field_references(
            list(metadata.seeded_entities), reference_shapes, renamed_fields)))
    from .target_metadata import rename_custom_type_identities
    renamed_types = dict(_manual_custom_struct_rename(row) for row in projection.renamed_custom_structs)
    candidate = rename_custom_type_identities(candidate, renamed_types, definitions=False)
    from .authored_subjects import transition
    before_payload=target_metadata_json_payload(metadata)
    candidate_payload=transition(before_payload,target_metadata_json_payload(candidate),command_id,parameters,
        owner=accepted_owner,expected_subject=parameters.get('authored_subject'))
    candidate=TargetMetadata.from_dict(candidate_payload)
    changed_fields = [field.name for field in fields(TargetMetadata)
                      if getattr(metadata, field.name) != getattr(candidate, field.name)]
    changed = target_metadata_json_payload(candidate, selected_fields=changed_fields)
    return candidate, {'changed_definition_fields': changed, 'renamed_type_identities': renamed_types,
                       'intent_identity': intent_identity, 'intent_reductions': 1,
                       'history_records_replayed': 0, 'semantic_analysis_runs': 0,
                       'accepted_source_updated': False, 'requires_dependency_recomputation': True,
                       'validation_scope': 'catalog parameters and current type ownership; native admission pending'}


# The data-owner label projector's complete read contract. Other metadata is
# passthrough for a label-only projection; owner expansion/suppression needs
# its full-context caller and is not certified by this scope.
LABEL_DATA_POLICY_KEYS=frozenset(('target_type','seeded_code_labels','absolute_code_labels',
    'seeded_entities','data_block_layouts','suppressed_seeded_items'))
LABEL_DATA_POLICY_EMPTY=frozenset(('data_block_layouts','suppressed_seeded_items'))


def reduce_definition_label_intent(target_dir, metadata, payload, *, binary_source, intent_identity, policy_scope=None, local_binding=None):
    """One exact current label action through the existing label projector.

    Physical owner expansion needs its independent assertion inputs; callers
    keep that wider case out of this first global-label lane.
    """
    import copy

    from amiga_reversing.disasm.assembler_profiles import load_assembler_profile
    from amiga_reversing.disasm.manual_actions import (
        ManualActionKind,
        _ManualAction,
        _reduce_action_records,
        build_target_identity,
        validate_manual_action_payload,
    )
    from amiga_reversing.disasm.target_metadata import target_metadata_json_payload

    if policy_scope is not None:
        policy_scope.require(LABEL_DATA_POLICY_KEYS,metadata)
    if not re.fullmatch(r'current_definition:[0-9a-f]{64}', intent_identity):
        raise ValueError('label intent requires an immutable definition identity')
    if metadata.data_block_layouts:
        raise ValueError('wider label analysis required: physical owner composition')
    payload = copy.deepcopy(payload)
    validate_manual_action_payload(payload)
    if payload['label'].get('scope', 'global') != 'global':
        from amiga_reversing.tools.definition_binding_program import AcceptedLocalBinding
        if type(local_binding) is not AcceptedLocalBinding:raise ValueError('wider label analysis required: source-local ownership')
        local_binding.require(metadata,payload,binary_source)
    payload['label'].update(label_id=intent_identity, _current_definition_intent=True)
    identity = build_target_identity(binary_source)
    projection = _reduce_action_records(Path(target_dir), pinned_target_identity=identity,
        current_target_identity=identity, binary_source=binary_source, stronger_metadata=metadata,
        assembler_profile=load_assembler_profile('vasm'), actions=[_ManualAction(
            intent_identity, 1, 'current-definition', ManualActionKind.CREATE_MANUAL_LABEL, payload)], review_items=[])
    if projection.review_items:
        raise ValueError('current label intent requires conflict resolution')
    candidate = _apply_manual_seed_projection(Path(target_dir), metadata, projection=projection,
                                              binary_source=binary_source)
    old, new = target_metadata_json_payload(metadata), target_metadata_json_payload(candidate)
    allowed = {'seeded_code_labels', 'absolute_code_labels', 'seeded_entities'}
    if any(old[k] != new[k] for k in old if k not in allowed):
        raise ValueError('wider label analysis required: additional definition family changed')
    changed = {k: new[k] for k in allowed if old[k] != new[k]}
    if policy_scope is not None:
        # The typed codec adds optional defaults. Preserve the accepted bytes
        # of every semantically unchanged row rather than rewriting unrelated
        # claims as a side effect of a selected label action. The same codec
        # supplies both sides of this equality; no field is ignored.
        import json
        key=lambda row:json.dumps(row,sort_keys=True,separators=(',',':'))
        for family,rows in changed.items():
            original=policy_scope.values.get(family,[])
            if len(original)!=len(old[family]):
                raise ValueError('wider label reconciliation: policy row ownership differs')
            retained={}
            for normalized,raw in zip(old[family],original,strict=True):
                identity=key(normalized)
                if identity in retained and retained[identity]!=raw:
                    raise ValueError('wider label reconciliation: ambiguous accepted claim')
                retained[identity]=raw
            changed[family]=[retained.get(key(row),row) for row in rows]
    return changed


def _manual_seed_comment(seed: dict[str, object]) -> str | None:
    """Project authored prose, never synthesize renderer comments from controls.

    Mode remains in the Manual Action Log; data role, unit and encoding have
    their own effective-metadata fields. Treating those controls as prose leaks
    diagnostics into every normal assembly declaration.
    """
    return _manual_seed_text(seed, "comment")


def _manual_seed_to_code_entrypoint(seed: dict[str, object]) -> SeededCodeEntrypointMetadata | None:
    parsed_range = _parse_manual_seed_range(seed)
    if parsed_range is None:
        return None
    hunk, addr, _end = parsed_range
    return SeededCodeEntrypointMetadata(
        addr=addr,
        hunk=hunk,
        name=_manual_seed_name(seed),
        role=_manual_seed_text(seed, "role"),
        comment=_manual_seed_comment(seed),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_seed_citation(seed),
        source_id="manual_action_log",
        source_locator=_manual_seed_source_locator(seed),
    )


def _manual_seed_to_data_entity(seed: dict[str, object]) -> SeededEntityMetadata | None:
    parsed_range = _parse_manual_seed_range(seed)
    if parsed_range is None:
        return None
    hunk, addr, end = parsed_range
    return SeededEntityMetadata(
        addr=addr,
        end=end,
        hunk=hunk,
        name=_manual_seed_text(seed, "name"),
        comment=_manual_seed_comment(seed),
        type="data",
        subtype=_manual_seed_text(seed, "data_role"),
        unit=_manual_seed_text(seed, "unit"),
        encoding=_manual_seed_text(seed, "encoding"),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_seed_citation(seed),
        source_id="manual_action_log",
        source_locator=_manual_seed_source_locator(seed),
    )


def _scoped_manual_label_name(label, metadata, labels):
    """Bind local spelling to an explicit source owner, never register/text scope."""
    name = _manual_seed_text(label, 'name')
    hunk = _manual_seed_int(label, 'hunk') or 0
    addr = _manual_seed_int(label, 'addr')
    owner = _manual_seed_int(label, 'owner_offset')
    owner_id = label.get('owner_id') or label.get('owner_label_id')
    if owner is None:
        match = re.fullmatch(r's(\d+):([0-9A-Fa-f]{8}):label', str(owner_id))
        if match and int(match[1]) == hunk:
            owner = int(match[2], 16)
        else:
            record = next((r for r in labels if r.get('label_id') == owner_id), None)
            if (record and record.get('scope') is not ManualLabelScope.LOCAL and
                    record.get('address_domain', 'source') != 'runtime' and
                    (_manual_seed_int(record, 'hunk') or 0) == hunk):
                owner = _manual_seed_int(record, 'addr')
    if not name or not re.fullmatch(r'\.[A-Za-z_][A-Za-z0-9_]*', name):
        raise ValueError('source-local label requires .name spelling')
    if owner is None or addr is None or not 0 <= owner < addr:
        raise ValueError('source-local label requires an earlier explicit source owner in the same section')
    for other in labels:
        if other is label or other.get('scope') is not ManualLabelScope.LOCAL:
            continue
        other_owner = _manual_seed_int(other, 'owner_offset')
        other_id = other.get('owner_id') or other.get('owner_label_id')
        if other_owner is None:
            match = re.fullmatch(r's(\d+):([0-9A-Fa-f]{8}):label', str(other_id))
            if match and int(match[1]) == hunk:
                other_owner = int(match[2], 16)
            else:
                record = next((r for r in labels if r.get('label_id') == other_id), None)
                if (record and record.get('scope') is not ManualLabelScope.LOCAL and
                        record.get('address_domain', 'source') != 'runtime' and
                        (_manual_seed_int(record, 'hunk') or 0) == hunk):
                    other_owner = _manual_seed_int(record, 'addr')
        if (other_owner == owner and other.get('name') == name and
                (_manual_seed_int(other, 'hunk') or 0) == hunk and _manual_seed_int(other, 'addr') != addr):
            raise ValueError('duplicate local name under the same owner')
    names = set()
    if metadata is not None:
        # An explicit source label owns local identity. Entry seeds and runtime
        # aliases establish code/address roots, and may retain older spellings;
        # they do not introduce competing source-local owners after a snapshot.
        # Multiple explicit source labels still remain ambiguous.
        names = {item.name for item in metadata.seeded_code_labels
                 if item.hunk == hunk and item.addr == owner and '\\' not in item.name}
        if not names:
            names.update(item.name for item in metadata.seeded_code_entrypoints
                         if item.hunk == hunk and item.addr == owner and '\\' not in item.name)
            runtime = {view.base_addr + owner - view.source_start for view in metadata.execution_views
                       if view.source_start <= owner < view.source_end}
            if hunk == 0 and len(runtime) == 1:
                names.update(item.name for item in metadata.absolute_code_labels if item.addr in runtime and '\\' not in item.name)
    # The latest authored source-global declaration replaces the owner's old name.
    authored = [r for r in labels if r.get('scope') is not ManualLabelScope.LOCAL
                and r.get('address_domain', 'source') != 'runtime'
                and (_manual_seed_int(r, 'hunk') or 0) == hunk and _manual_seed_int(r, 'addr') == owner]
    if authored:
        names = {str(authored[-1]['name'])}
    if len(names) != 1:
        raise ValueError('source-local label requires a unique named global owner')
    owner_name = names.pop()
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', owner_name):
        raise ValueError('source-local owner must be a global symbol')
    qualified = owner_name + '\\' + name
    if len(qualified.encode('utf-8')) >= 64:
        raise ValueError('qualified local name exceeds the native symbol limit')
    return qualified


def _manual_label_to_code_label(label: dict[str, object], metadata=None, labels=()) -> SeededCodeLabelMetadata | None:
    if _manual_seed_text(label, "address_domain") == "runtime":
        return None
    parsed_range = _parse_manual_seed_range(label)
    if parsed_range is None:
        return None
    hunk, addr, _end = parsed_range
    name = _manual_seed_text(label, "name")
    if name is None:
        return None
    if label.get("scope") is ManualLabelScope.LOCAL:
        name = _scoped_manual_label_name(label, metadata, labels)
    elif name.startswith('.'):
        raise ValueError('.name requires explicit local scope and a source owner')
    return SeededCodeLabelMetadata(
        addr=addr,
        hunk=hunk,
        name=name,
        comment=_manual_seed_text(label, "comment"),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(label, "label_id"),
        source_id="current_definition" if label.get('_current_definition_intent') is True else "manual_action_log",
        source_locator=_manual_label_source_locator(label),
    )


def _rename_seeded_custom_field_references(entities, definitions, renamed_fields):
    """Keep imported field leaves bound to their uniquely resolved declaration."""
    if not renamed_fields:
        return entities
    structs = {item.name: item for item in definitions}
    result = []
    for entity in entities:
        current = entity.struct_name
        seen, matches = set(), []
        while current in structs and current not in seen:
            seen.add(current)
            definition = structs[current]
            for field in definition.fields:
                if field.name == entity.field_name:
                    matches.append((definition.name, field.offset, field.name))
            current = definition.base_struct
        if len(matches) == 1:
            owner, offset, old_name = matches[0]
            name = renamed_fields.get((owner, offset), old_name)
            if name != entity.field_name:
                entity = replace(entity, field_name=name)
        result.append(entity)
    return result


def _name_anonymous_data_owner(entities, seed):
    """Bind an exact data-name action to one existing anonymous declaration.

    Interior/ambiguous points remain labels. Never infer an extent or discard
    a typed declaration's provenance just to supply its missing public name.
    """
    if (not str(seed.get("seed_id", "")).startswith("data-symbol:") or
            seed.get("end") is not None):
        return False, entities
    addr, hunk = _manual_seed_int(seed, "addr"), _manual_seed_int(seed, "hunk")
    name = _manual_seed_text(seed, "name")
    if addr is None or hunk is None or name is None:
        return False, entities
    matches = [i for i, item in enumerate(entities)
               if item.type == "data" and item.hunk == hunk and item.addr == addr
               and item.end is not None and item.end > addr]
    if len(matches) != 1 or entities[matches[0]].name:
        return False, entities
    result = list(entities)
    result[matches[0]] = replace(result[matches[0]], name=name)
    return True, result


def _rename_manual_data_owner(entities, label):
    """A renamed data declaration retains its type instead of gaining code intent."""
    if (label.get("scope") is ManualLabelScope.LOCAL or
            label.get("address_domain", "source") != "source"):
        return False, entities
    previous = {r for r in label.get("previous_names", []) if isinstance(r, str)}
    if isinstance(label.get("previous_name"), str):
        previous.add(label["previous_name"])
    name = _manual_seed_text(label, "name")
    addr = _manual_seed_int(label, "addr")
    hunk = _manual_seed_int(label, "hunk") or 0
    if not previous or name is None or addr is None:
        return False, entities
    # Include the new spelling to make saved projections replay idempotently.
    names = previous | {name}
    matches = [i for i, item in enumerate(entities)
               if item.hunk == hunk and item.addr == addr and item.name in names]
    if len(matches) > 1:
        raise ValueError("source label rename requires a unique named data owner")
    if not matches:
        return False, entities
    result = list(entities)
    result[matches[0]] = replace(result[matches[0]], name=name)
    return True, result


def _rename_manual_layout_owner(layouts, label):
    """Keep an exact source-root rename when typed fields are projected later."""
    layout_id = label.get("data_block_layout_id")
    if not layout_id:
        return layouts  # Historical labels retain their saved projection contract.
    if (label.get("scope") is ManualLabelScope.LOCAL or
            label.get("address_domain", "source") != "source"):
        raise ValueError("layout-root rename requires a global source label")
    previous = {r for r in label.get("previous_names", []) if isinstance(r, str)}
    if isinstance(label.get("previous_name"), str):
        previous.add(label["previous_name"])
    name = _manual_seed_text(label, "name")
    addr = _manual_seed_int(label, "addr")
    hunk = _manual_seed_int(label, "hunk") or 0
    if not previous or name is None or addr is None:
        raise ValueError("layout-root rename requires its previous source identity")
    names = previous | {name}
    matches = [i for i, layout in enumerate(layouts)
               if layout.layout_id == layout_id and layout.hunk == hunk
               and layout.source_start == addr and layout.name in names]
    if len(matches) > 1:
        raise ValueError("source label rename requires a unique named layout owner")
    if not matches:
        raise ValueError("layout-root rename lost its exact named source owner")
    result = list(layouts)
    index = matches[0]
    layout = result[index]
    # Explicitly named record runs at the root can supply the same identity.
    # Interior aliases and independently named elements retain their spelling.
    elements = tuple(replace(e, name=name) if e.offset == 0 and e.name in names else e
                     for e in layout.elements)
    result[index] = replace(layout, name=name, elements=elements)
    return result


def _append_manual_label_declaration(declarations, declaration, label):
    """An explicit row rename replaces that name at its exact address identity.

    Older manual labels can have another durable ID. Keep unrelated aliases,
    but place the renamed declaration first so native lookup sees the new name.
    No runtime/source address arithmetic or cross-section matching is implied.
    """
    previous_owners = label.get('previous_owner_ids', [])
    if previous_owners:
        replaced = [i for i, item in enumerate(declarations)
                    if getattr(item, 'hunk', None) == getattr(declaration, 'hunk', None)
                    and item.addr == declaration.addr
                    and any((getattr(item, 'source_locator', '') or '').endswith(f';scope_owner={owner}')
                            for owner in previous_owners)]
        if replaced:
            declarations[:] = [item for i, item in enumerate(declarations) if i not in replaced]
            declarations.insert(replaced[0], declaration)
            return
    if label.get('scope') is ManualLabelScope.LOCAL:
        owner = label.get('owner_id') or label.get('owner_label_id')
        marker = f';scope_owner={owner}'
        for index, item in enumerate(declarations):
            if (getattr(item, 'hunk', None) == getattr(declaration, 'hunk', None)
                    and item.addr == declaration.addr and (getattr(item, 'source_locator', '') or '').endswith(marker)):
                # A scope is bound to its source owner coordinate. A later
                # spelling/owner rename replaces the saved qualified spelling.
                declarations[index] = declaration
                return
    previous = set(label.get("previous_names", []))
    if isinstance(label.get("previous_name"), str):
        previous.add(label["previous_name"])
    if not previous:
        # A persisted projection may already contain this exact source global.
        # Restatement retains its imported provenance and must replay once.
        if any(item.addr == declaration.addr and item.name == declaration.name
               and getattr(item, "hunk", None) == getattr(declaration, "hunk", None)
               for item in declarations):
            return
        declarations.append(declaration)
        return
    kept = []
    position = None
    for item in declarations:
        same_address = (getattr(item, "hunk", None) == getattr(declaration, "hunk", None)
                        and item.addr == declaration.addr)
        if same_address and position is None:
            position = len(kept)
        if not (same_address and item.name in previous):
            kept.append(item)
    kept.insert(len(kept) if position is None else position, declaration)
    declarations[:] = kept


def _manual_label_to_absolute_code_label(label: dict[str, object]) -> AbsoluteCodeLabelMetadata | None:
    if _manual_seed_text(label, "address_domain") != "runtime":
        return None
    if label.get('scope') is ManualLabelScope.LOCAL:
        raise ValueError('runtime-local labels require an explicit source-domain binding')
    addr = _manual_seed_int(label, "addr")
    name = _manual_seed_text(label, "name")
    if addr is None or name is None:
        return None
    return AbsoluteCodeLabelMetadata(
        addr=addr,
        name=name,
        comment=_manual_seed_text(label, "comment"),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(label, "label_id"),
    )


def _manual_comment_to_entry_comment(comment: dict[str, object]) -> EntryCommentMetadata | None:
    parsed_range = _parse_manual_seed_range(comment)
    if parsed_range is None:
        return None
    hunk, addr, _end = parsed_range
    text = _manual_seed_text(comment, "text") or _manual_seed_text(comment, "comment")
    if text is None:
        return None
    return EntryCommentMetadata(
        addr=addr,
        hunk=hunk,
        comment=text,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(comment, "comment_id"),
        source_id="manual_action_log",
        source_locator=_manual_comment_source_locator(comment),
    )


def _manual_representation_to_metadata(representation: dict[str, object]) -> ManualRepresentationMetadata | None:
    parsed_range = _parse_manual_seed_range(representation)
    if parsed_range is None:
        return None
    style_text = _manual_seed_text(representation, "style")
    if style_text is None:
        return None
    hunk, addr, end = parsed_range
    try:
        style = ManualRepresentationStyle(style_text)
    except ValueError:
        return None
    return ManualRepresentationMetadata(
        addr=addr,
        end=end,
        hunk=hunk,
        style=style,
        element_kind=_manual_seed_text(representation, "element_kind"),
        operand_index=_manual_seed_int(representation, "operand_index"),
        symbol=_manual_seed_text(representation, "symbol"),
        source_symbol=representation.get("source_symbol"),
        hardware_offset=representation.get("hardware_offset"),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(representation, "representation_id"),
        source_id="manual_action_log",
        source_locator=_manual_representation_source_locator(representation),
    )


def _manual_semantic_hint_symbol(hint: dict[str, object]) -> str | None:
    domain = _manual_seed_text(hint, "domain")
    symbol = _manual_seed_text(hint, "symbol")
    if symbol is None:
        return None
    if domain == "equate":
        return symbol
    if domain == "lvo":
        function = _manual_seed_text(hint, "function")
        if function is None and "/" in symbol:
            function = symbol.rsplit("/", 1)[-1]
        if function is None:
            return None
        return function if function.startswith("_LVO") else f"_LVO{function}"
    if domain == "struct_offset":
        field = _manual_seed_text(hint, "field")
        if field is None and "." in symbol:
            field = symbol.rsplit(".", 1)[-1]
        if field is None:
            return None
        return field.upper()
    return None


def _manual_semantic_hint_to_representation(hint: dict[str, object]) -> ManualRepresentationMetadata | None:
    symbol = _manual_semantic_hint_symbol(hint)
    if symbol is None:
        return None
    parsed_range = _parse_manual_seed_range(hint)
    if parsed_range is None:
        return None
    hunk, addr, end = parsed_range
    return ManualRepresentationMetadata(
        addr=addr,
        end=end,
        hunk=hunk,
        style=ManualRepresentationStyle.SYMBOL,
        element_kind=_manual_seed_text(hint, "element_kind"),
        operand_index=_manual_seed_int(hint, "operand_index"),
        symbol=symbol,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(hint, "semantic_hint_id"),
        source_id="manual_action_log",
        source_locator=_manual_semantic_hint_source_locator(hint),
    )


def _manual_register_seed_to_metadata(register_seed: dict[str, object]) -> EntryRegisterSeedMetadata | None:
    register = _manual_seed_text(register_seed, "register")
    kind_text = _manual_seed_text(register_seed, "kind")
    if register is None or kind_text is None:
        return None
    try:
        kind = EntryRegisterSeedKind(kind_text)
    except ValueError:
        return None
    entry_offset = _manual_seed_int(register_seed, "entry_offset")
    path_lifetime_scope = register_seed.get("path_lifetime_scope")
    conflicts = register_seed.get("conflicts", [])
    parent_evidence_ids = register_seed.get("parent_evidence_ids", [])
    cleanup_scope = register_seed.get("cleanup_scope")
    return EntryRegisterSeedMetadata(
        entry_offset=entry_offset,
        register=register,
        kind=kind,
        note=_manual_seed_text(register_seed, "note") or _manual_action_citation(register_seed, "register_seed_id"),
        hardware_indexed=register_seed.get("hardware_indexed"),
        array_length=register_seed.get("array_length"),
        hunk=_manual_seed_int(register_seed, "hunk")
        if kind is EntryRegisterSeedKind.HARDWARE_INDEXED or register_seed.get("array_length") is not None
        else None,
        library_name=_manual_seed_text(register_seed, "library_name"),
        struct_name=_manual_seed_text(register_seed, "struct_name"),
        context_name=_manual_seed_text(register_seed, "context_name"),
        source_evidence_id=_manual_seed_text(register_seed, "source_evidence_id"),
        source_family=_manual_seed_text(register_seed, "source_family"),
        source_evidence_status=_manual_seed_text(register_seed, "source_evidence_status"),
        path_lifetime_scope=cast(dict[str, object], path_lifetime_scope) if isinstance(path_lifetime_scope, dict) else None,
        confidence=_manual_seed_text(register_seed, "confidence"),
        conflicts=tuple(cast(dict[str, object], item) for item in conflicts if isinstance(item, dict))
        if isinstance(conflicts, list | tuple)
        else (),
        parent_evidence_ids=tuple(item for item in parent_evidence_ids if isinstance(item, str))
        if isinstance(parent_evidence_ids, list | tuple)
        else (),
        contradicted_evidence_id=_manual_seed_text(register_seed, "contradicted_evidence_id"),
        reason=_manual_seed_text(register_seed, "reason"),
        cleanup_scope=cast(dict[str, object], cleanup_scope) if isinstance(cleanup_scope, dict) else None,
    )


def _manual_function_summary_to_metadata(summary: dict[str, object]) -> FunctionSummaryMetadata | None:
    try:
        return FunctionSummaryMetadata.from_dict(summary)
    except (AssertionError, KeyError, TypeError):
        return None


def _manual_suppressed_seeded_item_to_metadata(item: dict[str, object]) -> SuppressedSeededItemMetadata | None:
    kind = _manual_seed_text(item, "kind")
    hunk = _manual_seed_int(item, "hunk")
    addr = _manual_seed_int(item, "addr")
    end = _manual_seed_int(item, "end")
    if kind is None or hunk is None or addr is None:
        return None
    try:
        payload = {"kind": kind, "hunk": hunk, "addr": addr}
        if end is not None:
            payload["end"] = end
        if item.get("source_fingerprint") is not None:
            payload["source_fingerprint"] = item["source_fingerprint"]
        return SuppressedSeededItemMetadata.from_dict(payload)
    except AssertionError:
        return None


def _merge_seeded_entity_projection(
    existing: SeededEntityMetadata,
    override: SeededEntityMetadata,
) -> SeededEntityMetadata:
    # Partial facts must retain pointer, owner and evidence contracts too.
    updates = {field.name: value for field in fields(SeededEntityMetadata)
               if (value := getattr(override, field.name)) is not None}
    if not override.parent_evidence_ids:
        updates.pop("parent_evidence_ids", None)
    if override.value_kind is not None and override.value_kind != existing.value_kind:
        for name in ("pointer_struct", "pointer_address_domain", "pointer_symbol_group"):
            updates[name] = getattr(override, name)
    return replace(existing, **updates)



def _seeded_entity_projection_key(entity: SeededEntityMetadata) -> tuple[int, int, int | None, str | None]:
    return (entity.hunk, entity.addr, entity.end, entity.type)


def _seeded_entity_projection_sort_key(key: tuple[int, int, int | None, str | None]) -> tuple[int, int, int, str]:
    hunk, addr, end, entity_type = key
    return (hunk, addr, -1 if end is None else end, entity_type or "")


def _merge_projected_seeded_entities(
    entities: list[SeededEntityMetadata],
) -> tuple[SeededEntityMetadata, ...]:
    merged: dict[tuple[int, int, int | None, str | None], SeededEntityMetadata] = {}
    for entity in entities:
        key = _seeded_entity_projection_key(entity)
        existing = merged.get(key)
        merged[key] = entity if existing is None else _merge_seeded_entity_projection(existing, entity)
    return tuple(merged[key] for key in sorted(merged, key=_seeded_entity_projection_sort_key))


def _manual_execution_view_to_metadata(view: dict[str, object]) -> ExecutionViewMetadata | None:
    source_start = _manual_seed_int(view, "source_start")
    source_end = _manual_seed_int(view, "source_end")
    base_addr = _manual_seed_int(view, "base_addr")
    name = _manual_seed_text(view, "name")
    if source_start is None or source_end is None or base_addr is None or name is None:
        return None
    if source_start < 0 or source_end <= source_start or base_addr < 0:
        return None
    return ExecutionViewMetadata(
        source_start=source_start,
        source_end=source_end,
        base_addr=base_addr,
        name=name,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(view, "execution_view_id"),
        comment=_manual_seed_text(view, "comment"),
        runtime_view_provenance=_manual_seed_text(view, "runtime_view_provenance"),
        runtime_view_use=_manual_seed_text(view, "runtime_view_use"),
    )


def _manual_target_equate_to_metadata(equate: dict[str, object]) -> TargetEquateMetadata | None:
    name = _manual_seed_text(equate, "name")
    value = _manual_seed_int(equate, "value")
    if name is None or value is None:
        return None
    representation_text = _manual_seed_text(equate, "value_representation")
    try:
        value_representation = None if representation_text is None else ManualRepresentationStyle(representation_text)
    except ValueError:
        return None
    return TargetEquateMetadata(
        name=name,
        value=value,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(equate, "target_equate_id"),
        comment=_manual_seed_text(equate, "comment"),
        value_representation=value_representation,
        value_expression=_manual_seed_text(equate, "value_expression"),
        group=_manual_seed_text(equate, "group"),
        address_domain=_manual_seed_text(equate, "address_domain"),
        extent_bytes=_manual_seed_int(equate, "extent_bytes"),
    )


def _manual_target_equate_rename(equate: dict[str, object]) -> tuple[str, str] | None:
    previous_name = _manual_seed_text(equate, "previous_name")
    name = _manual_seed_text(equate, "name")
    if previous_name is None or name is None:
        return None
    return previous_name, name


def _renamed_target_equate_symbol(symbol: str, renames: Mapping[str, str]) -> str:
    current = symbol
    seen = {current}
    while current in renames:
        current = renames[current]
        if current in seen:
            break
        seen.add(current)
    return current


def _manual_custom_struct_field_to_metadata(field: dict[str, object]) -> CustomStructFieldMetadata | None:
    name = _manual_seed_text(field, "name")
    field_type = _manual_seed_text(field, "type")
    offset = _manual_seed_int(field, "offset")
    size = _manual_seed_int(field, "size")
    if name is None or field_type is None or offset is None or size is None:
        return None
    if offset < 0 or size <= 0:
        return None
    return CustomStructFieldMetadata(
        name=name,
        type=field_type,
        offset=offset,
        size=size,
        available_since=_manual_seed_text(field, "available_since") or "1.0",
        struct=_manual_seed_text(field, "struct"),
        pointer_struct=_manual_seed_text(field, "pointer_struct"),
        named_base=_manual_seed_text(field, "named_base"),
        value_kind=("struct_pointer" if _manual_seed_text(field, "pointer_struct") is not None
                    else (_manual_seed_text(field, "value_kind") or "scalar")),
        pointer_address_domain=_manual_seed_text(field, "pointer_address_domain"),
        pointer_symbol_group=_manual_seed_text(field, "pointer_symbol_group"),
        equate_group=_manual_seed_text(field, "equate_group"),
    )


def _manual_custom_struct_to_metadata(struct: dict[str, object]) -> CustomStructMetadata | None:
    name = _manual_seed_text(struct, "name")
    size = _manual_seed_int(struct, "size")
    if name is None or size is None or size <= 0:
        return None
    raw_fields = struct.get("fields", ())
    if not isinstance(raw_fields, list | tuple):
        return None
    fields: list[CustomStructFieldMetadata] = []
    for raw_field in raw_fields:
        if not isinstance(raw_field, dict):
            return None
        field = _manual_custom_struct_field_to_metadata(raw_field)
        if field is None:
            return None
        fields.append(field)
    base_offset = _manual_seed_int(struct, "base_offset")
    return CustomStructMetadata(
        name=name,
        size=size,
        fields=tuple(fields),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=(_manual_seed_text(struct, 'custom_struct_id')
                  if struct.get('_current_definition_intent') is True else
                  f"manual_action_log:{_manual_seed_text(struct, 'custom_struct_id') or name}"),
        source='current_definition' if struct.get('_current_definition_intent') is True else 'manual_action_log',
        base_offset=base_offset if base_offset is not None else 0,
        base_struct=_manual_seed_text(struct, "base_struct"),
        tag_offset=_manual_seed_int(struct, "tag_offset"),
        tag_value=_manual_seed_int(struct, "tag_value"),
        tag_root_struct=_manual_seed_text(struct, "tag_root_struct"),
        available_since=_manual_seed_text(struct, "available_since") or "1.0",
    )


def _manual_custom_struct_field_container_name(field: dict[str, object]) -> str | None:
    return _manual_seed_text(field, "struct_name")


def _manual_custom_struct_field_key(field: dict[str, object]) -> tuple[str, int] | None:
    struct_name = _manual_custom_struct_field_container_name(field)
    offset = _manual_seed_int(field, "offset")
    if struct_name is None or offset is None or offset < 0:
        return None
    return struct_name, offset


def _manual_custom_struct_rename(struct: dict[str, object]) -> tuple[str, str] | None:
    previous_name = _manual_seed_text(struct, "previous_name")
    name = _manual_seed_text(struct, "name")
    if previous_name is None or name is None:
        return None
    return previous_name, name


def _custom_struct_with_manual_field_projection(
    struct: CustomStructMetadata,
    field_projections: tuple[dict[str, object], ...],
    removed_field_keys: set[tuple[str, int]],
    renamed_fields: dict[tuple[str, int], str],
) -> CustomStructMetadata:
    fields = [
        replace(field, name=renamed_fields.get((struct.name, field.offset), field.name))
        for field in struct.fields
        if (struct.name, field.offset) not in removed_field_keys
    ]
    for raw_field in field_projections:
        if _manual_custom_struct_field_container_name(raw_field) != struct.name:
            continue
        field = _manual_custom_struct_field_to_metadata(raw_field)
        if field is not None:
            fields.append(field)
    merged_fields = {field.offset: field for field in fields}
    projected_fields = tuple(merged_fields.values())
    projected_size = max([struct.size, *(field.offset + field.size for field in projected_fields)])
    return replace(struct, size=projected_size, fields=projected_fields)


def _manual_rsset_layout_region_to_metadata(region: dict[str, object]) -> RssetLayoutRegionMetadata | None:
    offset = _manual_seed_int(region, "offset")
    if offset is None or offset < 0 or offset > 0x7FFF:
        return None
    symbol = _manual_seed_text(region, "symbol")
    if symbol is None:
        return None
    size = _manual_seed_int(region, "size")
    if size is not None and (size <= 0 or size > 32767):
        return None
    storage_kind_text = _manual_seed_text(region, "storage_kind")
    try:
        storage_kind = None if storage_kind_text is None else RssetLayoutStorageKind(storage_kind_text)
    except ValueError:
        return None
    return RssetLayoutRegionMetadata(
        offset=offset,
        size=size,
        layout_name=_manual_seed_text(region, "layout_name"),
        base_symbol=_manual_seed_text(region, "base_symbol"),
        sizeof_symbol=_manual_seed_text(region, "sizeof_symbol"),
        symbol=symbol,
        struct_name=_manual_seed_text(region, "struct_name"),
        pointer_struct=_manual_seed_text(region, "pointer_struct"),
        storage_kind=storage_kind,
        semantic_type=_manual_seed_text(region, "semantic_type"),
        parser_role=_manual_seed_text(region, "parser_role"),
        parser_routine=_manual_seed_text(region, "parser_routine"),
        parse_order=_manual_seed_int(region, "parse_order"),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(region, "rsset_layout_region_id"),
    )


def _manual_absolute_storage_slot_to_metadata(slot: dict[str, object]) -> AbsoluteStorageSlotMetadata | None:
    address = _manual_seed_int(slot, "address")
    symbol = _manual_seed_text(slot, "symbol")
    storage_kind_text = _manual_seed_text(slot, "storage_kind")
    size = _manual_seed_int(slot, "size") or 4
    if address is None or address < 0 or address > 0xFFFFFFFF or symbol is None or size <= 0 or size > 255:
        return None
    try:
        storage_kind = RssetLayoutStorageKind(storage_kind_text or "")
    except ValueError:
        return None
    if storage_kind not in {
        RssetLayoutStorageKind.POINTER,
        RssetLayoutStorageKind.STRUCT_POINTER,
        RssetLayoutStorageKind.POINTER_TABLE,
    }:
        return None
    return AbsoluteStorageSlotMetadata(
        address=address,
        symbol=symbol,
        size=size,
        pointer_struct=_manual_seed_text(slot, "pointer_struct"),
        storage_kind=storage_kind,
        semantic_type=_manual_seed_text(slot, "semantic_type"),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(slot, "absolute_storage_slot_id"),
    )


def _manual_rsset_layout_region_key(region: dict[str, object]) -> tuple[str, str, int] | None:
    offset = _manual_seed_int(region, "offset")
    if offset is None or offset < 0:
        return None
    return (
        _manual_seed_text(region, "layout_name") or "app",
        _manual_seed_text(region, "base_symbol") or "__amiga_app_base__",
        offset,
    )


def _manual_rsset_use_site_binding_to_metadata(binding: dict[str, object]) -> RssetUseSiteBindingMetadata | None:
    hunk = _manual_seed_int(binding, "hunk")
    addr = _manual_seed_int(binding, "addr")
    operand_index = _manual_seed_int(binding, "operand_index")
    displacement = _manual_seed_int(binding, "displacement")
    base_register = _manual_seed_text(binding, "base_register")
    layout_name = _manual_seed_text(binding, "layout_name")
    base_symbol = _manual_seed_text(binding, "base_symbol")
    base_evidence_id = _manual_seed_text(binding, "base_evidence_id")
    if (
        hunk is None
        or hunk < 0
        or addr is None
        or addr < 0
        or operand_index is None
        or operand_index < 0
        or displacement is None
        or displacement < 0
        or displacement > 0x7FFF
        or base_register is None
        or layout_name is None
        or base_symbol is None
        or base_evidence_id is None
    ):
        return None
    base_evidence_refs = binding.get("base_evidence_refs")
    return RssetUseSiteBindingMetadata(
        hunk=hunk,
        addr=addr,
        operand_index=operand_index,
        base_register=base_register.upper(),
        displacement=displacement,
        layout_name=layout_name,
        base_symbol=base_symbol,
        base_evidence_id=base_evidence_id,
        binding_id=_manual_seed_text(binding, "rsset_use_site_binding_id"),
        access=_manual_seed_text(binding, "access"),
        width_bytes=_manual_seed_int(binding, "width_bytes"),
        owner_action_id=_manual_seed_text(binding, "owner_action_id"),
        source_evidence_id=_manual_seed_text(binding, "source_evidence_id"),
        source_family=_manual_seed_text(binding, "source_family"),
        source_evidence_status=_manual_seed_text(binding, "source_evidence_status"),
        path_lifetime_scope=cast(dict[str, object], binding.get("path_lifetime_scope"))
        if isinstance(binding.get("path_lifetime_scope"), dict)
        else None,
        confidence=_manual_seed_text(binding, "confidence"),
        base_evidence_refs=tuple(
            dict(ref)
            for ref in base_evidence_refs
            if isinstance(ref, dict)
        )
        if isinstance(base_evidence_refs, list | tuple)
        else (),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(binding, "rsset_use_site_binding_id"),
    )


def _manual_data_block_element_to_metadata(
    element: dict[str, object],
    reference_interpretations: Mapping[tuple[str, int], dict[str, object]] | None = None,
) -> DataBlockElementMetadata | None:
    layout_id = _manual_seed_text(element, "layout_id")
    offset = _manual_seed_int(element, "offset")
    width = _manual_seed_int(element, "width")
    kind_text = _manual_seed_text(element, "kind")
    if layout_id is None or offset is None or width is None or kind_text is None:
        return None
    if offset < 0 or width <= 0:
        return None
    array_count = _manual_seed_int(element, "array_count")
    array_stride = _manual_seed_int(element, "array_stride")
    if array_count is not None and array_count <= 0:
        return None
    if array_stride is not None and array_stride <= 0:
        return None
    representation_text = _manual_seed_text(element, "representation")
    try:
        kind = DataBlockElementKind(kind_text)
        representation = None if representation_text is None else ManualRepresentationStyle(representation_text)
    except ValueError:
        return None
    type_binding = element.get("type_binding")
    reference_interpretation = element.get("reference_interpretation")
    if reference_interpretations is not None:
        reference_interpretation = reference_interpretations.get((layout_id, offset), reference_interpretation)
    provenance = element.get("provenance")
    if type_binding is not None and not isinstance(type_binding, dict):
        return None
    if reference_interpretation is not None and not isinstance(reference_interpretation, dict):
        return None
    if provenance is not None and not isinstance(provenance, dict):
        return None
    return DataBlockElementMetadata(
        layout_id=layout_id,
        offset=offset,
        width=width,
        kind=kind,
        name=_manual_seed_text(element, "name"),
        array_count=array_count,
        array_stride=array_stride,
        representation=representation,
        type_binding=type_binding,
        reference_interpretation=reference_interpretation,
        provenance=provenance,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(element, "data_block_element_id"),
    )


def _manual_data_block_layout_to_metadata(
    layout: dict[str, object],
    elements: tuple[dict[str, object], ...],
    reference_interpretations: Mapping[tuple[str, int], dict[str, object]] | None = None,
) -> DataBlockLayoutMetadata | None:
    layout_id = _manual_seed_text(layout, "layout_id")
    hunk = _manual_seed_int(layout, "hunk")
    source_start = _manual_seed_int(layout, "source_start")
    source_end = _manual_seed_int(layout, "source_end")
    if layout_id is None or hunk is None or source_start is None or source_end is None:
        return None
    if hunk < 0 or source_start < 0 or source_end <= source_start:
        return None
    runtime_start = _manual_seed_int(layout, "runtime_start")
    runtime_end = _manual_seed_int(layout, "runtime_end")
    if runtime_start is not None and runtime_start < 0:
        return None
    if runtime_end is not None and (runtime_start is None or runtime_end <= runtime_start):
        return None
    version = _manual_seed_int(layout, "version")
    if version is None:
        version = 1
    if version <= 0:
        return None
    provenance = layout.get("provenance")
    if provenance is not None and not isinstance(provenance, dict):
        return None
    projected_elements = tuple(
        element
        for raw_element in elements
        if raw_element.get("layout_id") == layout_id
        if (element := _manual_data_block_element_to_metadata(raw_element, reference_interpretations)) is not None
    )
    try:
        return DataBlockLayoutMetadata(
            layout_id=layout_id,
            pointer_table=layout.get("pointer_table"),
            hunk=hunk,
            source_start=source_start,
            source_end=source_end,
            runtime_execution_view_id=_manual_seed_text(layout, "runtime_execution_view_id"),
            runtime_start=runtime_start,
            runtime_end=runtime_end,
            role=_manual_seed_text(layout, "role"),
            name=_manual_seed_text(layout, "name"),
            default_unit=_manual_seed_text(layout, "default_unit"),
            version=version,
            provenance=provenance,
            elements=projected_elements,
            seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
            review_status=TargetMetadataReviewStatus.SEEDED,
            citation=(layout['citation'] if isinstance(layout.get('citation'), str)
                      and layout['citation'].startswith('current_definition:')
                      else _manual_action_citation(layout, "layout_id")),
        )
    except AssertionError:
        return None


def _manual_data_block_layout_key(layout: dict[str, object]) -> str | None:
    return _manual_seed_text(layout, "layout_id")


def _manual_data_block_element_key(element: dict[str, object]) -> tuple[str, int] | None:
    layout_id = _manual_seed_text(element, "layout_id")
    offset = _manual_seed_int(element, "offset")
    if layout_id is None or offset is None or offset < 0:
        return None
    return layout_id, offset


def _manual_data_block_reference_interpretations(
    refs: tuple[dict[str, object], ...],
) -> dict[tuple[str, int], dict[str, object]]:
    interpretations: dict[tuple[str, int], dict[str, object]] = {}
    for ref in refs:
        key = _manual_data_block_element_key(ref)
        if key is not None:
            interpretations[key] = dict(ref)
    return interpretations


def _manual_data_block_reference_id(ref: Mapping[str, object]) -> str | None:
    for field_name in ("data_block_ref_id", "interpreted_ref_id"):
        value = ref.get(field_name)
        if isinstance(value, str) and value:
            return value
    return None


def _manual_data_block_reference_removals(
    refs: tuple[dict[str, object], ...],
) -> dict[tuple[str, int], set[str]]:
    removals: dict[tuple[str, int], set[str]] = {}
    for ref in refs:
        key = _manual_data_block_element_key(ref)
        ref_id = _manual_data_block_reference_id(ref)
        if key is not None and ref_id is not None:
            removals.setdefault(key, set()).add(ref_id)
    return removals


def _data_block_element_ref_is_removed(
    element: DataBlockElementMetadata,
    removals: Mapping[tuple[str, int], set[str]],
) -> bool:
    removed_ids = removals.get((element.layout_id, element.offset))
    if not removed_ids or not isinstance(element.reference_interpretation, dict):
        return False
    ref_id = _manual_data_block_reference_id(element.reference_interpretation)
    return ref_id in removed_ids


def _data_block_element_span(layout: DataBlockLayoutMetadata, element: DataBlockElementMetadata) -> tuple[int, int]:
    return layout.source_start + element.offset, layout.source_start + element.offset + element.width


def _data_block_element_unit(layout: DataBlockLayoutMetadata, element: DataBlockElementMetadata) -> str:
    if element.kind is DataBlockElementKind.SCALAR:
        return _data_block_unit_from_width(element.width)
    if element.kind is DataBlockElementKind.ARRAY and element.array_stride in {1, 2, 4}:
        return _data_block_unit_from_width(element.array_stride)
    default_unit = layout.default_unit
    if isinstance(default_unit, str) and default_unit in {"byte", "word", "long"}:
        return default_unit
    return _data_block_unit_from_width(element.width)


def _data_block_unit_from_width(width: int) -> str:
    if width == 4:
        return "long"
    if width == 2:
        return "word"
    return "byte"


def _data_block_unit_for_address(addr: int, width: int) -> str:
    """Return a directive unit that is valid at the emitted source address.

    WORD and LONG directives may start at an even address. Record strides
    need not be multiples of the field width; preserve the declared LONG unit
    across an 18-byte record array while retaining bytes at odd addresses.
    """
    unit = _data_block_unit_from_width(width)
    alignment = {"word": 2, "long": 2}.get(unit, 1)
    return unit if addr % alignment == 0 else "byte"


def _data_block_bound_custom_struct(
    element: DataBlockElementMetadata,
    custom_structs: Mapping[str, CustomStructMetadata],
) -> CustomStructMetadata | None:
    binding = element.type_binding
    if not isinstance(binding, dict) or binding.get("binding_kind") != "custom_struct":
        return None
    bound_type = binding.get("bound_type_id")
    if not isinstance(bound_type, str) or not bound_type:
        return None
    return custom_structs.get(bound_type)


def _json_object_pairs_last(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        result[key] = value
    return result


@lru_cache(maxsize=1)
def _amiga_ndk_include_data() -> Mapping[str, object]:
    path = Path(__file__).resolve().parents[2] / "knowledge" / "amiga_ndk_includes_parsed.json"
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_json_object_pairs_last)
    return data if isinstance(data, dict) else {}


def _mapping_value(payload: Mapping[str, object], key: str) -> Mapping[str, object] | None:
    value = payload.get(key)
    return value if isinstance(value, dict) else None


def _platform_struct_payload(struct_name: str) -> tuple[str, Mapping[str, object]] | None:
    data = _amiga_ndk_include_data()
    structs = _mapping_value(data, "structs")
    if structs is None:
        return None
    name = struct_name.strip()
    payload = structs.get(name)
    if isinstance(payload, dict):
        return name, payload
    meta = _mapping_value(data, "_meta")
    aliases = _mapping_value(meta, "struct_name_map") if meta is not None else None
    alias = aliases.get(name) if aliases is not None else None
    if not isinstance(alias, str) or not alias:
        return None
    payload = structs.get(alias)
    if isinstance(payload, dict):
        return alias, payload
    return None


def _platform_struct_field_metadata(
    raw_field: Mapping[str, object],
    *,
    name_prefix: str = "",
    offset_base: int = 0,
) -> CustomStructFieldMetadata | None:
    name = raw_field.get("name")
    field_type = raw_field.get("type")
    offset = raw_field.get("offset")
    size = raw_field.get("size")
    pointer_struct = raw_field.get("pointer_struct")
    if not isinstance(name, str) or not name:
        return None
    if not isinstance(field_type, str) or not field_type:
        return None
    if not isinstance(offset, int) or not isinstance(size, int) or size <= 0:
        return None
    if pointer_struct is not None and not isinstance(pointer_struct, str):
        pointer_struct = None
    return CustomStructFieldMetadata(
        name=f"{name_prefix}{name}",
        type=field_type,
        offset=offset_base + offset,
        size=size,
        pointer_struct=pointer_struct,
        value_kind="struct_pointer" if pointer_struct is not None else "scalar",
    )


def _platform_struct_fields(
    struct_name: str,
    *,
    name_prefix: str = "",
    offset_base: int = 0,
    seen: frozenset[str] = frozenset(),
) -> tuple[CustomStructFieldMetadata, ...]:
    resolved = _platform_struct_payload(struct_name)
    if resolved is None:
        return ()
    canonical_name, payload = resolved
    if canonical_name in seen:
        return ()
    next_seen = seen | {canonical_name}
    fields: list[CustomStructFieldMetadata] = []
    base_struct = payload.get("base_struct")
    if isinstance(base_struct, str) and base_struct:
        fields.extend(
            _platform_struct_fields(base_struct, name_prefix=name_prefix, offset_base=offset_base, seen=next_seen)
        )
    raw_fields = payload.get("fields")
    if not isinstance(raw_fields, list):
        return tuple(fields)
    for raw_field in raw_fields:
        if not isinstance(raw_field, dict):
            continue
        nested_struct = raw_field.get("struct")
        if raw_field.get("type") == "STRUCT" and isinstance(nested_struct, str) and nested_struct:
            nested_offset = raw_field.get("offset")
            nested_name = raw_field.get("name")
            if isinstance(nested_offset, int) and isinstance(nested_name, str) and nested_name:
                nested_fields = _platform_struct_fields(
                    nested_struct,
                    name_prefix=f"{name_prefix}{nested_name}.",
                    offset_base=offset_base + nested_offset,
                    seen=next_seen,
                )
                if nested_fields:
                    fields.extend(nested_fields)
                    continue
        field = _platform_struct_field_metadata(raw_field, name_prefix=name_prefix, offset_base=offset_base)
        if field is not None:
            fields.append(field)
    return tuple(fields)


@lru_cache(maxsize=256)
def _platform_struct_metadata(struct_name: str) -> CustomStructMetadata | None:
    resolved = _platform_struct_payload(struct_name)
    if resolved is None:
        return None
    canonical_name, payload = resolved
    size = payload.get("size")
    if not isinstance(size, int) or size <= 0:
        return None
    return CustomStructMetadata(
        name=canonical_name,
        size=size,
        fields=_platform_struct_fields(canonical_name),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=f"amiga_ndk_includes_parsed:{canonical_name}",
        source="parsed_ndk_include",
    )


def _data_block_bound_platform_struct(element: DataBlockElementMetadata) -> CustomStructMetadata | None:
    binding = element.type_binding
    if not isinstance(binding, dict) or binding.get("binding_kind") != "platform_struct":
        return None
    bound_type = binding.get("bound_type_id")
    if not isinstance(bound_type, str) or not bound_type:
        return None
    return _platform_struct_metadata(bound_type)


def _data_block_bound_struct(
    element: DataBlockElementMetadata,
    custom_structs: Mapping[str, CustomStructMetadata],
) -> CustomStructMetadata | None:
    return _data_block_bound_custom_struct(element, custom_structs) or _data_block_bound_platform_struct(element)


def _data_block_bound_value_domain(element: DataBlockElementMetadata) -> str | None:
    binding = element.type_binding
    if not isinstance(binding, dict) or binding.get("binding_kind") not in {"enum_domain", "equate_domain"}:
        return None
    bound_domain = binding.get("bound_domain_id")
    if not isinstance(bound_domain, str) or not bound_domain:
        return None
    return bound_domain


def _data_block_bound_pointer_struct(element: DataBlockElementMetadata) -> str | None:
    binding = element.type_binding
    if not isinstance(binding, dict) or binding.get("binding_kind") != "pointer_struct":
        return None
    pointer_struct = binding.get("bound_type_id")
    return pointer_struct if isinstance(pointer_struct, str) and pointer_struct else None


def _data_block_type_binding_locator(element: DataBlockElementMetadata) -> str | None:
    binding = element.type_binding
    if not isinstance(binding, dict):
        return None
    binding_id = binding.get("type_binding_id")
    if binding_id is None:
        return None
    return str(binding_id)


def _data_block_type_binding_parent_evidence_ids(element: DataBlockElementMetadata) -> tuple[str, ...]:
    binding = element.type_binding
    if not isinstance(binding, dict):
        return ()
    parent_ids = binding.get("parent_evidence_ids")
    if not isinstance(parent_ids, list | tuple):
        return ()
    return tuple(item for item in parent_ids if isinstance(item, str) and item)


def _data_block_type_binding_text(element: DataBlockElementMetadata, field_name: str) -> str | None:
    binding = element.type_binding
    if not isinstance(binding, dict):
        return None
    return _manual_seed_text(binding, field_name)


def _data_block_typed_field_label(base_label: str | None, field_name: str, index: int | None) -> str | None:
    if not base_label:
        return None
    suffix = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in field_name).strip("_")
    if not suffix:
        return None
    label = f"{base_label}_{suffix}"
    if index is not None:
        label = f"{label}_{index}"
    if label[0].isdigit():
        label = f"dblk_{label}"
    return label if len(label) < 64 else None


def _data_block_typed_gap_label(base_label: str | None, offset: int, index: int | None) -> str | None:
    if not base_label:
        return None
    # A leading gap is still the start of the public data-block identity.  If
    # it is renamed to ``*_gap_0`` every reference to the named layout loses
    # its semantic base name merely because the first recovered field begins
    # later in the record.
    if offset == 0 and index in {None, 0}:
        return base_label if len(base_label) < 64 else None
    label = f"{base_label}_gap_{offset:X}"
    if index is not None:
        label = f"{label}_{index}"
    if label[0].isdigit():
        label = f"dblk_{label}"
    return label if len(label) < 64 else None


def _data_block_custom_struct_field_entity(
    layout: DataBlockLayoutMetadata,
    element: DataBlockElementMetadata,
    struct: CustomStructMetadata,
    field: CustomStructFieldMetadata,
    instance_offset: int,
    instance_index: int | None,
    base_label: str | None,
) -> SeededEntityMetadata | None:
    if field.offset < 0 or field.size <= 0:
        return None
    relative_end = instance_offset + field.offset + field.size
    if relative_end > element.width:
        return None
    addr = layout.source_start + element.offset + instance_offset + field.offset
    end = addr + field.size
    if end > layout.source_end:
        return None
    # The first physical directive carries the layout's public address.  Keep
    # that name whether it is an explicit field or an unknown leading gap;
    # otherwise code references are rewritten to an implementation-detail
    # field label as soon as the structure gains a field at offset zero.
    is_public_start = instance_offset + field.offset == 0 and instance_index in {None, 0}
    name = base_label if is_public_start and base_label and len(base_label) < 64 else _data_block_typed_field_label(
        base_label, field.name, instance_index
    )
    return SeededEntityMetadata(
        addr=addr,
        end=end,
        hunk=layout.hunk,
        name=name,
        type="data",
        unit=_data_block_unit_for_address(addr, field.size),
        # Media classification is independent of the retained field type.
        # Other (possibly descriptive) layout roles are not native subtypes.
        subtype=layout.role if layout.role in {"bitmap", "sound_sample", "opaque_data"} else None,
        struct_name=struct.name,
        field_name=field.name,
        field_type=field.type,
        c_type=field.type,
        pointer_struct=field.pointer_struct,
        value_kind=field.value_kind,
        pointer_address_domain=field.pointer_address_domain,
        pointer_symbol_group=field.pointer_symbol_group,
        value_domain=field.equate_group,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=element.citation,
        source_id="manual_action_log",
        source_locator=_data_block_type_binding_locator(element),
        owner_action_id=_data_block_type_binding_text(element, "owner_action_id"),
        source_evidence_id=_data_block_type_binding_text(element, "source_evidence_id"),
        parent_evidence_ids=_data_block_type_binding_parent_evidence_ids(element),
    )


def _record_compatible_scalar_identity(original, field):
    """Preserve spelling only for the same already typed scalar leaf.

    Imported primitive paths may have one leading slash. This is not type
    inference: struct, field, primitive name, extent and scalar/address role
    must already agree. Pointer/domain facts never enter this name-only rule.
    """
    def primitive(name):
        return name.removeprefix('/').casefold() if isinstance(name, str) else None
    return (bool(field.struct_name) and bool(field.field_name)
            and field.value_kind == 'scalar' and original.value_kind in (None, 'scalar')
            and original.struct_name == field.struct_name
            and original.field_name == field.field_name
            and bool(original.field_type) and bool(original.c_type)
            and primitive(original.field_type) == primitive(field.field_type)
            and primitive(original.c_type) == primitive(field.c_type)
            and not any((original.pointer_struct, original.value_domain,
                         original.pointer_address_domain, original.pointer_symbol_group,
                         field.pointer_struct, field.value_domain,
                         field.pointer_address_domain, field.pointer_symbol_group)))


def _record_runtime_scalar_names(field, labels, views):
    """Name-only transfer through a unique complete static source/runtime view."""
    if field.hunk != 0 or field.end is None or field.value_kind != 'scalar':
        return set()
    width = field.end - field.addr
    if width not in {1, 2, 4} or any(
            v['source_start'] < field.end and field.addr < v['source_end']
            and not (v['source_start'] <= field.addr and field.end <= v['source_end'])
            for v in views):
        return set()
    mapped = {v['base_addr'] + field.addr - v['source_start'] for v in views
              if v['source_start'] <= field.addr and field.end <= v['source_end']}
    if len(mapped) != 1:
        return set()
    address = next(iter(mapped))
    if not 0 <= address <= 0x100000000 - width or any(
            v['base_addr'] < address + width
            and address < v['base_addr'] + v['source_end'] - v['source_start']
            and not (v['base_addr'] <= address
                     and address + width <= v['base_addr'] + v['source_end'] - v['source_start'])
            for v in views):
        return set()
    origins = {v['source_start'] + address - v['base_addr'] for v in views
               if v['base_addr'] <= address
               and address + width <= v['base_addr'] + v['source_end'] - v['source_start']}
    if origins != {field.addr}:
        return set()
    return {label.name for label in labels if label.addr == address
            and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', label.name)
            and len(label.name.encode('utf-8')) < 64}


def _record_scalar_name_index(originals):
    """Exact fresh candidate groups; retain duplicates, order and full validation."""
    result = {}
    for original in originals:
        key = (original.hunk, original.addr, original.end, original.unit)
        result.setdefault(key, []).append(original)
    return {key: tuple(values) for key, values in result.items()}


def _record_list_scalar_names(entities, originals, layout, *, compatible_typed=False,
                              runtime_labels=(), runtime_views=(), preserve_runtime=False,
                              original_index=None):
    """Keep an exact independent or explicitly compatible scalar identity.

    This changes spelling only. Historical contracts keep their independent-
    scalar rule; new array contracts can preserve the same typed scalar field.
    Partial, incompatible and ambiguous facts never supply a guessed name.
    """
    result = []
    for field in entities:
        candidates = (originals if original_index is None else original_index.get(
            (field.hunk, field.addr, field.end, field.unit), ()))
        compatible = [e for e in candidates
                   if e.type == 'data' and e.hunk == field.hunk
                   and (e.addr, e.end, e.unit) == (field.addr, field.end, field.unit)
                   and e.subtype is None
                   and ((e.field_name is None and not any((e.struct_name, e.field_type, e.c_type,
                                e.pointer_struct, e.value_kind, e.value_domain,
                                e.pointer_address_domain, e.pointer_symbol_group)))
                        or (compatible_typed and _record_compatible_scalar_identity(e, field)))]
        matches = {e.name for e in compatible if e.name}
        runtime = (_record_runtime_scalar_names(field, runtime_labels, runtime_views)
                   if preserve_runtime and compatible else set())
        matches.update(runtime)
        eligible = field.field_name and (field.addr > layout.source_start or bool(runtime))
        if eligible and len(matches) > 1:
            raise ValueError('ambiguous independent scalar names require explicit reconciliation')
        if eligible and len(matches) == 1:
            field = replace(field, name=next(iter(matches)))
        result.append(field)
    return tuple(result)


def _record_view_comment_entries(originals, entries, layouts, layout_projections, element_projections):
    """Keep source comments independent of a record's selected storage view.

    The original scalar fact, extent and provenance stay intact. Promote only
    comments whose source point starts an explicit presented field;
    unknown gaps and outside bytes are not reclassified. Do this before normal
    imported-comment replacement so its exact identity/replay checks still run.
    """
    comments = [e for e in originals if e.type == "data" and e.comment]
    if not comments:
        return entries
    active = {layout.layout_id: layout for layout in layouts}
    for projection in layout_projections:
        layout = _manual_data_block_layout_to_metadata(projection, element_projections, {})
        if layout is not None:
            active[layout.layout_id] = layout
    result = list(entries)
    for layout in active.values():
        for element in layout.elements:
            binding = element.type_binding or {}
            if not (binding.get("record_field_presentation") is True
                    or binding.get("record_list_field_presentation") is True):
                continue
            record = binding.get("record_contract") or {}
            fields = record.get("fields", ())
            stride = element.array_stride or record.get("size", 0)
            count = element.array_count or 1
            if not fields or not stride or not count:
                continue
            start = layout.source_start + element.offset
            for original in comments:
                relative = original.addr - start
                if (original.hunk != layout.hunk or not 0 <= relative < element.width
                        or relative // stride >= count
                        or not any(f["offset"] == relative % stride for f in fields)):
                    continue
                comment = EntryCommentMetadata(
                    addr=original.addr, hunk=original.hunk, comment=original.comment,
                    seed_origin=original.seed_origin, review_status=original.review_status,
                    citation=original.citation, source_id=original.source_id,
                    source_path=original.source_path, source_locator=original.source_locator)
                if comment not in result:
                    result.append(comment)
    return result


def _data_block_custom_struct_gap_entity(
    layout: DataBlockLayoutMetadata,
    element: DataBlockElementMetadata,
    offset: int,
    width: int,
    instance_index: int | None,
    base_label: str | None,
) -> SeededEntityMetadata | None:
    if width <= 0:
        return None
    if offset < 0 or offset + width > element.width:
        return None
    addr = layout.source_start + element.offset + offset
    end = addr + width
    if end > layout.source_end:
        return None
    return SeededEntityMetadata(
        addr=addr,
        end=end,
        hunk=layout.hunk,
        name=_data_block_typed_gap_label(base_label, offset, instance_index),
        comment="typed data block gap",
        type="data",
        unit=_data_block_unit_for_address(addr, width),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=element.citation,
        source_id="manual_action_log",
        source_locator=_data_block_type_binding_locator(element),
        owner_action_id=_data_block_type_binding_text(element, "owner_action_id"),
        source_evidence_id=_data_block_type_binding_text(element, "source_evidence_id"),
        parent_evidence_ids=_data_block_type_binding_parent_evidence_ids(element),
    )


def _custom_struct_prefix_fields(
    struct: CustomStructMetadata,
    custom_structs: Mapping[str, CustomStructMetadata],
) -> tuple[CustomStructFieldMetadata, ...] | None:
    """Project declared prefix fields at their canonical record coordinates.

    Native admission validates the inheritance contract. Missing or cyclic
    parents cannot supply invented leaf data while that validation runs.
    ``base_offset`` marks the child's own-field boundary, not a parent shift.
    """
    fields: list[CustomStructFieldMetadata] = []
    seen: set[str] = set()
    current: CustomStructMetadata | None = struct
    while current is not None:
        if current.name in seen:
            return None
        seen.add(current.name)
        fields.extend(current.fields)
        if not current.base_struct:
            break
        current = custom_structs.get(current.base_struct)
        if current is None:
            return None
    return tuple(sorted(fields, key=lambda item: item.offset))


def _data_block_bound_struct_entities(
    layout: DataBlockLayoutMetadata,
    element: DataBlockElementMetadata,
    custom_structs: Mapping[str, CustomStructMetadata],
    *,
    _seen: frozenset[str] = frozenset(),
) -> tuple[SeededEntityMetadata, ...]:
    struct = _data_block_bound_struct(element, custom_structs)
    if struct is None or struct.size <= 0 or struct.name in _seen:
        return ()
    fields = _custom_struct_prefix_fields(struct, custom_structs)
    if fields is None:
        return ()
    binding = element.type_binding if isinstance(element.type_binding, dict) else {}
    array_count = _manual_seed_int(binding, "array_count") or element.array_count or 1
    stride = element.array_stride or struct.size
    if array_count <= 0 or stride <= 0 or stride < struct.size:
        return ()
    if (array_count - 1) * stride + struct.size > element.width:
        return ()
    # The start of a typed layout is the object's public identity.  Element
    # names such as "fields" or "shared_fields" describe only the projection
    # plumbing and must not hide that identity in generated field labels.
    base_label = layout.name if element.offset == 0 and layout.name else element.name
    if (binding.get("record_list_field_presentation") is True
            or binding.get("record_field_presentation") is True) and element.name:
        base_label = element.name
    entities: list[SeededEntityMetadata] = []
    for index in range(array_count):
        instance_offset = index * stride
        instance_index = index if array_count > 1 else None
        cursor = 0
        for field in fields:
            if field.offset < cursor:
                return ()
            if field.offset + field.size > struct.size:
                return ()
            gap_width = field.offset - cursor
            if gap_width:
                gap = _data_block_custom_struct_gap_entity(
                    layout, element, instance_offset + cursor, gap_width, instance_index, base_label
                )
                if gap is None:
                    return ()
                # An opaque prefix is still at the declared record origin.
                # Preserve that address identity for LEA/interior cursors;
                # leave its bytes unnamed and do not widen the render leaf.
                # Later gaps cannot use this root-relative identity: their
                # start is already displaced within the record.
                if cursor == 0:
                    gap = replace(gap, struct_name=struct.name)
                entities.append(gap)
            nested = custom_structs.get(field.struct) if field.type.upper() == "STRUCT" else None
            nested_entities = ()
            if nested is not None and nested.size == field.size:
                # This is a projection of the declared embedded record, not a
                # new owner or an array inferred from a byte count. Unknown,
                # cyclic and size-mismatched records keep their opaque field.
                nested_element = replace(element,
                    offset=element.offset + instance_offset + field.offset,
                    width=field.size, array_count=1, array_stride=field.size,
                    name=_data_block_typed_field_label(base_label, field.name, instance_index),
                    type_binding={**binding, "bound_type_id": nested.name, "array_count": 1})
                nested_entities = _data_block_bound_struct_entities(layout, nested_element, custom_structs,
                    _seen=_seen | {struct.name})
            if nested_entities:
                projected = [replace(entity, source_owner_start=None, source_owner_size=None)
                             for entity in nested_entities]
                if instance_offset == 0 and field.offset == 0 and base_label:
                    projected[0] = replace(projected[0], name=base_label)
                entities.extend(projected)
            else:
                field_entity = _data_block_custom_struct_field_entity(
                    layout, element, struct, field, instance_offset, instance_index, base_label
                )
                if field_entity is None:
                    return ()
                entities.append(field_entity)
            cursor = field.offset + field.size
        if cursor < struct.size:
            gap = _data_block_custom_struct_gap_entity(
                layout, element, instance_offset + cursor, struct.size - cursor, instance_index, base_label
            )
            if gap is None:
                return ()
            entities.append(gap)
    covered = (array_count - 1) * stride + struct.size
    if covered < element.width:
        gap = _data_block_custom_struct_gap_entity(layout, element, covered, element.width - covered, None, base_label)
        if gap is None:
            return ()
        entities.append(gap)
    # Retain the canonical bound element's public label extent on its first
    # leaf.  Its render width remains the leaf width: no overlapping data item
    # is introduced and no containing owner is inferred from label spelling.
    owner_start, owner_end = _data_block_element_span(layout, element)
    if (entities and base_label and entities[0].name == base_label
            and entities[0].addr == owner_start and owner_end <= layout.source_end):
        entities[0] = replace(entities[0], source_owner_start=owner_start,
                              source_owner_size=owner_end - owner_start)
    return tuple(entities)


def _packed_struct_scalar_prototype(
    struct: CustomStructMetadata,
    custom_structs: Mapping[str, CustomStructMetadata],
    seen: frozenset[str] = frozenset(),
) -> CustomStructFieldMetadata | None:
    """Find the common scalar unit of fully covered, embedded records.

    Embedded records must match their declared size exactly. This permits
    composition of an existing row format without inventing repetitions from
    a field's byte width; unknown, cyclic or heterogeneous layouts stay leaves.
    """
    if struct.name in seen or not struct.fields or struct.size <= 0:
        return None
    cursor = 0
    prototype = None
    for field in sorted(struct.fields, key=lambda item: item.offset):
        if (field.offset != cursor or field.size <= 0
                or field.pointer_struct or field.value_kind != "scalar" or field.equate_group
                or field.pointer_address_domain or field.pointer_symbol_group):
            return None
        if field.type.upper() == "STRUCT":
            nested = custom_structs.get(field.struct)
            if nested is None or nested.size != field.size:
                return None
            scalar = _packed_struct_scalar_prototype(nested, custom_structs, seen | {struct.name})
            if scalar is None:
                return None
        else:
            if field.struct or field.size not in {1, 2, 4}:
                return None
            scalar = field
        if prototype is not None and scalar.size != prototype.size:
            return None
        prototype = prototype or scalar
        cursor += field.size
    return prototype if cursor == struct.size else None


def _data_block_compact_struct_array_entity(
    layout: DataBlockLayoutMetadata,
    element: DataBlockElementMetadata,
    custom_structs: Mapping[str, CustomStructMetadata],
    representations: Sequence[ManualRepresentationMetadata],
    equates: Sequence[TargetEquateMetadata],
) -> SeededEntityMetadata | None:
    """Project a packed homogeneous array as one typed native range.

    Native static-data typing already resolves a range's record count and
    interior cursor from its shared struct. There is no reason to allocate a
    policy item and an automatic label for every scalar leaf just to render
    an array of words. Explicit ``struct`` presentation and fields requiring
    individual representations retain the existing leaf projection.
    """
    if element.kind is not DataBlockElementKind.ARRAY or element.reference_interpretation:
        return None
    # Explicit record/list presentation promises visible field boundaries.
    # A compact range can inherit a wider legacy byte/string unit. Reuse the
    # existing checked field projection; historical homogeneous declarations
    # remain compact unless they explicitly request fields.
    if ((element.type_binding or {}).get("record_list_field_presentation") is True
            or (element.type_binding or {}).get("record_field_presentation") is True):
        return None
    struct = _data_block_bound_custom_struct(element, custom_structs)
    if struct is None or not struct.fields or struct.size <= 0:
        return None
    binding = element.type_binding or {}
    count = _manual_seed_int(binding, "array_count") or element.array_count or 1
    stride = element.array_stride or struct.size
    if (not 1 <= count <= 65535 or stride != struct.size
            or element.width != count * stride
            or element.representation not in {None, ManualRepresentationStyle.HEX}):
        return None
    scalar = _packed_struct_scalar_prototype(struct, custom_structs)
    # A single grouped scalar still has one complete record stride. Keep the
    # array range for native typing; its values are formatted individually by C.
    if (scalar is None and len(struct.fields) == 1 and not struct.base_struct):
        field = struct.fields[0]
        if (field.offset == 0 and field.size == struct.size and field.size in {1, 2, 4}
                and field.equate_group and not field.struct and not field.pointer_struct
                and field.value_kind == "scalar"):
            scalar = field
    if scalar is None:
        return None
    width = scalar.size
    start, end = _data_block_element_span(layout, element)
    if (width not in {1, 2, 4} or end > layout.source_end
            or _data_block_unit_for_address(start, width) != _data_block_unit_from_width(width)):
        return None
    # A value-specific presentation must keep its exact field boundary. This
    # also preserves existing symbolic scalar instructions and encoded refs;
    # ordinary incoming references and independent source labels need no
    # expansion and are handled by the native range/label planner.
    if any(rep.hunk == layout.hunk and rep.addr < end
           and (rep.end if rep.end is not None else rep.addr + 1) > start
           for rep in representations):
        return None
    base_label = layout.name if element.offset == 0 and layout.name else element.name
    # An authored expression may deliberately name an old derived field alias.
    # Keep that representation rather than silently removing its declaration.
    if base_label:
        alias_fields = list(struct.fields)
        leading = struct
        # A leading embedded record inherits the public owner name in the
        # leaf path, so its aliases omit that embedding field's name.
        while True:
            first = min(leading.fields, key=lambda field: field.offset)
            if first.offset != 0 or first.type.upper() != "STRUCT":
                break
            leading = custom_structs[first.struct]
            alias_fields.extend(leading.fields)
        prefixes = tuple(label for field in alias_fields
                         if (label := _data_block_typed_field_label(base_label, field.name, None)))
        expressions = [rep.symbol for rep in representations if rep.symbol]
        expressions.extend(eq.value_expression for eq in equates if eq.value_expression)
        if any(prefix in expression for expression in expressions for prefix in prefixes):
            return None
    prototype = _data_block_custom_struct_field_entity(
        layout, element, struct, replace(scalar, offset=0), 0, 0, base_label,
    )
    if prototype is None:
        return None
    return replace(prototype, end=end, field_name=None, field_type=None, c_type=None,
                   source_owner_start=start if prototype.name else None,
                   source_owner_size=element.width if prototype.name else None)


def _data_block_element_entity(
    layout: DataBlockLayoutMetadata,
    element: DataBlockElementMetadata,
) -> SeededEntityMetadata | None:
    addr, end = _data_block_element_span(layout, element)
    if end <= addr or end > layout.source_end:
        return None
    name = element.name or (layout.name if element.offset == 0 else None)
    # A generic classification is not an authored source comment. Keep specific
    # roles and independent manual comments, rather than synthesizing '; data'.
    value_domain = _data_block_bound_value_domain(element)
    pointer_struct = _data_block_bound_pointer_struct(element)
    # A pointee contract makes this element a pointer table independently of
    # the human-facing layout role.  The C analysis consumes this canonical
    # subtype to retain the pointee type through table loads; using a
    # target-specific role here drops that semantic contract at the metadata
    # boundary.
    # `role` also permits prose describing purpose. Preserve that as the
    # comment above, but only project native classification names as subtypes.
    # This is the seeded-entity subtype vocabulary in platform_file_lib.c,
    # METADATA_SEEDED_ENTITY_SUBTYPE_NAMES; arbitrary prose is not an enum value.
    native_subtypes = {"copper_list", "palette", "pointer_table", "lookup_table",
        "scalar_table", "length_prefixed_string", "bitmap", "sound_sample",
        "opaque_data", "string", "audio_table", "sprite", "string_control_stream"}
    subtype = "pointer_table" if pointer_struct is not None else (
        layout.role if layout.role in native_subtypes else None)
    comment = layout.role if layout.role not in native_subtypes | {"data"} else None
    return SeededEntityMetadata(
        addr=addr,
        end=end,
        hunk=layout.hunk,
        name=name,
        comment=comment,
        type="data",
        subtype=subtype,
        unit=_data_block_element_unit(layout, element),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=element.citation,
        source_id="manual_action_log" if value_domain is not None or pointer_struct is not None else None,
        source_locator=_data_block_type_binding_locator(element) if value_domain is not None or pointer_struct is not None else None,
        pointer_struct=pointer_struct,
        value_domain=value_domain,
        owner_action_id=_data_block_type_binding_text(element, "owner_action_id") if value_domain is not None or pointer_struct is not None else None,
        source_evidence_id=_data_block_type_binding_text(element, "source_evidence_id") if value_domain is not None or pointer_struct is not None else None,
        parent_evidence_ids=_data_block_type_binding_parent_evidence_ids(element) if value_domain is not None or pointer_struct is not None else (),
    )


def _declared_data_pointer_table_entities(layout: DataBlockLayoutMetadata) -> list[SeededEntityMetadata]:
    if layout.pointer_table is None:
        return []
    declaration = validate_data_pointer_table(layout.pointer_table, layout.source_end - layout.source_start)
    # Use native typed ABS32 data leaves. The one durable declaration owns the
    # row/column shape; these derived fields do not add manual runtime refs or
    # infer address semantics for holes, neighbouring scalars or code targets.
    citation = declaration.get("citation", layout.citation)
    return [SeededEntityMetadata(
        hunk=layout.hunk, addr=start, end=start + 4, unit="long", type="data", subtype="pointer_table",
        name=layout.name if start == layout.source_start else None,
        value_kind="target_pointer", pointer_address_domain="mapped_source",
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED, citation=citation,
        source_id="manual_action_log" if citation.startswith("manual_action_log:") else "data_pointer_table_declaration",
        source_locator=f"DataPointerTable:{layout.layout_id}",
    ) for row in range(declaration["row_count"]) for column in declaration["pointer_offsets"]
      for start in [layout.source_start + row * declaration["row_stride"] + column]]


def _declared_table_scalar_labels(
    entities: list[SeededEntityMetadata], tables: list[SeededEntityMetadata], *, include_exact: bool = False,
) -> list[SeededEntityMetadata]:
    """Keep provisional scalar names without fragmenting a newer table owner.

    Only fully contained, unstructured single scalars of the same width are
    replaced. Authored comments, typed fields, value contracts, partial overlaps
    and non-data facts retain their independent ownership/evidence.
    """
    result = []
    for entity in entities:
        width = {"byte": 1, "word": 2, "long": 4}.get(entity.unit)
        plain = (entity.type == "data" and entity.end is not None and width is not None
                 and entity.end - entity.addr == width and entity.subtype is None
                 and entity.review_status == TargetMetadataReviewStatus.SEEDED
                 and entity.source_owner_start is None and entity.source_owner_size is None
                 and entity.owner_action_id is None and entity.source_evidence_id is None
                 and not entity.parent_evidence_ids
                 and not any((entity.comment, entity.struct_name, entity.field_name,
                              entity.field_type, entity.c_type, entity.pointer_struct,
                              entity.value_kind, entity.value_domain, entity.encoding,
                              entity.pointer_address_domain, entity.pointer_symbol_group)))
        owner = next((table for table in tables if plain and entity.hunk == table.hunk
                      and entity.unit == table.unit and table.end is not None
                      and table.addr <= entity.addr and entity.end <= table.end
                      and (include_exact or (entity.addr, entity.end) != (table.addr, table.end))), None)
        if owner is None:
            result.append(entity)
        elif entity.name:
            result.append(replace(entity, end=None, unit=None))
    return result


def _data_block_element_representation(
    layout: DataBlockLayoutMetadata,
    element: DataBlockElementMetadata,
) -> ManualRepresentationMetadata | None:
    if element.representation is None:
        return None
    addr, end = _data_block_element_span(layout, element)
    if end <= addr or end > layout.source_end:
        return None
    return ManualRepresentationMetadata(
        addr=addr,
        end=end,
        hunk=layout.hunk,
        style=element.representation,
        element_kind="data_block_element",
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=element.citation,
    )


def _data_block_interpreted_ref_symbol(ref: Mapping[str, object]) -> str | None:
    if ref.get("reference_kind") != "absolute":
        return None
    width = _manual_seed_int(ref, "width")
    target_hunk = _manual_seed_int(ref, "target_hunk")
    target_offset = _manual_seed_int(ref, "target_offset")
    source_value = _manual_seed_int(ref, "source_value")
    target_locator = ref.get("target_locator")
    if width not in {1, 2, 4} or target_hunk is None or target_hunk < 0:
        return None
    if target_offset is None or target_offset < 0 or source_value is None or source_value < 0:
        return None
    runtime_address = _manual_seed_int(ref, "runtime_address")
    if runtime_address is not None and runtime_address != source_value:
        return None
    if (source_value != target_offset and runtime_address is None) or source_value >= (1 << (width * 8)):
        return None
    if not isinstance(target_locator, Mapping):
        return None
    if _manual_seed_int(target_locator, "hunk") != target_hunk:
        return None
    if _manual_seed_int(target_locator, "offset") != target_offset:
        return None
    symbol = f"dblk_ref_h{target_hunk}_{target_offset:08X}"
    return symbol if source_value == target_offset else f"{symbol}_runtime_{source_value:08X}"


def _data_block_interpreted_ref_equate(ref: Mapping[str, object]) -> TargetEquateMetadata | None:
    symbol = _data_block_interpreted_ref_symbol(ref)
    source_value = _manual_seed_int(ref, "source_value")
    if symbol is None or source_value is None:
        return None
    # Preserve the explicit encoding domain carried by the canonical reference.
    # One byte binds only the known target point; it infers neither a pointee
    # structure extent nor allocation/lifetime. Source-coordinate constants keep
    # their original domain when no runtime address was established.
    runtime_point = ({"address_domain": "runtime", "extent_bytes": 1,
                      "group": "data_block_runtime_reference_points"}
                     if _manual_seed_int(ref, "runtime_address") is not None else {})
    return TargetEquateMetadata(
        name=symbol,
        value=source_value,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(ref, "data_block_ref_id"),
        comment="data-block interpreted absolute reference",
        **runtime_point,
    )


def _data_block_element_interpreted_ref_representation(
    layout: DataBlockLayoutMetadata,
    element: DataBlockElementMetadata,
) -> ManualRepresentationMetadata | None:
    if not isinstance(element.reference_interpretation, dict):
        return None
    symbol = _data_block_interpreted_ref_symbol(element.reference_interpretation)
    if symbol is None:
        return None
    addr, end = _data_block_element_span(layout, element)
    if end <= addr or end > layout.source_end:
        return None
    width = _manual_seed_int(element.reference_interpretation, "width")
    if width not in {1, 2, 4} or end - addr != width:
        return None
    return ManualRepresentationMetadata(
        addr=addr,
        end=end,
        hunk=layout.hunk,
        style=ManualRepresentationStyle.SYMBOL,
        element_kind="data_block_interpreted_ref",
        symbol=symbol,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(element.reference_interpretation, "data_block_ref_id"),
        source_id="manual_action_log",
        source_locator=_manual_data_block_reference_id(element.reference_interpretation),
    )


def _data_block_element_interpreted_data_reference(
    layout: DataBlockLayoutMetadata,
    ref: Mapping[str, object],
    custom_structs: Mapping[str, CustomStructMetadata],
) -> ManualDataReferenceMetadata | None:
    if not isinstance(ref, dict) or ref.get("reference_kind") not in {"base_displacement", "base_displacement_range"}:
        return None
    is_range = ref.get("reference_kind") == "base_displacement_range"
    if is_range:
        validate_base_displacement_range(ref, source_hunk=layout.hunk)
    else:
        validate_base_displacement_reference(ref, source_hunk=layout.hunk)
    width = cast(int, ref["width"]) if is_range else 2
    entry_width = cast(int, ref.get("entry_width", 2)) if is_range else 2
    offset = _manual_seed_int(ref, "offset")
    if offset is None:
        raise ValueError("base_displacement requires source offset")
    addr, end = layout.source_start + offset, layout.source_start + offset + width
    if addr < layout.source_start or end > layout.source_end:
        raise ValueError("base_displacement must occupy one word within its layout")
    owners = [element for element in layout.elements
              if element.offset <= offset and offset + width <= element.offset + element.width]
    if len(owners) != 1:
        raise ValueError("base_displacement requires one unambiguous data-block owner")
    owner = owners[0]
    validate_base_displacement_owner(ref, {
        "offset": owner.offset, "width": owner.width, "kind": owner.kind,
        "array_stride": owner.array_stride, "type_binding": owner.type_binding,
    }, defer_struct_leaf=True)
    if _data_block_bound_struct(owner, custom_structs) is not None:
        # Use the same merged declarations and field expansion as source
        # generation. This includes seeded types and current field edits and
        # rejects invalid/overlapping declarations and invalid array strides.
        leaves = _data_block_bound_struct_entities(layout, owner, custom_structs)
        matches = [leaf for leaf in leaves if addr <= leaf.addr and leaf.end is not None and leaf.end <= end
                   and leaf.end - leaf.addr == entry_width and (leaf.addr - addr) % entry_width == 0
                   and leaf.unit == {2: "word", 4: "long"}[entry_width]
                   and (leaf.field_type or "").upper() in ({"WORD", "UWORD"} if entry_width == 2 else {"LONG", "ULONG"})
                   and leaf.value_kind == "scalar" and leaf.field_name]
        if len(matches) != width // entry_width or len({leaf.addr for leaf in matches}) != width // entry_width:
            raise ValueError(f"base_displacement requires an exact declared {'WORD' if entry_width == 2 else 'LONG'} leaf in its struct owner")
    elif owner.kind in {DataBlockElementKind.STRUCT, DataBlockElementKind.PLATFORM_STRUCT} or (
        isinstance(owner.type_binding, dict)
        and owner.type_binding.get("binding_kind") in {"custom_struct", "platform_struct"}
    ):
        raise ValueError("base_displacement struct owner requires a resolved type declaration")
    base = cast(dict[str, int], ref["base_locator"])
    return ManualDataReferenceMetadata(
        addr=addr, hunk=layout.hunk, size=width,
        source_value=cast(int, ref["source_value"]), reference_kind=str(ref["reference_kind"]),
        entry_width=entry_width,
        signed=cast(bool, ref["signed"]), scale=cast(int, ref.get("scale", 1)),
        base_hunk=base["hunk"], base_offset=base["offset"],
        target_hunk=cast(int, ref["target_hunk"]), target_offset=cast(int, ref["target_offset"]),
        owner_kind="data_block_interpreted_ref", owner_id=cast(str, _manual_data_block_reference_id(ref)),
        owner_layout_id=layout.layout_id, owner_element_offset=cast(int, ref["offset"]),
        xref_generation_mode=str(ref.get("xref_generation_mode") or "bidirectional"),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(ref, "data_block_ref_id"),
    )


def _data_block_element_interpreted_ref_runtime_address_ref(
    layout: DataBlockLayoutMetadata,
    element: DataBlockElementMetadata,
) -> ManualRuntimeAddressRefMetadata | None:
    ref = element.reference_interpretation
    if not isinstance(ref, dict):
        return None
    if _data_block_interpreted_ref_symbol(ref) is None:
        return None
    mode = ref.get("xref_generation_mode") or "bidirectional"
    if mode not in {"bidirectional", "source_only"}:
        return None
    addr, end = _data_block_element_span(layout, element)
    width = _manual_seed_int(ref, "width")
    target_hunk = _manual_seed_int(ref, "target_hunk")
    target_offset = _manual_seed_int(ref, "target_offset")
    if end <= addr or end > layout.source_end or width not in {1, 2, 4} or end - addr != width:
        return None
    if target_hunk is None or target_offset is None:
        return None
    confidence = ref.get("confidence")
    confidence_id = {"manual": 3, "high": 3, "medium": 2, "low": 1}.get(str(confidence or "manual"), 3)
    ref_id = _manual_data_block_reference_id(ref)
    layout_id = ref.get("layout_id")
    offset = _manual_seed_int(ref, "offset")
    if ref_id is None or not isinstance(layout_id, str) or offset is None:
        return None
    return ManualRuntimeAddressRefMetadata(
        addr=addr,
        hunk=layout.hunk,
        size=width,
        target_hunk=target_hunk,
        target_offset=target_offset,
        runtime_address=cast(int, _manual_seed_int(ref, "source_value")),
        confidence=confidence_id,
        owner_kind="data_block_interpreted_ref",
        owner_id=ref_id,
        owner_layout_id=layout_id,
        owner_element_offset=offset,
        xref_generation_mode=str(mode),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(ref, "data_block_ref_id"),
    )


def _immediate_interpreted_ref_symbol(ref: Mapping[str, object]) -> str | None:
    explicit = _manual_seed_text(ref, "symbol")
    if explicit is not None:
        return explicit
    target_hunk = _manual_seed_int(ref, "target_hunk")
    target_offset = _manual_seed_int(ref, "target_offset")
    runtime_address = _manual_seed_int(ref, "runtime_address")
    if target_hunk is None or target_offset is None:
        return None
    if runtime_address is not None:
        return f"imm_ref_h{target_hunk}_{target_offset:08X}_rt_{runtime_address:08X}"
    return f"imm_ref_h{target_hunk}_{target_offset:08X}"


def _immediate_interpreted_ref_equate(ref: Mapping[str, object]) -> TargetEquateMetadata | None:
    symbol = _immediate_interpreted_ref_symbol(ref)
    value = _manual_seed_int(ref, "source_value")
    if symbol is None or value is None:
        return None
    # The accepted reference already identifies an encoded runtime point.
    # Preserve that domain just as data-block interpreted references do; a
    # source-offset constant must not silently become a runtime pointer.
    runtime = _manual_seed_int(ref, "runtime_address")
    runtime_point = ({"address_domain": "runtime", "extent_bytes": 1,
                      "group": "immediate_runtime_reference_points"}
                     if runtime is not None and runtime == value else {})
    return TargetEquateMetadata(
        name=symbol,
        value=value,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(ref, "immediate_ref_id"),
        comment="immediate interpreted absolute reference",
        **runtime_point,
    )


def _immediate_interpreted_ref_representation(ref: Mapping[str, object]) -> ManualRepresentationMetadata | None:
    symbol = _immediate_interpreted_ref_symbol(ref)
    hunk = _manual_seed_int(ref, "hunk")
    addr = _manual_seed_int(ref, "addr")
    end = _manual_seed_int(ref, "end")
    operand_index = _manual_seed_int(ref, "operand_index")
    if symbol is None or hunk is None or addr is None or end is None or end <= addr:
        return None
    if operand_index is None or operand_index < 0:
        return None
    return ManualRepresentationMetadata(
        addr=addr,
        end=end,
        hunk=hunk,
        style=ManualRepresentationStyle.SYMBOL,
        element_kind="immediate_interpreted_ref",
        operand_index=operand_index,
        symbol=symbol,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(ref, "immediate_ref_id"),
        source_id="manual_action_log",
        source_locator=str(ref.get("immediate_ref_id") or ""),
    )


def _a5_hardware_ref_representation(ref: Mapping[str, object]) -> ManualRepresentationMetadata | None:
    symbol = _manual_seed_text(ref, "symbol")
    hunk = _manual_seed_int(ref, "hunk")
    addr = _manual_seed_int(ref, "addr")
    end = _manual_seed_int(ref, "end")
    operand_index = _manual_seed_int(ref, "operand_index")
    displacement = _manual_seed_int(ref, "displacement")
    custom_base_offset = _manual_seed_int(ref, "custom_base_offset") or 0
    if symbol is None or hunk is None or addr is None or end is None or end <= addr:
        return None
    if operand_index is None or operand_index < 0:
        return None
    if displacement == 0 or custom_base_offset != 0:
        return None
    return ManualRepresentationMetadata(
        addr=addr,
        end=end,
        hunk=hunk,
        style=ManualRepresentationStyle.SYMBOL,
        element_kind="a5_hardware_ref",
        operand_index=operand_index,
        symbol=symbol,
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_a5_hardware_ref_citation(ref),
        source_id=_a5_hardware_ref_source_id(ref),
        source_path=_a5_hardware_ref_source_path(ref),
        source_locator=str(ref.get("a5_hardware_ref_id") or ""),
    )


def _a5_hardware_ref_entry_comment(ref: Mapping[str, object]) -> EntryCommentMetadata | None:
    symbol = _manual_seed_text(ref, "symbol")
    hunk = _manual_seed_int(ref, "hunk")
    addr = _manual_seed_int(ref, "addr")
    displacement = _manual_seed_int(ref, "displacement")
    custom_base_offset = _manual_seed_int(ref, "custom_base_offset") or 0
    hardware_register_offset = _manual_seed_int(ref, "hardware_register_offset")
    if symbol is None or hunk is None or addr is None or displacement is None or hardware_register_offset is None:
        return None
    if displacement != 0 and custom_base_offset == 0:
        return None
    return EntryCommentMetadata(
        addr=addr,
        hunk=hunk,
        comment=_a5_hardware_ref_entry_comment_text(symbol, hardware_register_offset, displacement),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_a5_hardware_ref_citation(ref),
        source_id=_a5_hardware_ref_source_id(ref),
        source_path=_a5_hardware_ref_source_path(ref),
        source_locator=str(ref.get("a5_hardware_ref_id") or ""),
    )


def _a5_hardware_ref_citation(ref: Mapping[str, object]) -> str:
    decision_id = _manual_seed_text(ref, "decision_id")
    if decision_id is not None:
        return f"Decision Journal {decision_id}"
    return _manual_action_citation(dict(ref), "a5_hardware_ref_id")


def _a5_hardware_ref_source_id(ref: Mapping[str, object]) -> str:
    decision_id = _manual_seed_text(ref, "decision_id")
    return decision_id if decision_id is not None else "manual_action_log"


def _a5_hardware_ref_source_path(ref: Mapping[str, object]) -> str | None:
    return "decision_journal.jsonl" if _manual_seed_text(ref, "decision_id") is not None else None


def _a5_hardware_ref_entry_comment_text(symbol: str, hardware_register_offset: int, displacement: int) -> str:
    return (
        f"A5 hardware ref: {symbol} at _custom+${hardware_register_offset:04X}; "
        f"operand kept as {_a5_displacement_operand_text(displacement)}"
    )


def _a5_displacement_operand_text(displacement: int) -> str:
    if displacement == 0:
        return "(a5)"
    sign = "-" if displacement < 0 else ""
    return f"{sign}${abs(displacement):04X}(a5)"


def _immediate_interpreted_ref_runtime_address_ref(ref: Mapping[str, object]) -> ManualRuntimeAddressRefMetadata | None:
    hunk = _manual_seed_int(ref, "hunk")
    addr = _manual_seed_int(ref, "addr")
    width = _manual_seed_int(ref, "width")
    target_hunk = _manual_seed_int(ref, "target_hunk")
    target_offset = _manual_seed_int(ref, "target_offset")
    runtime_address = _manual_seed_int(ref, "runtime_address") or _manual_seed_int(ref, "source_value")
    operand_index = _manual_seed_int(ref, "operand_index")
    ref_id = _manual_seed_text(ref, "immediate_ref_id")
    if (
        hunk is None
        or addr is None
        or width not in {1, 2, 4}
        or target_hunk is None
        or target_offset is None
        or runtime_address is None
        or operand_index is None
        or ref_id is None
    ):
        return None
    return ManualRuntimeAddressRefMetadata(
        addr=addr,
        hunk=hunk,
        size=width,
        target_hunk=target_hunk,
        target_offset=target_offset,
        runtime_address=runtime_address,
        confidence=3,
        owner_kind="immediate_interpreted_ref",
        owner_id=ref_id,
        owner_layout_id="immediate",
        owner_element_offset=operand_index,
        xref_generation_mode=str(ref.get("xref_generation_mode") or "bidirectional"),
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.SEEDED,
        citation=_manual_action_citation(ref, "immediate_ref_id"),
    )


def _metadata_range_end(addr: int, end: int | None) -> int:
    return end if end is not None and end > addr else addr + 1


def _ranges_overlap(left_start: int, left_end: int, right_start: int, right_end: int) -> bool:
    return left_start < right_end and right_start < left_end


def _data_block_element_representation_ranges(
    layouts: list[DataBlockLayoutMetadata],
) -> set[tuple[int, int, int]]:
    ranges: set[tuple[int, int, int]] = set()
    for layout in layouts:
        for element in layout.elements:
            if element.representation is None:
                continue
            addr, end = _data_block_element_span(layout, element)
            if end > addr and end <= layout.source_end:
                ranges.add((layout.hunk, addr, end))
    return ranges


def _representation_overlaps_data_block_element(
    representation: ManualRepresentationMetadata,
    ranges: set[tuple[int, int, int]],
) -> bool:
    rep_start = representation.addr
    rep_end = _metadata_range_end(representation.addr, representation.end)
    return any(
        representation.hunk == hunk and _ranges_overlap(rep_start, rep_end, element_start, element_end)
        for hunk, element_start, element_end in ranges
    )


def _manual_execution_view_key(view: dict[str, object]) -> tuple[int, int, int] | None:
    source_start = _manual_seed_int(view, "source_start")
    source_end = _manual_seed_int(view, "source_end")
    base_addr = _manual_seed_int(view, "base_addr")
    if source_start is None or source_end is None or base_addr is None:
        return None
    if source_start < 0 or source_end <= source_start or base_addr < 0:
        return None
    return source_start, source_end, base_addr


def _apply_custom_type_definitions(custom_structs, projection):
    """Shared type definitions only; no journal or derived record expansion."""
    custom_structs = list(custom_structs)
    custom_struct_projections = projection.custom_structs
    renamed_custom_struct_projections = projection.renamed_custom_structs
    removed_custom_struct_projections = projection.removed_custom_structs
    custom_struct_field_projections = projection.custom_struct_fields
    renamed_custom_struct_field_projections = projection.renamed_custom_struct_fields
    removed_custom_struct_field_projections = projection.removed_custom_struct_fields
    removed_custom_struct_names = {
        removed_struct_name
        for struct in removed_custom_struct_projections
        if (removed_struct_name := _manual_seed_text(struct, "name")) is not None
    }
    renamed_custom_structs = {
        previous_struct_name: new_struct_name
        for struct in renamed_custom_struct_projections
        if (rename := _manual_custom_struct_rename(struct)) is not None
        for previous_struct_name, new_struct_name in (rename,)
    }
    if renamed_custom_structs:
        custom_structs = [
            replace(struct, name=renamed_custom_structs.get(struct.name, struct.name))
            for struct in custom_structs
        ]
    if removed_custom_struct_names:
        custom_structs = [
            struct
            for struct in custom_structs
            if struct.name not in removed_custom_struct_names
        ]
    removed_custom_struct_field_keys = {
        removed_field_key
        for field in removed_custom_struct_field_projections
        if (removed_field_key := _manual_custom_struct_field_key(field)) is not None
    }
    renamed_custom_struct_fields = {
        renamed_field_key: renamed_field_name
        for field in renamed_custom_struct_field_projections
        if (renamed_field_key := _manual_custom_struct_field_key(field)) is not None
        if (renamed_field_name := _manual_seed_text(field, "name")) is not None
    }
    for struct in custom_struct_projections:
        custom_struct = _manual_custom_struct_to_metadata(struct)
        if custom_struct is not None:
            if struct.get("bounded_record_declaration"):
                from .record_arrays import record_shape
                prior = next((s for s in custom_structs if s.name == custom_struct.name), None)
                if prior is not None:
                    # Compare the effective existing field contract, not its
                    # pre-journal import names. Retain the original object here:
                    # the normal projection below applies these facts once.
                    effective_prior = _custom_struct_with_manual_field_projection(
                        prior, custom_struct_field_projections,
                        removed_custom_struct_field_keys, renamed_custom_struct_fields,
                    )
                    if record_shape(effective_prior) != record_shape(custom_struct):
                        raise ValueError("record declaration conflicts with existing custom type")
                    continue  # Reuse the original type, including its provenance.
            custom_structs.append(custom_struct)
    reference_types = list(custom_structs)
    if custom_struct_field_projections or renamed_custom_struct_fields or removed_custom_struct_field_keys:
        custom_structs = [
            _custom_struct_with_manual_field_projection(
                struct,
                custom_struct_field_projections,
                removed_custom_struct_field_keys,
                renamed_custom_struct_fields,
            )
            for struct in custom_structs
        ]
    return custom_structs, reference_types, renamed_custom_struct_fields


def _apply_manual_seed_projection(
    target_dir: Path, metadata: TargetMetadata | None, *,
    projection: ManualActionLogProjection, binary_source: BinarySource | None = None,
    materialize_current_owners: bool = False,
    accepted_owner: str | None = None, accepted_declarations: TargetMetadata | None = None,
) -> TargetMetadata | None:
    conflicted_seed_ids: set[str] = set()
    conflicted_label_ids: set[str] = set()
    for item in projection.review_items:
        kind = item.get("kind")
        if not isinstance(kind, ReviewItemKind):
            raise TypeError("review item kind must be a ReviewItemKind")
        if kind is ReviewItemKind.MANUAL_SEED_CONFLICT:
            seed_ids = item.get("seed_ids")
            if isinstance(seed_ids, list | tuple):
                conflicted_seed_ids.update(seed_id for seed_id in seed_ids if isinstance(seed_id, str))
        elif kind is ReviewItemKind.LABEL_SCOPE_CONFLICT:
            label_ids = item.get("label_ids")
            if isinstance(label_ids, list | tuple):
                conflicted_label_ids.update(label_id for label_id in label_ids if isinstance(label_id, str))
    required_seeds = tuple(
        seed for seed in projection.seeds
        if seed.get("mode") is ManualSeedMode.REQUIRED or seed.get("mode") is None
        if seed.get("seed_id") not in conflicted_seed_ids
    )
    labels = tuple(
        label for label in projection.labels
        if label.get("label_id") not in conflicted_label_ids
    )
    comments = projection.comments
    representations = projection.representations
    semantic_hints = projection.semantic_hints
    register_seed_projections = projection.register_seeds
    function_summary_projections = projection.function_summaries
    suppressed_seeded_item_projections = projection.suppressed_seeded_items
    target_equate_projections = projection.target_equates
    renamed_target_equate_projections = projection.renamed_target_equates
    removed_target_equate_projections = projection.removed_target_equates
    custom_struct_projections = projection.custom_structs
    renamed_custom_struct_projections = projection.renamed_custom_structs
    removed_custom_struct_projections = projection.removed_custom_structs
    custom_struct_field_projections = projection.custom_struct_fields
    renamed_custom_struct_field_projections = projection.renamed_custom_struct_fields
    removed_custom_struct_field_projections = projection.removed_custom_struct_fields
    rsset_layout_region_projections = projection.rsset_layout_regions
    removed_rsset_layout_region_projections = projection.removed_rsset_layout_regions
    absolute_storage_slot_projections = projection.absolute_storage_slots
    removed_absolute_storage_slot_projections = projection.removed_absolute_storage_slots
    rsset_use_site_binding_projections = projection.rsset_use_site_bindings
    removed_rsset_use_site_binding_projections = projection.removed_rsset_use_site_bindings
    data_block_layout_projections = projection.data_block_layouts
    removed_data_block_layout_projections = projection.removed_data_block_layouts
    data_block_element_projections = projection.data_block_elements
    removed_data_block_element_projections = projection.removed_data_block_elements
    data_block_interpreted_ref_projections = projection.data_block_interpreted_refs
    removed_data_block_interpreted_ref_projections = projection.removed_data_block_interpreted_refs
    immediate_interpreted_ref_projections = projection.immediate_interpreted_refs
    a5_hardware_ref_projections = projection.a5_hardware_refs
    execution_view_projections = projection.execution_views
    removed_execution_view_projections = projection.removed_execution_views
    if (
        not materialize_current_owners
        and not required_seeds
        and projection.source_output_policy is None
        and not labels
        and not comments
        and not representations
        and not semantic_hints
        and not register_seed_projections
        and not function_summary_projections
        and not suppressed_seeded_item_projections
        and not target_equate_projections
        and not renamed_target_equate_projections
        and not removed_target_equate_projections
        and not custom_struct_projections
        and not renamed_custom_struct_projections
        and not removed_custom_struct_projections
        and not custom_struct_field_projections
        and not renamed_custom_struct_field_projections
        and not removed_custom_struct_field_projections
        and not rsset_layout_region_projections
        and not removed_rsset_layout_region_projections
        and not absolute_storage_slot_projections
        and not removed_absolute_storage_slot_projections
        and not rsset_use_site_binding_projections
        and not removed_rsset_use_site_binding_projections
        and not data_block_layout_projections
        and not removed_data_block_layout_projections
        and not data_block_element_projections
        and not removed_data_block_element_projections
        and not data_block_interpreted_ref_projections
        and not removed_data_block_interpreted_ref_projections
        and not immediate_interpreted_ref_projections
        and not a5_hardware_ref_projections
        and not execution_view_projections
        and not removed_execution_view_projections
    ):
        return metadata
    if metadata is None:
        metadata = TargetMetadata(target_type="program", entry_register_seeds=())
    # Exact imported-fact corrections precede authored projections. Their
    # fingerprint cannot suppress a same-span replacement or unrelated alias.
    exact_imports = [item for item in metadata.suppressed_seeded_items if item.source_fingerprint]
    exact_imports += [value for item in suppressed_seeded_item_projections
                     if (value := _manual_suppressed_seeded_item_to_metadata(item)) is not None
                     and value.source_fingerprint]
    if exact_imports:
        prior_suppressions = metadata.suppressed_seeded_items
        metadata = replace(apply_suppressed_seeded_items(metadata, tuple(exact_imports)),
                           suppressed_seeded_items=prior_suppressions)
    seeded_entities = list(metadata.seeded_entities)
    seeded_code_labels = list(metadata.seeded_code_labels)
    seeded_code_entrypoints = list(metadata.seeded_code_entrypoints)
    absolute_code_labels = list(metadata.absolute_code_labels)
    entry_comments = list(metadata.entry_comments)
    entry_register_seeds = list(metadata.entry_register_seeds)
    function_summaries = list(metadata.function_summaries)
    manual_representations = list(metadata.manual_representations)
    # Identity is supplied by the actual typed declaration factory. The
    # prior generation is borrowed before physical-owner projections strip
    # derived rows from the independent input. No emitted-text recovery.
    def accepted_declaration(row, family):
        if row is None or accepted_owner is None:return row
        from .authored_subjects import create, require
        prior = accepted_declarations if accepted_declarations is not None else metadata
        key = (lambda r:r.name) if family == 'target_equates' else (lambda r:(r.layout_name or 'app',r.base_symbol or '__amiga_app_base__',r.offset))
        matches = [old for old in getattr(prior,family) if key(old)==key(row)]
        if len(matches)>1:raise ValueError('ambiguous accepted declaration producer')
        subject = require(matches[0].authored_subject,accepted_owner,family=family) if matches else create(accepted_owner,family)
        return replace(row,authored_subject=subject)

    target_equates = list(metadata.target_equates)
    manual_runtime_address_refs = list(metadata.manual_runtime_address_refs)
    manual_data_references = list(metadata.manual_data_references)
    custom_structs = list(metadata.custom_structs)
    rsset_layout_regions = list(metadata.rsset_layout_regions)
    rsset_use_site_bindings = list(metadata.rsset_use_site_bindings)
    data_block_layouts = list(metadata.data_block_layouts)
    execution_views = list(metadata.execution_views)
    suppressed_seeded_items = list(metadata.suppressed_seeded_items)
    removed_target_equate_names = {
        removed_equate_name
        for equate in removed_target_equate_projections
        if (removed_equate_name := _manual_seed_text(equate, "name")) is not None
    }
    renamed_target_equates = {
        previous_equate_name: new_equate_name
        for equate in renamed_target_equate_projections
        if (rename := _manual_target_equate_rename(equate)) is not None
        for previous_equate_name, new_equate_name in (rename,)
    }
    if renamed_target_equates:
        target_equates = [
            replace(equate, name=renamed_target_equates.get(equate.name, equate.name))
            for equate in target_equates
        ]
    if removed_target_equate_names:
        target_equates = [equate for equate in target_equates if equate.name not in removed_target_equate_names]
    removed_execution_view_keys = {
        removed_execution_view_key
        for view in removed_execution_view_projections
        if (removed_execution_view_key := _manual_execution_view_key(view)) is not None
    }
    if removed_execution_view_keys:
        execution_views = [
            view
            for view in execution_views
            if (view.source_start, view.source_end, view.base_addr) not in removed_execution_view_keys
        ]
    custom_structs, type_reference_shapes, renamed_custom_struct_fields = _apply_custom_type_definitions(
        custom_structs, projection)
    removed_rsset_layout_region_keys = {
        removed_region_key
        for region in removed_rsset_layout_region_projections
        if (removed_region_key := _manual_rsset_layout_region_key(region)) is not None
    }
    if removed_rsset_layout_region_keys:
        rsset_layout_regions = [
            region
            for region in rsset_layout_regions
            if (region.layout_name or "app", region.base_symbol or "__amiga_app_base__", region.offset)
            not in removed_rsset_layout_region_keys
        ]
    removed_absolute_storage_addresses = {
        address
        for slot in removed_absolute_storage_slot_projections
        if (address := _manual_seed_int(slot, "address")) is not None
    }
    absolute_storage_slots = [
        slot for slot in metadata.absolute_storage_slots if slot.address not in removed_absolute_storage_addresses
    ]
    removed_rsset_use_site_binding_ids = {
        binding_id
        for binding in removed_rsset_use_site_binding_projections
        if (binding_id := _manual_seed_text(binding, "rsset_use_site_binding_id")) is not None
    }
    if removed_rsset_use_site_binding_ids:
        rsset_use_site_bindings = [
            binding
            for binding in rsset_use_site_bindings
            if binding.binding_id not in removed_rsset_use_site_binding_ids
        ]
    removed_data_block_layout_ids = {
        layout_id
        for layout in removed_data_block_layout_projections
        if (layout_id := _manual_data_block_layout_key(layout)) is not None
    }
    if removed_data_block_layout_ids:
        data_block_layouts = [
            layout for layout in data_block_layouts if layout.layout_id not in removed_data_block_layout_ids
        ]
        manual_runtime_address_refs = [
            ref for ref in manual_runtime_address_refs if ref.owner_layout_id not in removed_data_block_layout_ids
        ]
        manual_data_references = [
            ref for ref in manual_data_references if ref.owner_layout_id not in removed_data_block_layout_ids
        ]
    removed_data_block_element_keys = {
        removed_element_key
        for element in removed_data_block_element_projections
        if (removed_element_key := _manual_data_block_element_key(element)) is not None
    }
    removed_element_spans = [
        (key[0], key[1], key[1] + width)
        for element in removed_data_block_element_projections
        if (key := _manual_data_block_element_key(element)) is not None
        if (width := _manual_seed_int(element, "width")) is not None
    ]
    def removed_element_owns_reference(ref: ManualDataReferenceMetadata | ManualRuntimeAddressRefMetadata) -> bool:
        return any(layout_id == ref.owner_layout_id and start <= ref.owner_element_offset < end
                   for layout_id, start, end in removed_element_spans)
    if removed_data_block_element_keys:
        data_block_layouts = [
            replace(
                layout,
                elements=tuple(
                    element
                    for element in layout.elements
                    if (element.layout_id, element.offset) not in removed_data_block_element_keys
                ),
            )
            for layout in data_block_layouts
        ]
        manual_runtime_address_refs = [
            ref
            for ref in manual_runtime_address_refs
            if not removed_element_owns_reference(ref)
        ]
        manual_data_references = [
            ref for ref in manual_data_references
            if not removed_element_owns_reference(ref)
        ]
    removed_data_block_interpreted_refs = _manual_data_block_reference_removals(
        removed_data_block_interpreted_ref_projections
    )
    if removed_data_block_interpreted_refs:
        removed_ref_ids = {
            ref_id
            for ref_ids in removed_data_block_interpreted_refs.values()
            for ref_id in ref_ids
        }
        data_block_layouts = [
            replace(
                layout,
                elements=tuple(
                    replace(element, reference_interpretation=None)
                    if _data_block_element_ref_is_removed(element, removed_data_block_interpreted_refs)
                    else element
                    for element in layout.elements
                ),
            )
            for layout in data_block_layouts
        ]
        manual_runtime_address_refs = [
            ref for ref in manual_runtime_address_refs if ref.owner_id not in removed_ref_ids
        ]
        manual_data_references = [
            ref for ref in manual_data_references if ref.owner_id not in removed_ref_ids
        ]
    for seed in required_seeds:
        seed_kind = seed.get("kind")
        if seed_kind is ManualSeedKind.CODE:
            entrypoint = _manual_seed_to_code_entrypoint(seed)
            if entrypoint is not None:
                seeded_code_entrypoints.append(entrypoint)
        elif seed_kind is ManualSeedKind.DATA:
            named_data, seeded_entities = _name_anonymous_data_owner(seeded_entities, seed)
            if not named_data:
                entity = _manual_seed_to_data_entity(seed)
                if entity is not None:
                    seeded_entities.append(entity)
    for label in labels:
        renamed_data, seeded_entities = _rename_manual_data_owner(seeded_entities, label)
        if renamed_data:
            continue
        code_label = _manual_label_to_code_label(label, metadata, labels)
        if code_label is not None:
            _append_manual_label_declaration(seeded_code_labels, code_label, label)
        absolute_label = _manual_label_to_absolute_code_label(label)
        if absolute_label is not None:
            _append_manual_label_declaration(absolute_code_labels, absolute_label, label)
    entry_comments = _record_view_comment_entries(
        seeded_entities, entry_comments, data_block_layouts,
        data_block_layout_projections, data_block_element_projections)
    for comment in comments:
        entry_comment = _manual_comment_to_entry_comment(comment)
        if entry_comment is not None:
            from .imported_comments import supersede_imported_comment

            entry_comments = supersede_imported_comment(entry_comments, comment)
            entry_comments.append(entry_comment)
    presentation_edits = []
    edited_presentation_owners = set()
    for representation in representations:
        manual_representation = _manual_representation_to_metadata(representation)
        if manual_representation is not None:
            edited_presentation_owners.add(manual_representation_owner_key(manual_representation.hunk,
                manual_representation.addr, manual_representation.end, manual_representation.operand_index))
            presentation_edits.append(manual_representation)
    manual_representations = [previous for previous in manual_representations
        if manual_representation_owner_key(previous.hunk, previous.addr, previous.end,
            previous.operand_index) not in edited_presentation_owners]
    manual_representations.extend(presentation_edits)
    for hint in semantic_hints:
        manual_representation = _manual_semantic_hint_to_representation(hint)
        if manual_representation is not None:
            manual_representations.append(manual_representation)
    if renamed_target_equates:
        manual_representations = [
            replace(representation, symbol=_renamed_target_equate_symbol(representation.symbol, renamed_target_equates))
            if representation.symbol is not None
            else representation
            for representation in manual_representations
        ]
    if removed_target_equate_names:
        manual_representations = [
            representation
            for representation in manual_representations
            if representation.symbol not in removed_target_equate_names
        ]
    for register_seed in register_seed_projections:
        entry_register_seed = _manual_register_seed_to_metadata(register_seed)
        if entry_register_seed is not None:
            entry_register_seeds.append(entry_register_seed)
    for summary in function_summary_projections:
        function_summary = _manual_function_summary_to_metadata(summary)
        if function_summary is not None:
            function_summaries.append(function_summary)
    for item in suppressed_seeded_item_projections:
        suppressed_seeded_item = _manual_suppressed_seeded_item_to_metadata(item)
        if suppressed_seeded_item is not None:
            suppressed_seeded_items.append(suppressed_seeded_item)
    for equate in target_equate_projections:
        target_equate = _manual_target_equate_to_metadata(equate)
        if target_equate is not None:
            target_equates.append(accepted_declaration(target_equate,'target_equates'))
    for ref in immediate_interpreted_ref_projections:
        immediate_equate = _immediate_interpreted_ref_equate(ref)
        immediate_representation = _immediate_interpreted_ref_representation(ref)
        immediate_runtime_ref = _immediate_interpreted_ref_runtime_address_ref(ref)
        if immediate_equate is not None and immediate_representation is not None:
            target_equates.append(accepted_declaration(immediate_equate,'target_equates'))
            manual_representations.append(immediate_representation)
            if immediate_runtime_ref is not None:
                manual_runtime_address_refs.append(immediate_runtime_ref)
    for ref in a5_hardware_ref_projections:
        a5_representation = _a5_hardware_ref_representation(ref)
        if a5_representation is not None:
            manual_representations.append(a5_representation)
        a5_entry_comment = _a5_hardware_ref_entry_comment(ref)
        if a5_entry_comment is not None:
            entry_comments.append(a5_entry_comment)
    merged_target_equates = {equate.name: equate for equate in target_equates}
    seeded_entities = _rename_seeded_custom_field_references(
        seeded_entities, type_reference_shapes, renamed_custom_struct_fields,
    )
    merged_custom_structs = {struct.name: struct for struct in custom_structs}
    for region in rsset_layout_region_projections:
        rsset_layout_region = _manual_rsset_layout_region_to_metadata(region)
        if rsset_layout_region is not None:
            rsset_layout_regions.append(accepted_declaration(rsset_layout_region,'rsset_layout_regions'))
    merged_rsset_layout_regions = {
        (region.layout_name or "app", region.base_symbol or "__amiga_app_base__", region.offset): region
        for region in rsset_layout_regions
    }
    for slot in absolute_storage_slot_projections:
        absolute_storage_slot = _manual_absolute_storage_slot_to_metadata(slot)
        if absolute_storage_slot is not None:
            absolute_storage_slots.append(absolute_storage_slot)
    merged_absolute_storage_slots = {slot.address: slot for slot in absolute_storage_slots}
    for binding in rsset_use_site_binding_projections:
        rsset_use_site_binding = _manual_rsset_use_site_binding_to_metadata(binding)
        if rsset_use_site_binding is not None:
            rsset_use_site_bindings.append(rsset_use_site_binding)
    merged_rsset_use_site_bindings = {
        (
            binding.hunk,
            binding.addr,
            binding.operand_index,
            binding.base_register,
            binding.displacement,
            binding.layout_name,
            binding.base_symbol,
            binding.base_evidence_id,
        ): binding
        for binding in rsset_use_site_bindings
    }
    data_block_reference_interpretations = _manual_data_block_reference_interpretations(
        data_block_interpreted_ref_projections
    )
    active_ref_owner_keys = {
        key for ref in data_block_interpreted_ref_projections
        if (key := _manual_data_block_element_key(ref)) is not None
    }
    manual_data_references = [
        ref for ref in manual_data_references
        if (ref.owner_layout_id, ref.owner_element_offset) not in active_ref_owner_keys
    ]
    replaced_ref_citations = {
        ref.citation for ref in manual_runtime_address_refs
        if (ref.owner_layout_id, ref.owner_element_offset) in active_ref_owner_keys
    }
    for layout in data_block_layouts:
        for element in layout.elements:
            embedded_ref = element.reference_interpretation
            if isinstance(embedded_ref, dict) and _manual_data_block_element_key(embedded_ref) in active_ref_owner_keys:
                replaced_ref_citations.add(_manual_action_citation(embedded_ref, "data_block_ref_id"))
    manual_runtime_address_refs = [
        ref for ref in manual_runtime_address_refs
        if (ref.owner_layout_id, ref.owner_element_offset) not in active_ref_owner_keys
    ]
    manual_representations = [
        representation for representation in manual_representations
        if representation.element_kind != "data_block_interpreted_ref"
        or representation.citation not in replaced_ref_citations
    ]
    target_equates = [
        equate for equate in target_equates if equate.citation not in replaced_ref_citations
    ]
    for layout_projection in data_block_layout_projections:
        data_block_layout = _manual_data_block_layout_to_metadata(
            layout_projection,
            data_block_element_projections,
            data_block_reference_interpretations,
        )
        if data_block_layout is not None:
            data_block_layouts.append(data_block_layout)
    merged_data_block_layouts = {layout.layout_id: layout for layout in data_block_layouts}
    effective_data_block_layouts = list(merged_data_block_layouts.values())
    for label in labels:
        effective_data_block_layouts = _rename_manual_layout_owner(effective_data_block_layouts, label)
    if renamed_custom_struct_projections:
        # Resolve identity changes before expanding record owners. Applying
        # this only to the final wire rows would lose the binding's old type.
        from .target_metadata import rename_custom_type_identities
        moved=rename_custom_type_identities(replace(metadata,
            custom_structs=tuple(merged_custom_structs.values()),
            entry_register_seeds=tuple(entry_register_seeds),function_summaries=tuple(function_summaries),
            seeded_entities=tuple(seeded_entities),rsset_layout_regions=tuple(merged_rsset_layout_regions.values()),
            absolute_storage_slots=tuple(merged_absolute_storage_slots.values()),
            data_block_layouts=tuple(effective_data_block_layouts)),
            dict(_manual_custom_struct_rename(row) for row in renamed_custom_struct_projections),definitions=False)
        merged_custom_structs={row.name:row for row in moved.custom_structs}
        entry_register_seeds=list(moved.entry_register_seeds);function_summaries=list(moved.function_summaries)
        seeded_entities=list(moved.seeded_entities)
        merged_rsset_layout_regions={(row.layout_name or "app",row.base_symbol or "__amiga_app_base__",row.offset):row for row in moved.rsset_layout_regions}
        merged_absolute_storage_slots={row.address:row for row in moved.absolute_storage_slots}
        effective_data_block_layouts=list(moved.data_block_layouts)
    # A bound structure emits its fields, not the enclosing element's display
    # representation. Preserve an explicit symbolic identity of an exact scalar
    # field; broad/partial overlaps and pointer identities keep their owners.
    typed_entities_by_element = {}
    # Descriptor mapping is the same checked mapping added to the final wire
    # metadata. Historical record contracts do not opt into this name transfer.
    runtime_name_views = ()
    if any((e.type_binding or {}).get('record_preserve_runtime_scalar_names') is True
           for owner in effective_data_block_layouts for e in owner.elements):
        name_views = {'execution_views': [asdict(v) for v in execution_views]}
        for view in execution_view_projections:
            parsed = _manual_execution_view_to_metadata(view)
            if parsed is not None:
                name_views['execution_views'].append(asdict(parsed))
        _add_source_descriptor_execution_view(target_dir, name_views, binary_source=binary_source)
        if not projection.runtime_observation_views:
            runtime_name_views = name_views['execution_views']
    scalar_name_index = _record_scalar_name_index(seeded_entities)
    for layout in effective_data_block_layouts:
        from .record_lists import preserved_list_owner_span
        list_owner_span = (preserved_list_owner_span(asdict(layout))
                           if any((e.type_binding or {}).get('record_list_preserve_source_owner') is not None
                                  for e in layout.elements) else None)
        for element in layout.elements:
            binding = element.type_binding or {}
            if binding.get("record_contract") is not None:
                from .record_arrays import record_shape, validate_record_array
                record = merged_custom_structs.get(binding.get("bound_type_id"))
                if record is None or record_shape(record) != binding["record_contract"]:
                    raise ValueError("record binding lost or changed its declared custom type")
                validate_record_array(asdict(element), record, asdict(layout))
            compact = _data_block_compact_struct_array_entity(
                layout, element, merged_custom_structs, manual_representations, target_equates,
            )
            typed_entities_by_element[(layout.layout_id, element.offset)] = (
                (compact,) if compact is not None
                else _data_block_bound_struct_entities(layout, element, merged_custom_structs)
            )
            # One checked list partitions a pre-existing complete source array.
            # Its public root still owns that array, rather than only run zero.
            # Keep leaf widths/types and independent interior names unchanged.
            if list_owner_span and element.offset == 0:
                entities = typed_entities_by_element[(layout.layout_id, element.offset)]
                if entities and entities[0].name and entities[0].addr == list_owner_span[0]:
                    typed_entities_by_element[(layout.layout_id, element.offset)] = (
                        replace(entities[0],source_owner_start=list_owner_span[0],
                                source_owner_size=list_owner_span[1]),*entities[1:])
            if (binding.get('record_list_preserve_scalar_names') is True
                    or binding.get('record_preserve_scalar_names') is True):
                typed_entities_by_element[(layout.layout_id, element.offset)] = _record_list_scalar_names(
                    typed_entities_by_element[(layout.layout_id, element.offset)], seeded_entities, layout,
                    compatible_typed=binding.get('record_preserve_compatible_scalar_names') is True,
                    runtime_labels=absolute_code_labels, runtime_views=runtime_name_views,
                    preserve_runtime=binding.get('record_preserve_runtime_scalar_names') is True,
                    original_index=scalar_name_index)

    scalar_field_spans = {
        (entity.hunk, entity.addr, entity.end)
        for entities in typed_entities_by_element.values() for entity in entities
        if entity.field_name and entity.end is not None and entity.end - entity.addr in {1, 2, 4}
        and entity.value_kind == "scalar" and not entity.pointer_struct
    }
    data_block_representation_ranges = _data_block_element_representation_ranges(effective_data_block_layouts)
    if data_block_representation_ranges:
        manual_representations = [
            representation
            for representation in manual_representations
            if not _representation_overlaps_data_block_element(representation, data_block_representation_ranges)
            or (representation.element_kind == "data_literal"
                and representation.style is ManualRepresentationStyle.SYMBOL
                and (representation.hunk, representation.addr, representation.end) in scalar_field_spans)
        ]
    table_owners = [
        owner for layout in effective_data_block_layouts
        if layout.role in {"lookup_table", "pointer_table", "scalar_table"}
        for element in layout.elements
        if element.kind is DataBlockElementKind.ARRAY and element.type_binding is None
        if (owner := _data_block_element_entity(layout, element)) is not None
    ]
    seeded_entities = _declared_table_scalar_labels(seeded_entities, table_owners)
    for effective_layout in effective_data_block_layouts:
        for element in effective_layout.elements:
            typed_entities = typed_entities_by_element[(effective_layout.layout_id, element.offset)]
            if typed_entities:
                seeded_entities.extend(typed_entities)
            else:
                entity = _data_block_element_entity(effective_layout, element)
                if entity is not None:
                    seeded_entities.append(entity)
            if isinstance(element.reference_interpretation, dict) and element.reference_interpretation.get("reference_kind") in {"base_displacement", "base_displacement_range"}:
                continue
            interpreted_ref_equate = (
                _data_block_interpreted_ref_equate(element.reference_interpretation)
                if isinstance(element.reference_interpretation, dict)
                else None
            )
            interpreted_ref_representation = _data_block_element_interpreted_ref_representation(effective_layout, element)
            interpreted_ref_runtime_ref = _data_block_element_interpreted_ref_runtime_address_ref(effective_layout, element)
            if interpreted_ref_equate is not None and interpreted_ref_representation is not None:
                target_equates.append(accepted_declaration(interpreted_ref_equate,'target_equates'))
                manual_representations.append(interpreted_ref_representation)
                if interpreted_ref_runtime_ref is not None:
                    manual_runtime_address_refs.append(interpreted_ref_runtime_ref)
            elif not typed_entities:
                element_representation = _data_block_element_representation(effective_layout, element)
                if element_representation is not None:
                    manual_representations.append(element_representation)
    declared_pointer_tables = [entity for layout in effective_data_block_layouts
                               for entity in _declared_data_pointer_table_entities(layout)]
    if declared_pointer_tables:
        seeded_entities = _declared_table_scalar_labels(seeded_entities, declared_pointer_tables, include_exact=True)
        seeded_entities.extend(declared_pointer_tables)
    # Each encoded value has its own canonical ref, even inside a wider array.
    relative_ref_interpretations = dict(data_block_reference_interpretations)
    for effective_layout in effective_data_block_layouts:
        for element in effective_layout.elements:
            embedded_ref = element.reference_interpretation
            if isinstance(embedded_ref, dict) and (key := _manual_data_block_element_key(embedded_ref)) is not None:
                relative_ref_interpretations.setdefault(key, embedded_ref)
        for (layout_id, _), ref in relative_ref_interpretations.items():
            if layout_id == effective_layout.layout_id:
                interpreted_data_reference = _data_block_element_interpreted_data_reference(
                    effective_layout, ref, merged_custom_structs,
                )
                if interpreted_data_reference is not None:
                    manual_data_references.append(interpreted_data_reference)
                # Absolute references also own individual encoded values inside
                # arrays/records. Keep the durable owner intact; only the ref's
                # display/xref projection uses this bounded scalar span.
                if ref.get("reference_kind") != "absolute":
                    continue
                offset = _manual_seed_int(ref, "offset")
                width = _manual_seed_int(ref, "width")
                if offset is None or width not in {1, 2, 4}:
                    continue
                owners = [element for element in effective_layout.elements
                          if element.offset <= offset
                          and offset + width <= element.offset + element.width]
                if len(owners) != 1:
                    continue
                owner = owners[0]
                if owner.offset == offset and owner.width == width:
                    continue  # Exact elements were projected above.
                leaf = replace(owner, offset=offset, width=width, reference_interpretation=ref)
                representation = _data_block_element_interpreted_ref_representation(effective_layout, leaf)
                equate = _data_block_interpreted_ref_equate(ref)
                if representation is None or equate is None:
                    continue
                target_equates.append(accepted_declaration(equate,'target_equates'))
                manual_representations.append(representation)
                runtime_ref = _data_block_element_interpreted_ref_runtime_address_ref(effective_layout, leaf)
                if runtime_ref is not None:
                    manual_runtime_address_refs.append(runtime_ref)
    merged_target_equates = {equate.name: equate for equate in target_equates}
    merged_manual_runtime_address_refs = {
        (ref.owner_kind, ref.owner_id, ref.hunk, ref.addr, ref.target_hunk, ref.target_offset): ref
        for ref in manual_runtime_address_refs
    }
    for view in execution_view_projections:
        execution_view = _manual_execution_view_to_metadata(view)
        if execution_view is not None:
            execution_views.append(execution_view)
    merged_execution_views = {
        (view.source_start, view.source_end, view.base_addr): view for view in execution_views
    }
    result = replace(
        metadata,
        source_output_policy=(metadata.source_output_policy if projection.source_output_policy is None
                              else SourceOutputPolicyMetadata.from_dict(projection.source_output_policy)),
        entry_register_seeds=tuple(entry_register_seeds),
        function_summaries=tuple({
            summary.function_summary_id: summary
            for summary in function_summaries
        }.values()),
        seeded_entities=_merge_projected_seeded_entities(seeded_entities),
        seeded_code_labels=tuple(seeded_code_labels),
        absolute_code_labels=tuple(absolute_code_labels),
        seeded_code_entrypoints=tuple(seeded_code_entrypoints),
        entry_comments=tuple(entry_comments),
        # Committed array references may be projected again; retain each
        # complete fact once without conflating distinct evidence or domains.
        manual_representations=tuple({
            json.dumps(asdict(row), sort_keys=True): row
            for row in manual_representations
        }.values()),
        target_equates=tuple(merged_target_equates.values()),
        manual_runtime_address_refs=tuple(merged_manual_runtime_address_refs.values()),
        manual_data_references=tuple({
            (ref.owner_kind, ref.owner_id, ref.hunk, ref.addr): ref
            for ref in manual_data_references
        }.values()),
        custom_structs=tuple(merged_custom_structs.values()),
        rsset_layout_regions=tuple(merged_rsset_layout_regions.values()),
        absolute_storage_slots=tuple(merged_absolute_storage_slots.values()),
        rsset_use_site_bindings=tuple(merged_rsset_use_site_bindings.values()),
        data_block_layouts=tuple(effective_data_block_layouts),
        execution_views=tuple(merged_execution_views.values()),
        suppressed_seeded_items=tuple(suppressed_seeded_items),
    )
    if suppressed_seeded_items:
        result = apply_suppressed_seeded_items(result, tuple(suppressed_seeded_items))
        result = replace(result, suppressed_seeded_items=tuple(suppressed_seeded_items))
    return result


def _apply_decision_journal_projection(target_dir: Path, metadata: TargetMetadata | None) -> TargetMetadata | None:
    if metadata is None:
        return None
    try:
        report = decision_journal_report(target_dir)
    except Exception:
        return metadata
    projection = report.get("projection") if isinstance(report, Mapping) else None
    if not isinstance(projection, Mapping) or projection.get("valid") is not True:
        return metadata
    accepted_entrypoints = [
        entrypoint
        for record in _mapping_sequence(projection.get("accepted_facts"))
        if (entrypoint := _callback_decision_to_code_entrypoint(record)) is not None
    ]
    accepted_a5_refs = [
        ref
        for record in _mapping_sequence(projection.get("accepted_facts"))
        if (ref := _a5_decision_to_hardware_ref(record)) is not None
    ]
    if not accepted_entrypoints and not accepted_a5_refs:
        return metadata
    known_locations = {(entrypoint.hunk, entrypoint.addr) for entrypoint in metadata.seeded_code_entrypoints}
    merged_entrypoints = list(metadata.seeded_code_entrypoints)
    for entrypoint in accepted_entrypoints:
        key = (entrypoint.hunk, entrypoint.addr)
        if key in known_locations:
            continue
        merged_entrypoints.append(entrypoint)
        known_locations.add(key)
    entry_comments = list(metadata.entry_comments)
    manual_representations = list(metadata.manual_representations)
    for ref in accepted_a5_refs:
        a5_representation = _a5_hardware_ref_representation(ref)
        if a5_representation is not None:
            manual_representations.append(a5_representation)
        a5_entry_comment = _a5_hardware_ref_entry_comment(ref)
        if a5_entry_comment is not None:
            entry_comments.append(a5_entry_comment)
    return replace(
        metadata,
        seeded_code_entrypoints=tuple(merged_entrypoints),
        entry_comments=tuple(entry_comments),
        manual_representations=tuple(manual_representations),
    )


def _callback_decision_to_code_entrypoint(record: Mapping[str, object]) -> SeededCodeEntrypointMetadata | None:
    if record.get("action") != "accept_fact" or record.get("fact_type") != "callback_derived_code":
        return None
    scope = record.get("scope")
    selected_identity = record.get("selected_identity")
    if not isinstance(scope, Mapping) or scope.get("kind") != "selected_callback_target":
        return None
    if not isinstance(selected_identity, Mapping):
        return None
    hunk = _manual_seed_int(scope, "hunk")
    addr = _manual_seed_int(scope, "addr")
    if hunk is None:
        hunk = _manual_seed_int(selected_identity, "hunk") or 0
    if addr is None:
        addr = _manual_seed_int(selected_identity, "addr")
    decision_id = _manual_seed_text(record, "decision_id")
    candidate_id = _manual_seed_text(record, "candidate_id")
    packet_id = _manual_seed_text(record, "packet_id")
    if addr is None or decision_id is None:
        return None
    return SeededCodeEntrypointMetadata(
        addr=addr,
        hunk=hunk,
        name=f"callback_{hunk}_{addr:08x}",
        seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
        review_status=TargetMetadataReviewStatus.VALIDATED,
        citation=f"Decision Journal {decision_id}",
        source_id=decision_id,
        source_path="decision_journal.jsonl",
        source_locator=packet_id or candidate_id or decision_id,
        comment="callback-derived code target accepted through Decision Journal",
        role="callback_derived_code",
    )


def _a5_decision_to_hardware_ref(record: Mapping[str, object]) -> dict[str, object] | None:
    if record.get("action") != "accept_fact" or record.get("fact_type") != "a5_hardware_ref":
        return None
    ref = record.get("a5_hardware_ref")
    selected_identity = record.get("selected_identity")
    if not isinstance(ref, Mapping) or not isinstance(selected_identity, Mapping):
        return None
    if not _a5_decision_identity_matches_ref(selected_identity, ref):
        return None
    result = dict(ref)
    decision_id = _manual_seed_text(record, "decision_id")
    if decision_id is not None:
        result.setdefault("decision_id", decision_id)
    return result


def _a5_decision_identity_matches_ref(identity: Mapping[str, object], ref: Mapping[str, object]) -> bool:
    checks = (
        ("target_id", "target_id"),
        ("row_key", "row_key"),
        ("addr", "addr"),
        ("end", "end"),
        ("operand_index", "operand_index"),
        ("base_register", "base_register"),
        ("displacement", "displacement"),
        ("hardware_register_offset", "hardware_register_offset"),
        ("parent_evidence_id", "source_evidence_id"),
    )
    for identity_key, ref_key in checks:
        if identity_key in identity and identity.get(identity_key) != ref.get(ref_key):
            return False
    return True


def _merge_runtime_declarations(current, added, removed, key):
    """One-time legacy projection preserves independent current declarations."""
    withdrawn={key(row) for row in removed}
    merged={key(row):dict(row) for row in current if key(row) not in withdrawn}
    merged.update({key(row):dict(row) for row in added})
    return list(merged.values())


def effective_metadata_text(
    target_dir: Path, *, include_decision_journal: bool = True,
    pending_actions: Sequence[dict[str, object]] = (), binary_source: BinarySource | None = None,
) -> str:
    metadata, projection = _effective_metadata_with_manual_projection(
        target_dir, include_decision_journal=include_decision_journal,
        pending_actions=pending_actions, binary_source=binary_source,
    )
    if metadata is None:
        return ""
    payload = target_metadata_json_payload(metadata)
    observations = _merge_runtime_declarations(
        payload.get("runtime_observation_views", []), projection.runtime_observation_views,
        projection.removed_runtime_observation_views, _manual_execution_view_key)
    if observations:
        # Retain the existing pointer-only native view representation; neither
        # a saved declaration nor a migration attests that execution occurred.
        views = list(payload.get("execution_views", []))
        views.extend({**view, "runtime_view_provenance":"observed", "runtime_view_use":"pointer_target"}
                     for view in observations)
        payload["execution_views"] = views
        payload["runtime_observation_views"] = observations
    else:
        payload.pop("runtime_observation_views", None)
    if projection.memory_regions:
        payload["memory_regions"] = [dict(region) for region in projection.memory_regions]
    if projection.memory_layouts:
        payload["memory_layouts"] = [dict(layout) for layout in projection.memory_layouts]
    if projection.bootstrap_contracts:
        payload["bootstrap_contracts"] = [dict(contract) for contract in projection.bootstrap_contracts]
    data_ranges = _merge_runtime_declarations(payload.get("runtime_data_ranges", []),
        projection.runtime_data_ranges, projection.removed_runtime_data_ranges,
        lambda row: row["runtime_address"])
    if data_ranges: payload["runtime_data_ranges"] = data_ranges
    else: payload.pop("runtime_data_ranges", None)
    _add_source_context(target_dir, payload)
    _add_source_descriptor_execution_view(target_dir, payload, binary_source=binary_source)
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _add_source_context(target_dir: Path, payload: dict[str, object]) -> None:
    binary_source = resolve_target_binary_source(target_dir)
    if not isinstance(binary_source, DiskEntryBinarySource):
        return
    payload["source_context"] = {
        "kind": "disk_entry",
        "disk_id": binary_source.disk_id,
        "disk_path": str(binary_source.adf_path),
        "entry_path": binary_source.entry_path,
        "parent_disk_id": binary_source.parent_disk_id,
    }


def _add_source_descriptor_execution_view(target_dir: Path, payload: dict[str, object], *, binary_source: BinarySource | None = None) -> None:
    binary_source = binary_source or resolve_target_binary_source(target_dir)
    if not isinstance(binary_source, RawBinarySource):
        return
    if binary_source.address_model is not RawAddressModel.RUNTIME_ABSOLUTE:
        return
    source_end = binary_source.path.stat().st_size
    if source_end <= 0:
        return
    existing_views = payload.get("execution_views")
    if existing_views is None:
        raw_views: list[object] = []
    elif isinstance(existing_views, tuple):
        raw_views = list(existing_views)
    elif isinstance(existing_views, list):
        raw_views = existing_views
    else:
        return
    payload["execution_views"] = raw_views
    for raw_view in raw_views:
        if not isinstance(raw_view, dict):
            continue
        if (
            raw_view.get("source_start") == 0
            and raw_view.get("source_end") == source_end
            and raw_view.get("base_addr") == binary_source.load_address
        ):
            return
    raw_views.append(
        {
            "base_addr": binary_source.load_address,
            "citation": "source_binary.json",
            "comment": "Runtime absolute raw source load view.",
            "name": "source_binary",
            "review_status": "validated",
            "seed_origin": "manual_analysis",
            "source_end": source_end,
            "source_start": 0,
        }
    )


def effective_metadata_hash(target_dir: Path) -> str:
    hasher = hashlib.sha256()
    hasher.update(effective_metadata_text(target_dir).encode("utf-8"))
    return hasher.hexdigest()


@contextmanager
def effective_metadata_file(target_dir: Path, *, include_decision_journal: bool = True,
                            layout_id: str | None = None) -> Iterator[Path | None]:
    text = effective_metadata_text(target_dir, include_decision_journal=include_decision_journal)
    if layout_id is not None:
        if not isinstance(layout_id, str) or not layout_id:
            raise ValueError("Layout selection requires a canonical layout identity")
        payload = json.loads(text) if text else {}
        if not any(x.get("layout_id") == layout_id for x in payload.get("memory_layouts", [])):
            raise ValueError("Selected memory layout is not defined by current canonical facts")
        payload["selected_memory_layout_id"] = layout_id
        text = json.dumps(payload, sort_keys=True, indent=2) + "\n"
    if not text:
        yield None
        return
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False) as temp_file:
            temp_file.write(text)
            temp_path = Path(temp_file.name)
        yield temp_path
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
