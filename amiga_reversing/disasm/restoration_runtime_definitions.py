"""Current source/runtime declarations through the shared catalog and reducer.

These are authored scopes, not a record that the machine executed or retained
any bytes. Observation views may resolve pointers but never grant code roots.
"""
from pathlib import Path

from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload,target_action_catalog
from amiga_reversing.disasm.manual_actions import (
    ManualActionKind, _ManualAction, _reduce_action_records, build_target_identity,
)
from amiga_reversing.disasm.assembler_profiles import load_assembler_profile

FAMILIES = {
    'execution_view': ('execution_views', 'execution_view', 'execution_view_id'),
    'runtime_observation_view': ('runtime_observation_views', 'runtime_observation_view', 'execution_view_id'),
    'runtime_data_range': ('runtime_data_ranges', 'runtime_data_range', 'runtime_data_range_id'),
}
COMMANDS = frozenset({'target.memory_region.add','target.memory_region.update'}) | frozenset('target.'+stem+'.'+op for stem,ops in (
    ('execution_view',('add','edit','remove')),
    ('runtime_observation_view',('add','remove')),
    ('runtime_data_range',('add','remove'))) for op in ops)
VIEW_KEYS = {'execution_view_id','source_start','source_end','base_addr','name','comment',
             'owner_action_id','seed_origin','review_status','citation',
             'runtime_view_provenance','runtime_view_use'}
RANGE_KEYS = {'runtime_data_range_id','runtime_address','size','element_count','element_stride',
              'struct_name','name','observation_provenance','comment','owner_action_id','authored_references'}


def control_views(policy):
    """Reachability depends on mappings/use, not display text or assertion IDs."""
    return sorted({(row['source_start'],row['source_end'],row['base_addr'],
                    row.get('runtime_view_provenance') or 'configured')
                   for row in policy.get('execution_views',[])
                   if row.get('runtime_view_use') != 'pointer_target'})


def reduce(directory, policy, command, parameters, *, source, identity, size):
    if command.startswith('target.memory_region.'):
        return _region(policy,command,parameters)
    stem, operation = command.split('.')[1:]
    family, payload_name, id_key = FAMILIES[stem]
    args = dict(parameters)
    catalog = next(row for row in target_action_catalog() if row['action_id']==command)
    if set(args)-set(catalog['parameter_schema']['properties']):
        raise ValueError('runtime declaration contains unsupported parameters; evidence use is selected by its command')
    if id_key in args and (not isinstance(args[id_key],str) or not args[id_key].strip()):
        raise ValueError('runtime declaration requires a nonempty string identity')
    rows = [dict(row) for row in policy.get(family, [])]
    allowed = RANGE_KEYS if stem == 'runtime_data_range' else VIEW_KEYS
    if any(set(row)-allowed for row in rows):
        raise ValueError('wider runtime definition reconciliation required: unknown declaration columns')
    requested = args.get(id_key)
    def same(row):
        if requested is not None:
            return row.get(id_key) == requested
        if stem == 'runtime_data_range':
            return row['runtime_address'] == args.get('runtime_address')
        return all(row[key] == args.get(key) for key in ('source_start','source_end','base_addr'))
    matches = [i for i,row in enumerate(rows) if same(row)]
    if len(matches)>1:
        raise ValueError('ambiguous current runtime declaration identity')
    prior = rows[matches[0]] if matches else None
    if operation == 'add' and prior is not None:
        raise ValueError('current runtime declaration exists; choose an explicit edit or remove')
    if operation != 'add' and prior is None:
        raise ValueError('current runtime declaration does not exist')
    if prior:
        if operation == 'remove':
            keys = ('runtime_address',) if stem == 'runtime_data_range' else ('source_start','source_end','base_addr')
            for key in keys:
                if key in args and args[key] != prior[key]:
                    raise ValueError('runtime declaration identity and supplied coordinates disagree')
                args[key] = prior[key]
        elif 'comment' not in args and prior.get('comment'):
            args['comment'] = prior['comment']
    kind, payload = target_catalog_manual_payload(command,args)
    binding = build_target_identity(source)
    projection = _reduce_action_records(Path(directory), pinned_target_identity=binding,
        current_target_identity=binding, binary_source=source, stronger_metadata=None,
        assembler_profile=load_assembler_profile('vasm'),
        actions=[_ManualAction(identity,1,'current-definition',ManualActionKind(kind),payload)],review_items=[])
    if projection.review_items:
        raise ValueError('current runtime declaration requires conflict resolution')
    if operation == 'remove':
        rows.pop(matches[0])
    else:
        projected = getattr(projection,family)
        if len(projected)!=1:
            raise ValueError('runtime declaration did not resolve to one current definition')
        row = dict(projected[0])
        if stem == 'execution_view':
            from amiga_reversing.disasm.effective_metadata import _manual_execution_view_to_metadata
            from dataclasses import asdict
            row = {**{k:v for k,v in asdict(_manual_execution_view_to_metadata({**row, '_current_definition_intent':True})).items() if v is not None},id_key:row[id_key]}
            if prior:
                row.update({key:prior[key] for key in ('runtime_view_provenance','runtime_view_use') if key in prior})
        if matches: rows[matches[0]] = row
        else: rows.append(row)
    candidate = {**policy, family:rows}
    from .authored_subjects import transition
    candidate=transition(policy,candidate,command,parameters)
    check_scope(candidate,size)
    return {family:candidate[family]},payload


def check_scope(policy,size):
    views = []
    for family in ('execution_views','runtime_observation_views'):
        ids = set()
        for row in policy.get(family,[]):
            if set(row)-VIEW_KEYS:
                raise ValueError('unknown runtime view definition columns')
            start,end,base = (row[k] for k in ('source_start','source_end','base_addr'))
            if (any(type(v) is not int for v in (start,end,base)) or
                    not 0 <= start < end <= size or not 0 <= base <= 0xffffffff-(end-start-1)):
                raise ValueError('runtime view outside authenticated source or address extent')
            if row.get('execution_view_id'):
                if row['execution_view_id'] in ids: raise ValueError('ambiguous current runtime declaration identity')
                ids.add(row['execution_view_id'])
            for other in views:
                # Equal physical mappings may have different declared evidence
                # uses. A conflicting alias must not be silently selected.
                lo,hi = max(base,other['base_addr']),min(base+end-start,other['base_addr']+other['source_end']-other['source_start'])
                if lo < hi and start-base != other['source_start']-other['base_addr']:
                    raise ValueError('ambiguous overlapping runtime view mapping')
            views.append(row)
    records = {r['name']:r for r in policy.get('custom_structs',[])}
    ranges=[]
    ids=set()
    for row in policy.get('runtime_data_ranges',[]):
        if set(row)-RANGE_KEYS:
            raise ValueError('unknown runtime range definition columns')
        from amiga_reversing.disasm.manual_action_catalog import _runtime_data_range_payload
        _runtime_data_range_payload(row)
        address,width = row['runtime_address'],row['size']
        record=records.get(row['struct_name'])
        if (record is None or record['size'] != row['element_stride'] or row['element_count'] > 65535 or
                len(row['runtime_data_range_id']) > 95 or len(row['name']) > 63 or len(row['observation_provenance']) > 255 or
                address > 0xffffffff-(width-1)):
            raise ValueError('typed runtime range requires a bounded existing record and exact stride')
        if row['runtime_data_range_id'] in ids or any(address < other['runtime_address']+other['size'] and other['runtime_address'] < address+width for other in ranges):
            raise ValueError('ambiguous overlapping typed runtime ranges')
        ids.add(row['runtime_data_range_id']);ranges.append(row)


def _region(policy,command,parameters):
    """Current declarations, not inferred RAM contents or a relocation permit."""
    from amiga_reversing.disasm.memory_regions import validate_region
    _,payload=target_catalog_manual_payload(command,parameters)
    row=validate_region(payload['memory_region'])
    rows=[validate_region(dict(r)) for r in policy.get('memory_regions',[])]
    matches=[i for i,r in enumerate(rows) if r['region_id']==row['region_id']]
    if len(matches)>1:raise ValueError('ambiguous current memory region identity')
    if command.endswith('.add'):
        if matches:raise ValueError('memory region exists; choose explicit update')
        if len(rows)>=32:raise ValueError('memory region native capacity exceeded')
        rows.append(row)
    else:
        if not matches:raise ValueError('memory region update requires existing identity')
        rows[matches[0]]=row
    return {'memory_regions':rows},payload
