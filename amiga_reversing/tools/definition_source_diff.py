"""Revision-pinned deltas of accepted source decisions, without rendering.

Only changed immutable cells are opened. Routine attribution requires an
admitted boundary; labels or lack of inbound references do not establish one.
This is a decision diff, not a claim of runtime behavior or full diagnostics.
"""

from collections import Counter
import json

from amiga_reversing.tools import definition_checkpoint as dc


def _changed_keys(before, after):
    if hasattr(before, 'changed_keys'):
        return before.changed_keys(after)
    if hasattr(after, 'changed_keys'):
        return after.changed_keys(before)
    return sorted(key for key in before.keys() | after.keys()
                  if before.get(key) != after.get(key) or
                  (key in before) != (key in after))


def _changed_rows(before, after, name, *, source_cells=None, frontier=None):
    from . import definition_owned_program as primary
    if name in ('source_globals/expressions','source_selections') and (primary.present(before) or primary.present(after)):
        if not (primary.present(before) and primary.present(after)):
            # Explicit encoding transition is a cold compatibility comparison.
            return [owner.value(name) for owner in (before,after)]
        groups=[owner.manifest['groups'][primary.GROUP] for owner in (before,after)]
        if source_cells is not None:
            return [[e for cell in side for e in cell[5]] if name=='source_globals/expressions'
                    else [primary.unit(cell) for cell in side] for side in source_cells]
        keys=_changed_keys(*(g['chunks'] for g in groups))
        result=[]
        for owner,group in zip((before,after),groups):
            rows=[]
            for key in keys:
                descriptor=group['chunks'].get(key)
                if descriptor is None:continue
                cell=primary.read(owner,descriptor)
                rows.extend(cell[5]) if name=='source_globals/expressions' else rows.append(primary.unit(cell))
            result.append(rows)
        return result
    groups = [owner.manifest['groups'].get(name) for owner in (before, after)]
    if frontier is not None and not frontier.keys(name):return [], []
    if groups[0] == groups[1]:
        return [], []
    chunk_keys = (frontier.keys(name) if frontier is not None else
        _changed_keys(*(group.get('chunks', {}) if group else {} for group in groups)))
    result = []
    for side, owner in enumerate((before, after)):
        group = groups[side]
        if group is None:
            result.append([])
        elif group['kind'] == 'value':
            result.append(owner._chunk(name, group['object']))
        else:
            rows = []
            chunks = group['chunks']
            for key in chunk_keys:
                descriptor = chunks.get(key)
                if descriptor is None:
                    continue
                if descriptor.get('alias_of'):
                    continue
                values = owner._chunk(name, descriptor)
                rows.extend([row for _, row in values] if group['kind'] == 'paged-list' else values)
            result.append(rows)
    return result


def _keyed(rows, key):
    result = {}
    for row in rows:
        identity = key(row)
        if identity in result:
            raise ValueError('ambiguous accepted source decision in diff')
        result[identity] = dict(row)
    return result


def _routine_detail(owner,start):
    name=f'source_routine_boundaries/{start:08x}'
    group=owner.manifest['groups'].get(name)
    if not group:return None
    if hasattr(owner,'logical_claim'):
        record=owner._loaded.get(('routine_extent',start))
        if record is None:return None
    else:
        if group.get('closed') is not True:return None
        record=group.get('extent_detail')
    # Current writers publish this exact compact projection with the proof.
    # Legacy descriptors remain readable; do not reinterpret or silently
    # migrate them on a query. Full snapshot verification checks projection
    # against its defining record.
    if record is None:
        record=owner._borrow_value(name)
    binding={key:owner.manifest['header'][key] for key in ('input','backend_sha256','context')}
    if (record.get('binding')!=binding or record.get('start')!=start or
            (not hasattr(owner,'logical_claim') and record.get('end')!=group.get('end')) or record.get('closed') is not True):
        raise ValueError('routine extent descriptor differs from its accepted definition')
    family='source_globals/labels';labels=owner.manifest['groups'].get(family);rows=[]
    if labels:
        if labels['kind']=='value':rows=owner._chunk(family,labels['object'])
        elif labels['kind']=='paged-list':
            from amiga_reversing.tools.definition_components import PAGE
            size=labels.get('page_size',PAGE)
            page=labels['chunks'].get(f'{0:08x}:{start//size:08x}')
            if page:rows=[row for _,row in owner._chunk(family,page)]
        else:raise ValueError('unsupported accepted label representation')
    # Labels decorate a proved extent. They never establish the extent, and
    # before/after aliases stay separate across an authored rename.
    names=sorted({name for row in rows if row.get('source_section_index',0)==0
        and row.get('source_offset',0)==start
        for name in (row.get('name'),row.get('storage_name') if row.get('has_storage_label') else None) if name})
    return {'source_end':record['end'],'names':names,'evidence_schema':record['schema'],
            'semantic_edit_closed':record.get('semantic_closed')}


def compare(before, after, *, base_revision=None, revision=None):
    if before.manifest['header'] != after.manifest['header']:
        raise ValueError('source diff requires identical authenticated input, owner, context and backend')
    source_cells=None;frontier=None
    if hasattr(before,'logical_claim') and hasattr(after,'logical_claim'):
        from .definition_binding_program import AcceptedSourceDelta
        frontier=AcceptedSourceDelta(before,after);source_cells=frontier.cells
    offsets = set()
    operand_key = lambda r: (r.get('source_section_index', 0), r.get('source_offset', 0), r.get('operand_index', 0))
    rows = _changed_rows(before, after, 'source_globals/expressions',source_cells=source_cells)
    old, new = [_keyed([r for r in values if r['kind'] == 1], operand_key) for values in rows]
    operands = []
    references = {'added': [], 'removed': []}
    for key in sorted(old.keys() | new.keys()):
        a, b = old.get(key), new.get(key)
        if a == b:
            continue
        cell = {'section_index': key[0], 'source_offset': key[1], 'operand_index': key[2],
                'before': a.get('expression') if a else None, 'after': b.get('expression') if b else None}
        operands.append(cell)
        offsets.add(key[:2])
        # These are accepted symbolic operand expressions, not invented
        # pointees. Their physical address is unknown unless supplied below.
        for kind, row in (('removed', a), ('added', b)):
            if row is not None:
                references[kind].append({'section_index': key[0], 'source_offset': key[1],
                    'operand_index': key[2], 'symbol': row['expression'], 'physical_target': None})
    # Preserve other planned expressions and source globals as explicit
    # decision deltas too; the symbolic operand subset is not the entire file.
    def delta(values):
        a,b=[Counter(dc.canonical(dict(row)) for row in side) for side in values]
        result={'removed':[json.loads(row) for row in sorted(a-b) for _ in range((a-b)[row])],
                'added':[json.loads(row) for row in sorted(b-a) for _ in range((b-a)[row])]}
        for rows in result.values():
            offsets.update((row.get('source_section_index',0),row['source_offset']) for row in rows if 'source_offset' in row)
        return result
    expression_decisions=delta(rows)
    globals_changed={}
    for family in ('declarations','labels','runtime_aliases'):
        name='source_globals/'+family
        values=_changed_rows(before,after,name,frontier=frontier)
        changed=delta(values)
        if any(changed.values()):globals_changed[family]=changed
    source_key = lambda r: (r.get('section_index', 0), r['source_offset'])
    old_units, new_units = [_keyed(values, source_key) for values in _changed_rows(before, after, 'source_selections',source_cells=source_cells)]
    changed_units = []
    for key in sorted(old_units.keys() | new_units.keys()):
        a, b = old_units.get(key), new_units.get(key)
        if a != b:
            offsets.add(key)
            changed_units.append({'section_index': key[0], 'source_offset': key[1],
                                  'before': a, 'after': b})
    comment_key = lambda r: (r.get('hunk') or 0, r['addr'])
    a, b = [_keyed(values, comment_key) for values in _changed_rows(before, after, 'policy/entry_comments',frontier=frontier)]
    comments = []
    for key in sorted(a.keys() | b.keys()):
        if a.get(key) != b.get(key):
            offsets.add(key)
            comments.append({'section_index': key[0], 'source_offset': key[1],
                             'before': a.get(key, {}).get('comment'), 'after': b.get(key, {}).get('comment')})
    routines, unassigned = set(), []
    for section, offset in sorted(offsets):
        candidates = set()
        if section == 0:
            for owner in (before, after):
                from .definition_routine_index import containing
                indexed = containing(owner, section, offset)
                if indexed is not None:
                    candidates.update(indexed)
                    continue
                for name, group in owner.manifest['groups'].items():
                    if (not name.startswith('source_routine_boundaries/') or
                            not group.get('start', -1) <= offset < group.get('end', -1)):
                        continue
                    # Admission stores this exact boundary summary in the
                    # sealed manifest. Do not reopen its whole dependency
                    # proof just to attribute a source coordinate. Full
                    # snapshot verification still checks object/index parity.
                    if group.get('closed') is True:
                        candidates.add(group['start'])
        if len(candidates) == 1:
            routines.update(candidates)
        else:
            unassigned.append({'section_index': section, 'source_offset': offset,
                               'reason': 'no unique admitted routine boundary'})
    profiles=[owner.manifest.get('source_routing') for owner in (before,after)]
    label_formats=[(owner.manifest['groups'].dependency_identity('source_globals/labels') is not None)
        if hasattr(owner.manifest['groups'],'dependency_identity') else False for owner in (before,after)]
    layouts=[getattr(owner.manifest['groups'],'descriptor',{}).get('format') for owner in (before,after)]
    scope=('accepted_program_root_frontier' if frontier is not None else
           'encoding_compatibility_scan' if profiles[0]!=profiles[1] or label_formats[0]!=label_formats[1] or layouts[0]!=layouts[1] else
           'admitted_source_routes_v2' if profiles[0]=='source-routes-v2' else 'legacy_indexed_comparison')
    return {'comparison_scope':scope,
            **({'bounded_work_qualified':False} if scope!='admitted_source_routes_v2' else {}),
            'base_revision': base_revision or before.revision, 'revision': revision or after.revision,
            'affected_routines': sorted(routines), 'operands': operands, 'references': references,
            'routine_details':[{'section_index':0,'source_offset':start,
                'before':_routine_detail(before,start),'after':_routine_detail(after,start)} for start in sorted(routines)],
            'comments': comments, 'source_decisions': changed_units, 'unassigned': unassigned,
            'source_expression_decisions':expression_decisions,'global_definitions':globals_changed,
            'changed_components': sorted(frontier.families) if frontier is not None else _changed_keys(before.manifest['groups'], after.manifest['groups']),
            'semantic_analysis_runs': 0, 'full_render_runs': 0}
