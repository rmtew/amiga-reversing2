"""Disposable interval projection of accepted routine extent descriptors.

The current definitions remain authoritative. Canonical dyadic cells let an
arbitrary source coordinate find every covering extent (including overlaps)
without opening unrelated owner metadata. The existing immutable key index
stores cells; ordinary publication updates only changed boundary contributions.
Old revisions without this projection retain the explicit scanning reader.
"""
import hashlib
from pathlib import Path

from .definition_project_index import OwnerIndex
from .definition_group_index import MetadataMap

FIELD = 'routine_attribution_index'
SCHEMA = 'accepted-routine-interval-index-v1'
PREFIX = 'source_routine_boundaries/'
_SOURCE = Path(__file__)
_SOURCE_SHA = hashlib.sha256(_SOURCE.read_bytes()).hexdigest()


def require_current():
    from .definition_resources import read
    read(_SOURCE, sha256=_SOURCE_SHA, category='tool-source')


def cells(start, end):
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= 1 << 32:
        raise ValueError('invalid routine extent coordinates')
    while start < end:
        power = min((start & -start).bit_length()-1 if start else 32,
                    (end-start).bit_length()-1)
        yield f'{32-power:02}:{start >> power:08x}'
        start += 1 << power


def entry(name, group):
    if not name.startswith(PREFIX) or not group or group.get('closed') is not True:
        return None
    start, end = group.get('start'), group.get('end')
    tuple(cells(start, end))  # Validate even an unqueried accepted extent.
    return {'name': name, 'start': start, 'end': end}


def detail(record):
    # Query-visible extent contract only; no solver input/proof graph is hot.
    return {k:record[k] for k in ('start','end','closed','binding','schema','semantic_closed') if k in record}


def prepare(root, groups, previous=None, *, domain=None):
    require_current()
    if previous is None:
        old = {}
        index = OwnerIndex.create(root, {},domain=domain)
        changed = groups.keys()
    else:
        if previous.get('schema') != SCHEMA:
            raise ValueError('unsupported routine attribution index')
        old = MetadataMap(root, previous['groups'], groups=True)
        index = OwnerIndex(root, previous['index'])
        changed = old.changed_keys(groups)
    buckets = {}
    for name in changed:
        if not name.startswith(PREFIX):
            continue
        a, b = entry(name, old.get(name)), entry(name, groups.get(name))
        if a == b:
            continue
        for row, adding in ((a, False), (b, True)):
            if row is None:
                continue
            for key in cells(row['start'], row['end']):
                if key not in buckets:
                    buckets[key] = {v['name']:v for v in index.get(key, [])}
                bucket = buckets[key]
                if adding:
                    bucket[name] = row
                else:
                    if bucket.pop(name, None) != row:
                        raise ValueError('missing old routine extent contribution')
    for key, bucket in sorted(buckets.items()):
        if bucket:
            index = index.with_value(key, [bucket[n] for n in sorted(bucket)])
        elif key in index:
            index = index.without_value(key)
    return {'schema': SCHEMA, 'groups': groups.descriptor, 'index': index.descriptor}


def require_binding(manifest):
    require_current()
    projection = manifest.get(FIELD)
    # Inline migration inputs have no authoritative derived index. Never
    # consume a projection copied by a current-to-legacy compatibility fixture.
    from .definition_components import LEGACY_SCHEMA
    if manifest.get('schema') == LEGACY_SCHEMA:
        if manifest.get('source_routing') is not None:raise ValueError('source routing profile requires indexed primary roots')
        return None
    if projection is not None and (set(projection) != {'schema','groups','index'} or
            projection['schema'] != SCHEMA or
            not isinstance(manifest['groups'], MetadataMap) or
            projection['groups'] != manifest['groups'].descriptor):
        raise ValueError('stale routine attribution index binding')
    if projection is not None and projection['index'].get('domain') not in (None,'source-intervals-v2'):
        raise ValueError('routine attribution index domain differs')
    if manifest.get('source_routing') is not None:
        from .definition_source_routing import PROFILE,FAMILY_DOMAIN,INTERVAL_DOMAIN,require_current as require_source_routing
        require_source_routing()
        if (manifest['source_routing']!=PROFILE or projection is None or
                manifest['groups'].index.domain!=FAMILY_DOMAIN or
                projection['index'].get('domain')!=INTERVAL_DOMAIN):
            raise ValueError('source routing profile differs from primary roots')
    return projection


def containing(owner, section, offset):
    if hasattr(owner,'logical_claim'):return append_containing(owner,section,offset)
    projection = require_binding(owner.manifest)
    if projection is None:
        return None  # Legacy read only: do not invent a closed extent.
    if section != 0 or type(offset) is not int or not 0 <= offset < 1 << 32:
        return set()
    index = OwnerIndex(owner.store.root, projection['index'])
    candidates = set()
    for depth in range(33):
        key = f'{depth:02}:{offset >> (32-depth):08x}'
        for row in index.get(key, []):
            actual = entry(row['name'], owner.manifest['groups'].get(row['name']))
            if actual != row or key not in cells(row['start'], row['end']):
                raise ValueError('routine interval differs from accepted owner extent')
            if not row['start'] <= offset < row['end']:
                raise ValueError('routine interval does not cover source coordinate')
            candidates.add(row['start'])
    return candidates


def verify(owner):
    """Explicit full snapshot proof; never part of a scoped query/save."""
    projection = require_binding(owner.manifest)
    if projection is None:
        return
    expected = {}
    for name, group in owner.manifest['groups'].items():
        row = entry(name, group)
        if name.startswith(PREFIX):
            record = owner._chunk(name, group['object'])
            if (any(group.get(k) != record.get(k) for k in ('start','end','closed')) or
                    'extent_detail' in group and group['extent_detail'] != detail(record)):
                raise ValueError('routine extent summary differs from accepted definition')
        if row is not None:
            for key in cells(row['start'], row['end']):
                expected.setdefault(key, []).append(row)
    expected = {k: sorted(v, key=lambda r:r['name']) for k,v in expected.items()}
    if dict(OwnerIndex(owner.store.root, projection['index'])) != expected:
        raise ValueError('routine interval inventory differs from accepted extents')


# Append uses the same dyadic extent projection, contributed by the native
# boundary record (or its owning generation) into the one committed tree. No
# independently writable interval authority or cold proof is needed to attribute
# a coordinate. Old layouts without the explicit marker keep unknown ownership.
APPEND_SCHEMA='accepted-routine-extent-routes-v1'

def append_prefix(owner):return owner+'\x1froutine_extents\x1f'

def append_contribution(owner,name,value):
    require_current()
    if value is None:return {}
    from .definition_generation_proof import PREFIX as GENERATIONS,is_pointer
    if name.startswith(PREFIX):
        if is_pointer(value):return {}
        members={name:value};binding=None
    elif name.startswith(GENERATIONS):
        members=value.get('members',{});binding=value.get('binding')
    else:return {}
    result={}
    for member,record in members.items():
        if not member.startswith(PREFIX) or record.get('closed') is not True:continue
        from .definition_type_scopes import ROUTINE_SCHEMA,CONTROL_SCHEMA
        if record.get('schema') not in (ROUTINE_SCHEMA,CONTROL_SCHEMA):continue
        summary=detail(record)
        if binding is not None:
            required={'input','backend_sha256','context'}
            declared=summary.get('binding')
            if isinstance(declared,dict) and set(declared)=={'generation_binding'}:
                fields=set(declared['generation_binding'])
                if not required<=fields or not fields<=binding.keys():continue
            elif (not isinstance(declared,dict) or not required<=declared.keys() or
                  any(binding.get(k)!=v for k,v in declared.items())):
                # A fault/stale-proof writer may retain invalid evidence, but
                # cannot refresh that evidence into a positive extent claim.
                continue
            summary['binding']={k:binding[k] for k in required}
        else:
            declared=summary.get('binding',{})
            if not {'input','backend_sha256','context'}<=declared.keys():continue
            if 'member' in declared and declared['member']!=owner:continue
            summary['binding']={k:declared[k] for k in ('input','backend_sha256','context')}
        start,end=summary['start'],summary['end']
        if member!=PREFIX+f'{start:08x}':raise ValueError('routine producer key differs from extent')
        for coordinate in cells(start,end):
            result[append_prefix(owner)+coordinate+'\x1f'+f'{start:08x}']={'name':member,**summary}
    return result


def append_changes(current,name,before,after):
    a=append_contribution(current.owner,name,before);b=append_contribution(current.owner,name,after)
    return {key:b.get(key) for key in a.keys()|b.keys() if a.get(key)!=b.get(key)}


def append_containing(owner,section,offset):
    require_current()
    if owner.store.get(owner.tree,owner.owner+'\x1froutine_extent_schema')!=APPEND_SCHEMA:
        raise ValueError('missing or unsupported accepted routine extent contribution')
    if section!=0 or type(offset) is not int or not 0<=offset<1<<32:return set()
    base=append_prefix(owner.owner)
    prefixes=[base+f'{depth:02}:{offset >> (32-depth):08x}'+'\x1f' for depth in range(33)]
    selection=owner.store.select_ranges(owner.tree,prefixes)
    result=set();binding={k:owner.manifest['header'][k] for k in ('input','backend_sha256','context')}
    for prefix in prefixes:
        for key,row in selection.items(owner.store,owner.tree,prefix):
            value=owner.store.value(key,row)
            if (value.get('binding')!=binding or value.get('closed') is not True or
                value.get('name')!=PREFIX+f"{value['start']:08x}" or
                key!=prefix+f"{value['start']:08x}" or
                not value['start']<=offset<value['end'] or
                prefix[len(base):-1] not in cells(value['start'],value['end'])):
                raise ValueError('routine interval differs from accepted owner extent')
            owner._loaded['routine_extent',value['start']]=value
            result.add(value['start'])
    return result


def require_append_contributions(current,changes):
    """No caller may publish an interval without its complete native owner."""
    from .definition_append_current import rk,SEP
    from .definition_generation_proof import PREFIX as GENERATIONS
    before={};after={};affected=set()
    for key,value in changes.items():
        parts=key.split(SEP,3)
        if (len(parts)!=4 or parts[:2]!=[current.owner,'r'] or parts[3]!='$' or
            not parts[2].startswith((PREFIX,GENERATIONS))):continue
        old=current.access.get(current.tree,key)
        a=append_contribution(current.owner,parts[2],None if old is None else old['body'])
        b=append_contribution(current.owner,parts[2],None if value is None else value['body'])
        before.update(a);after.update(b);affected.update(a.keys()|b.keys())
    routes={key for key in changes if key.startswith(append_prefix(current.owner))}
    for key in affected|routes:
        if before.get(key)==after.get(key) and key not in routes:continue
        actual=changes[key] if key in changes else current.access.get(current.tree,key)
        if actual!=after.get(key):raise ValueError('incomplete owned routine extent contribution')
