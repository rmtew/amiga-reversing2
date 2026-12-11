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
