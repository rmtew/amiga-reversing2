"""Versioned primary source/routine key schema, not a derived query index.

Family identifiers are append-only. Literal unknown keys keep a separate UTF-8
namespace; coordinate families use their real uint32 source coordinate. The
existing index owns traversal, authentication, deltas and atomic publication.
"""
import re
import hashlib
from pathlib import Path

_SOURCE=Path(__file__)
_SOURCE_SHA=hashlib.sha256(_SOURCE.read_bytes()).hexdigest()


def require_current():
    from .definition_resources import read
    read(_SOURCE,sha256=_SOURCE_SHA,category='tool-source')

PROFILE='source-routes-v2'
CONTROL_IDENTITIES='control-logical-metadata-v1'
FAMILY_DOMAIN='source-families-v2'
INTERVAL_DOMAIN='source-intervals-v2'
# Wire identifiers: never reorder or derive from the admitted project.
FAMILIES=(
 'definitions','definitions/facts','definitions/label_requests','definitions/labels',
 'definitions/relative_dispatches','definitions/spans','legacy_audit','policy',
 'record_projection_inputs','source_record_views','source_routine_inputs',
 'source_expression_ownership','source_policy_inputs','review_notes','predicate_reviews/',
 *(f'policy/{k}' for k in ('absolute_code_labels','absolute_storage_slots','abstract_regions','bootblock',
 'custom_structs','data_block_layouts','entry_comments','entry_register_seeds','execution_views',
 'function_summaries','library','manual_data_references','manual_representations',
 'manual_runtime_address_refs','resident','rsset_layout_regions','rsset_use_site_bindings',
 'seeded_code_entrypoints','seeded_code_labels','seeded_entities','suppressed_seeded_items',
 'target_equates','target_type')),
 'source_dependencies','source_dependency_rows','source_globals','source_globals/declarations',
 'source_globals/expressions','source_globals/labels','source_globals/runtime_aliases',
 'source_globals/schema','source_presentation','source_scope_epoch','source_selections',
 'source_routine_boundaries/','source_type_inputs/')
_EXACT={key:n for n,key in enumerate(FAMILIES,1) if not key.endswith('/')}
_PREFIX=tuple((n,key) for n,key in enumerate(FAMILIES,1) if key.endswith('/'))


def route(domain,key,literal):
    require_current()
    if not isinstance(key,str):raise ValueError('source routing key must be text')
    if domain==INTERVAL_DOMAIN:
        match=re.fullmatch(r'([0-9]{2}):([0-9a-f]{8})',key)
        if match is None:raise ValueError('invalid routine interval key')
        depth,value=int(match[1]),int(match[2],16)
        if depth>32 or value>=1<<depth:raise ValueError('invalid routine interval coordinate')
        return bytes(int(n,16) for n in f'{depth:02x}{value:08x}')
    if domain!=FAMILY_DOMAIN:raise ValueError('unknown source routing domain')
    if key in _EXACT:return bytes(((_EXACT[key]>>4),_EXACT[key]&15,0))
    for ordinal,prefix in _PREFIX:
        if key.startswith(prefix):
            tail=key[len(prefix):]
            head=bytes((ordinal>>4,ordinal&15))
            if prefix=='source_routine_boundaries/' and re.fullmatch('[0-9a-f]{8}',tail):
                return head+b'\x01'+bytes(int(n,16) for n in tail)
            return head+b'\x02'+literal(tail)
    return b'\x00\x00'+literal(key)


def minimum(domain,prefix):
    if domain==INTERVAL_DOMAIN:return 10
    if len(prefix)<2:return 2
    if prefix[:2]==b'\x00\x00':return 5
    if len(prefix)<3:return 3
    return 11 if prefix[2]==1 else 3


def encode_header(group, *, logical_metadata_sha256=None):
    """Only schema-owned unsigned fields change wire type; all else is literal."""
    require_current()
    from .definition_group_index import encode_header as old
    import copy
    value=copy.deepcopy(old(group))
    # Point-policy v1 already has its exact root-size wire field.
    paths=[('object','size'),('order','size'),('extent_detail','binding','input','size')]
    if group.get('point_schema') is None:paths.append(('chunks','index','size'))
    for path in paths:
        at=value
        for part in path[:-1]:
            at=at.get(part) if isinstance(at,dict) else None
        if isinstance(at,dict) and path[-1] in at:
            number=at[path[-1]]
            if type(number) is not int or not 0<=number<1<<64:raise ValueError('source header size outside uint64')
            at[path[-1]]=number.to_bytes(8,'big').hex()
    record={'schema':'source-group-header-v2','fields':value}
    if logical_metadata_sha256 is not None:
        from .definition_type_scopes import _control_dependency
        if (not _control_dependency('/'.join(group['path'])) or not isinstance(logical_metadata_sha256,str) or
                re.fullmatch('[0-9a-f]{64}',logical_metadata_sha256) is None):
            raise ValueError('invalid logical control metadata identity')
        record.update(schema='source-group-header-v3' if group['path']==['source_globals','labels'] else 'source-group-header-v4',
                      logical_metadata_sha256=logical_metadata_sha256)
    return record


def decode_header(record):
    require_current()
    from .definition_group_index import decode_header as old
    import copy
    if not isinstance(record,dict) or not isinstance(record.get('fields'),dict):
        raise ValueError('unsupported source group header')
    if record.get('schema') in ('source-group-header-v3','source-group-header-v4'):
        from .definition_type_scopes import _control_dependency
        path=record['fields'].get('path')
        if (set(record)!={'schema','fields','logical_metadata_sha256'} or
                not isinstance(path,list) or not all(isinstance(part,str) for part in path) or
                (path!=['source_globals','labels'] if record['schema']=='source-group-header-v3' else
                 not _control_dependency('/'.join(path)) or path==['source_globals','labels']) or
                not isinstance(record['logical_metadata_sha256'],str) or
                re.fullmatch('[0-9a-f]{64}',record['logical_metadata_sha256']) is None):
            raise ValueError('invalid logical control metadata identity')
    elif record.get('schema')!='source-group-header-v2' or set(record)!={'schema','fields'}:
        raise ValueError('unsupported source group header')
    value=copy.deepcopy(record['fields'])
    paths=[('object','size'),('order','size'),('extent_detail','binding','input','size')]
    if value.get('point_schema') is None:paths.append(('chunks','index','size'))
    for path in paths:
        at=value
        for part in path[:-1]:at=at.get(part) if isinstance(at,dict) else None
        if isinstance(at,dict) and path[-1] in at:
            wire=at[path[-1]]
            if not isinstance(wire,str) or re.fullmatch('[0-9a-f]{16}',wire) is None:raise ValueError('invalid source header size')
            at[path[-1]]=int(wire,16)
    return old(value)
