"""Current owner metadata on the existing immutable key index.

Only selected metadata paths are opened by browse/save. Explicit canonical
source admission uses versioned inline group records and typed coordinate roots;
old roots keep their original reader/writer until explicit re-admission. Complete iteration is
explicit (export, full validation, wider analysis). No prior revision, source
text, payload or derived analysis is part of this representation.
"""

import copy
import hashlib
from pathlib import Path
from collections.abc import Mapping

FORMAT = "definition-owner-groups-v1"
CHUNKS = "definition-owner-chunks-v1"
_SOURCE_PATH = Path(__file__)
_SOURCE_SHA = hashlib.sha256(_SOURCE_PATH.read_bytes()).hexdigest()


def require_current():
    from .definition_resources import read

    read(_SOURCE_PATH, sha256=_SOURCE_SHA, category="tool-source")


class MetadataMap(Mapping):
    def __init__(self, root, descriptor, *, groups=False):
        from .definition_project_index import OwnerIndex

        self.root, self.groups = root, groups
        self.index = OwnerIndex(root, descriptor)

    @property
    def descriptor(self):
        return self.index.descriptor

    def __getitem__(self, key):
        value = self.index[key]
        if not self.groups:
            from .definition_primary_references import Identity
            if isinstance(self.index.descriptor['sha256'],Identity) and isinstance(value,dict) and 'sha256' in value and not isinstance(value['sha256'],Identity):
                raise ValueError('primary chunk lacks owned reference')
            return value
        return self._group_value(key,value)

    def _group_value(self,key,value):
        """Decode one primary header, equally for saved and proposed records."""
        from .definition_components import _read
        from .definition_primary_references import Identity
        primary=isinstance(self.index.descriptor['sha256'],Identity)
        if primary:
            ref=value.get('source_group',value)
            if 'sha256' in ref and not isinstance(ref['sha256'],Identity):raise ValueError('primary group lacks owned reference')

        if self.index.domain in ('source-groups','source-families-v2'):
            if self.index.domain=='source-families-v2':
                if not isinstance(value,dict) or set(value)!={'source_group'}:raise ValueError('missing source group record')
                from .definition_source_routing import decode_header as decode
                group=decode(_read(self.root,value['source_group'],category='owner-metadata'))
            else:
                if not isinstance(value,dict) or set(value)!={'group_record'}:raise ValueError('missing source group record')
                group=decode_header(value['group_record'])
            # This pre-existing public schema key intentionally names the
            # nested dependency row field; preserve that one declared alias.
            expected_path=['source_dependencies','rows'] if key=='source_dependency_rows' else None
            path=group.get('path')
            if not isinstance(path,list) or not all(isinstance(part,str) for part in path):
                raise ValueError('source group record owner/path differs')
            if (path!=expected_path if expected_path is not None else '/'.join(path)!=key):
                raise ValueError('source group record owner/path differs')
        else:group = dict(_read(self.root, value, category="owner-metadata"))
        if primary and group.get('kind')=='value' and not isinstance(group['object']['sha256'],Identity):raise ValueError('primary value lacks owned reference')
        if group.get("kind") != "value":
            binding = group["chunks"]
            if (
                not isinstance(binding, dict)
                or set(binding) != {"schema", "index"}
                or binding["schema"] != CHUNKS
            ):
                raise ValueError("invalid current chunk index binding")
            if primary and not isinstance(binding['index']['sha256'],Identity):raise ValueError('primary chunks lack owned index')
            group["chunks"] = MetadataMap(self.root, binding["index"])
        return group

    def __contains__(self, key):
        return key in self.index

    def __iter__(self):
        return iter(self.index)

    def dependency_identity(self, key, *, verify=False):
        """Accepted logical descriptor identity in its primary immutable header.

        Only the owning writer/admission computes it. It binds the same header's
        complete chunk root; no per-session cache or independent proof store.
        Old headers retain the full logical fingerprint fallback. A full snapshot
        audit can check the admitted relationship, without burdening local edits.
        """
        from .definition_type_scopes import _control_dependency
        if not self.groups or self.index.domain!='source-families-v2' or not _control_dependency(key):return None
        from .definition_components import _read
        from .definition_source_routing import decode_header
        value=self.index[key]
        if not isinstance(value,dict) or set(value)!={'source_group'}:raise ValueError('missing source group record')
        record=_read(self.root,value['source_group'],category='owner-metadata')
        decoded=decode_header(record)
        if decoded.get('path')!=key.split('/'):raise ValueError('source group record owner/path differs')
        identity=record.get('logical_metadata_sha256')
        if verify and identity is not None:
            if logical_identity(self[key])!=identity:
                kind='label' if key=='source_globals/labels' else 'control'
                raise ValueError('logical '+kind+' metadata identity differs')
        return identity

    def prefix_items(self, prefix):
        """Authenticated literal-key prefix, including an exact empty result."""
        if self.groups or self.index.domain is not None or self.index.legacy is not None:
            raise ValueError('literal prefix requires admitted primary chunk index')
        bits=''.join('1'+format(byte,'08b') for byte in prefix.encode('utf-8'))
        full=len(bits)//4;tail=bits[full*4:]
        head=bytes(int(bits[n:n+4],2) for n in range(0,full*4,4))
        wanted=([head+bytes(((int(tail,2)<<(4-len(tail)))+n,)) for n in range(1<<(4-len(tail)))] if tail else [head])
        for key,value in self.index._iter_items(prefixes=wanted):
            if key.startswith(prefix):yield key,value

    def selected_names(self, predicate):
        """Complete selected family inventory, including unknown literal keys.

        Family routing is primary authority. The fallback bucket must always be
        visited: a newly authored unrecognized name can be a negative dependency.
        Historical encodings retain their explicit complete inventory fallback.
        """
        if self.groups and self.index.domain=='source-families-v2':
            from .definition_source_routing import FAMILIES,require_current
            require_current()
            prefixes=[b'\x00\x00']+[bytes((n>>4,n&15)) for n,name in enumerate(FAMILIES,1) if predicate(name)]
            names=self.index._iter_routes(prefixes=prefixes)
        else:names=iter(self)
        return sorted(name for name in names if predicate(name))

    def changed_keys(self, other):
        if isinstance(other, MetadataMap) and self.groups == other.groups:
            return self.index.changed_keys(other.index)
        ours,theirs=set(self),set(other)
        return sorted((ours^theirs) | {key for key in ours & theirs if self[key]!=other[key]})

    def floor(self, key):
        if self.groups:
            raise ValueError("address lookup requires chunk metadata")
        row = self.index.floor(key)
        return row[1] if row is not None else None

    def __len__(self):
        return len(self.index)

    def __eq__(self, other):
        if (
            isinstance(other, MetadataMap)
            and self.root == other.root
            and self.groups == other.groups
        ):
            return self.descriptor == other.descriptor
        return isinstance(other, Mapping) and dict(self) == dict(other)

    def __deepcopy__(self, memo):
        return {key: copy.deepcopy(value, memo) for key, value in self.items()}

    @classmethod
    def create(cls, root, values, *, groups=False, domain=None):
        from .definition_project_index import OwnerIndex
        from .definition_components import durable_objects

        if groups and domain is None and any(value.get('format')=='source-symbol-components-v2' for value in values.values()):
            domain='source-groups'
        with durable_objects(root):
            items = {
                key: store_group(root, value, inline=domain in ('source-groups','source-families-v2'),version=2 if domain=='source-families-v2' else 1) if groups else value
                for key, value in values.items()
            }
            index = OwnerIndex.create(root, items,domain=domain)
        return cls(root, index.descriptor, groups=groups)

    def changed(self, values, removed=()):
        from .definition_components import durable_objects

        index = self.index
        with durable_objects(self.root):
            changed = {}
            for key, value in sorted(values.items()):
                if self.groups and self.get(key) == value:
                    continue
                changed[key] = store_group(self.root, value,inline=self.index.domain in ('source-groups','source-families-v2'),version=2 if self.index.domain=='source-families-v2' else 1) if self.groups else value
            index = index.changed(changed, removed)
        return MetadataMap(self.root, index.descriptor, groups=self.groups)

    def proposed(self,values,removed=()):
        """Borrow changed primary records without constructing an owner root."""
        if not self.groups:raise ValueError('proposal requires primary owner groups')
        return ProposedGroups(self,values,removed)


class ProposedGroups(Mapping):
    """Operation-owned changed records over one authenticated immutable parent.

    This has no durable root/descriptor and cannot be serialized as authority.
    Only changed headers normalize through the existing codec. Successive
    proof phases share their closed normalized records, not whole revisions or
    lookup results. The publisher alone installs the final changed-key union.
    """
    __slots__=('base','values','removed','records','root','groups')

    def __init__(self,base,values,removed=(),*,prior=None):
        from .definition_resources import freeze
        self.base=base;self.root=base.root;self.groups=True
        self.values={k:freeze(v) for k,v in values.items()};self.removed=frozenset(removed)
        if self.removed & self.values.keys():raise ValueError('conflicting proposed replacement/retraction')
        self.records={k:v for k,v in prior.records.items() if k in self.values and self.values[k]==prior.values[k]} if prior is not None else {}

    def __getitem__(self,key):
        if key in self.removed:raise KeyError(key)
        if key not in self.values:return self.base[key]
        if key not in self.records:
            domain=self.base.index.domain
            reference=store_group(self.root,self.values[key],inline=domain in ('source-groups','source-families-v2'),version=2 if domain=='source-families-v2' else 1)
            self.records[key]=(reference,self.base._group_value(key,reference))
        return self.records[key][1]

    def __contains__(self,key):return key not in self.removed and (key in self.values or key in self.base)
    def __iter__(self):return iter(sorted((set(self.base)|self.values.keys())-self.removed))
    def __len__(self):return sum(1 for _ in self)

    def selected_names(self,predicate):
        names=set(self.base.selected_names(predicate))
        names.update(k for k in self.values if predicate(k))
        return sorted(names-self.removed)

    def dependency_identity(self,key,*,verify=False):
        if key in self.removed:raise KeyError(key)
        if key not in self.values:return self.base.dependency_identity(key,verify=verify)
        from .definition_type_scopes import _control_dependency
        if self.base.index.domain!='source-families-v2' or not _control_dependency(key):return None
        self[key]
        from .definition_components import _read
        reference=self.records[key][0]
        record=_read(self.root,reference['source_group'],category='owner-metadata')
        identity=record.get('logical_metadata_sha256')
        if verify and identity is not None and logical_identity(self[key])!=identity:
            raise ValueError('logical proposed metadata identity differs')
        return identity

    def proposed(self,values,removed=()):
        additions=dict(self.values);additions.update(values)
        deleted=self.removed|set(removed)
        return ProposedGroups(self.base,additions,deleted,prior=self)

    def changed_keys(self,other):
        if other is self.base:keys=self.values.keys()|self.removed
        elif isinstance(other,ProposedGroups) and other.base is self.base:
            keys=self.values.keys()|self.removed|other.values.keys()|other.removed
        else:keys=self.keys()|other.keys() # Explicit compatibility, never a bounded claim.
        return sorted(k for k in keys if (k in self)!=(k in other) or self.get(k)!=other.get(k))


def logical_identity(group):
    """Versioned control-site identity binds the primary authenticated root.

    Legacy groups retain their exact expanded logical descriptor identity. A
    native-site admission owns a new root-based identity; no old permission is
    silently refreshed. Cold verification still authenticates every child.
    """
    from .definition_checkpoint import sha,canonical
    from .definition_components import CONTROL_SITES
    if group.get('row_identity')==CONTROL_SITES or group.get('policy_records')=='accepted-policy-records-v1' or group.get('physical_policy')=='accepted-physical-rows-v1':
        chunks=group['chunks']
        if not isinstance(chunks,MetadataMap):raise ValueError('control-site identity requires primary indexed admission')
        return sha(canonical({**group,'chunks':{'schema':CHUNKS,'index':chunks.descriptor}}))
    return sha(canonical(group))


def store_group(root, value, *, inline=False,version=1):
    from .definition_components import _put

    # Canonical-name v1 admission owns point-policy normalization. A pure v2
    # routing migration must preserve the exact existing logical descriptors:
    # accepted semantic scopes fingerprint them, including known-empty shape.
    group = point_policy_group(root,value) if inline and (version==1 or value.get('point_schema') is not None) else dict(value)
    logical_digest=None
    from .definition_type_scopes import _control_dependency
    control_identity=inline and version==2 and _control_dependency('/'.join(group['path']))
    from .definition_components import CONTROL_SITES
    primary_identity=group.get('row_identity')==CONTROL_SITES or group.get('policy_records')=='accepted-policy-records-v1' or group.get('physical_policy')=='accepted-physical-rows-v1'
    if control_identity and not primary_identity:
        # Legacy logical descriptors and admitted primary control roots have
        # distinct versioned identities; neither expands the other implicitly.
        logical_digest=logical_identity(group)
    if group.get("kind") != "value":
        chunks = group["chunks"]
        if not isinstance(chunks, MetadataMap):
            if group["path"] == ["source_selections"]:
                # Predecessor lookup is valid only for disjoint start-page
                # extents. Old ambiguous inputs stay on the full reader; do
                # not silently hide a prior overlapping owner at migration.
                previous = {}
                for key, row in sorted(chunks.items()):
                    section = key.split(":", 1)[0]
                    if row["start"] < previous.get(section, 0):
                        raise ValueError(
                            "overlapping source ranges require explicit ownership resolution"
                        )
                    previous[section] = row["end"]
            domain=None
            if inline:
                import re
                if group['path']==['source_globals','symbol_program']:domain='source-symbols'
                elif group['path'] in (['source_selections'],['source_globals','labels']) and all(
                        re.fullmatch(r'00000000:[0-9a-f]{8}',key) for key in chunks):domain='source-offset32'
            chunks = MetadataMap.create(root, chunks,domain=domain)
        if chunks.root != root or chunks.groups:
            raise ValueError("chunk index owner differs")
        group["chunks"] = chunks
        if control_identity and primary_identity:logical_digest=logical_identity(group)
        group["chunks"] = {"schema": CHUNKS, "index": chunks.descriptor}
    if inline and version==2:
        from .definition_source_routing import encode_header as encode
        # Names-only enumeration/structural deltas must not pull cold extent
        # proofs into every hot routing leaf. One primary reference, no copy.
        return {'source_group':_put(root,encode(group,logical_metadata_sha256=logical_digest),category='owner-metadata')}
    return {'group_record':encode_header(group)} if inline else _put(root, group, category="owner-metadata")


def record(manifest):
    require_current()
    groups = manifest.get("groups")
    if isinstance(groups,ProposedGroups):raise ValueError('unpublished group proposal has no authoritative root')
    if not isinstance(groups, MetadataMap):
        return manifest
    return {**manifest, "groups": {"schema": FORMAT, "index": groups.descriptor}}


def opened(root, manifest):
    require_current()
    from .definition_components import SCHEMA,CURRENT_SCHEMAS

    if manifest.get("schema") not in CURRENT_SCHEMAS:
        return manifest
    groups = manifest["groups"]
    if isinstance(groups, MetadataMap):
        if groups.root != root or not groups.groups:
            raise ValueError("metadata owner differs")
        return manifest
    if (
        not isinstance(groups, dict)
        or set(groups) != {"schema", "index"}
        or groups["schema"] != FORMAT
    ):
        raise ValueError("invalid owner metadata binding")
    return {**manifest, "groups": MetadataMap(root, groups["index"], groups=True)}


def prepared(root, manifest):
    require_current()
    from .definition_components import SCHEMA,CURRENT_SCHEMAS

    groups = manifest["groups"]
    if isinstance(groups,ProposedGroups):
        raise ValueError('unpublished group proposal must pass through atomic changed-record publication')
    initial = not isinstance(groups, MetadataMap)
    if initial:
        groups = MetadataMap.create(root, groups, groups=True)
    from .definition_routine_index import FIELD, prepare
    # New admission/explicit metadata migration constructs the projection once.
    # Existing saved revisions lacking it keep their legacy read cost; a normal
    # save must not hide a whole-owner index migration.
    if initial or FIELD in manifest:
        manifest = {**manifest, FIELD: prepare(root, groups, None if initial else manifest.get(FIELD))}
    return opened(root, {**manifest, "schema": manifest.get("schema") if manifest.get("schema") in CURRENT_SCHEMAS else SCHEMA, "groups": groups})


# These are operational unsigned counts in the existing source/group schema,
# not arbitrary user values. A natural uint64 wire width keeps selected headers
# independent of the number of unrelated admitted rows. Other fields keep their
# exact meaning; no tagged copy of every metadata value is introduced.
POINT_SCHEMA='source-policy-points-v1'
_POINT_PATHS={('policy',key) for key in ('seeded_code_labels','seeded_code_entrypoints','seeded_entities')}
_COUNT_FIELDS=('count','symbol_count','use_count','page_size','point_start','point_end')

def encode_header(group):
    result=dict(group)
    for key in _COUNT_FIELDS:
        if key in result:
            value=result[key]
            if type(value) is not int or not 0<=value<2**64:raise ValueError('group count outside uint64')
            result[key]=value.to_bytes(8,'big').hex()
    if group.get('point_schema')==POINT_SCHEMA:
        result['chunks']={**group['chunks'],'index':dict(group['chunks']['index'])}
        result['chunks']['index']['size']=group['chunks']['index']['size'].to_bytes(8,'big').hex()
    return result

def decode_header(record):
    import re
    if not isinstance(record,dict):raise ValueError('invalid source group header')
    result=dict(record)
    for key in _COUNT_FIELDS:
        if key in result:
            value=result[key]
            if not isinstance(value,str) or re.fullmatch('[0-9a-f]{16}',value) is None:
                raise ValueError('invalid source group count')
            result[key]=int(value,16)
    if 'point_schema' in result:
        if result['point_schema']!=POINT_SCHEMA or result.get('kind')!='paged-list':
            raise ValueError('unsupported point policy schema')
        if not all(key in result for key in ('count','point_start','point_end','page_size')):
            raise ValueError('missing point policy bounds')
        count,start,end=(result[key] for key in ('count','point_start','point_end'))
        if result['page_size']<=0 or count==0 and (start or end) or count>0 and not start<end:
            raise ValueError('invalid point policy bounds')
        size=result['chunks']['index']['size']
        if not isinstance(size,str) or re.fullmatch('[0-9a-f]{16}',size) is None:
            raise ValueError('invalid point policy index size')
        result['chunks']={**result['chunks'],'index':{**result['chunks']['index'],'size':int(size,16)}}
    return result


def point_policy_group(root,value):
    """Primary point metadata, built from the actual changed field's rows.

    No secondary lookup is stored. Recompute/validate bounds on admission or
    a changed group; ordinary reads consume its authenticated complete extent.
    Unknown/multisection shapes keep their previous complete reader.
    """
    from .definition_components import _read,PAGE,_partition_key
    group=dict(value)
    if tuple(group.get('path',())) not in _POINT_PATHS:return group
    if group.get('kind')=='value':
        from .definition_checkpoint import canonical,sha
        descriptor=group['object']
        if descriptor.get('sha256')!=sha(canonical([])) or descriptor.get('size')!=2:return group
        if _read(root,descriptor)!=[]:raise ValueError('point policy empty value differs')
        group={'path':group['path'],'kind':'paged-list','count':0,'chunks':{}}
    if group.get('kind')!='paged-list' or group.get('scope_keys'):return group
    chunks=group['chunks'];rows=[];starts=[];ends=[]
    page_size=group.get('page_size',PAGE)
    if type(page_size) is not int or page_size<=0:raise ValueError('invalid point policy bounds/page size')
    for key,descriptor in chunks.items():
        entries=_read(root,descriptor)
        if not isinstance(entries,list) or not entries:raise ValueError('invalid point policy rows')
        offsets=[]
        for ordinal,row in entries:
            coordinate=_partition_key(row,group['path'])
            if coordinate is None or coordinate[0]!=0:
                if 'point_schema' in group:raise ValueError('point policy section changed')
                return group
            _,offset=coordinate
            if key!=f'00000000:{offset//page_size:08x}':raise ValueError('point policy chunk ownership differs')
            rows.append(ordinal);offsets.append(offset)
        start,end=min(offsets),max(offsets)+1
        if descriptor.get('start')!=start or descriptor.get('end')!=end:
            raise ValueError('point policy bounds differ from actual rows')
        starts.append(start);ends.append(end)
    if sorted(rows)!=list(range(group['count'])):raise ValueError('point policy count/ordinals differ')
    start,end=(min(starts),max(ends)) if starts else (0,0)
    if 'point_schema' in group and (group['point_schema']!=POINT_SCHEMA or
            group.get('point_start')!=start or group.get('point_end')!=end):
        raise ValueError('point policy bounds differ from actual rows')
    return {**group,'point_schema':POINT_SCHEMA,'point_start':start,'point_end':end,'page_size':page_size}
