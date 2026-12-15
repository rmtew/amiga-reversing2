"""Review-only, logically flat current definitions behind an atomic manifest.

Objects are named semantic JSON, not native caches. A small manifest binds the
complete current state through immutable indexes; no prior revision or replay
is required. The previous inline encoding is a read-only migration input.
Git owns history. Unreferenced objects/pending files are disposable.
"""

import copy
import contextlib
import contextvars
import json
import os
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from types import MappingProxyType

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_resources as _resources
from amiga_reversing.tools.definition_revisions import (
    ImmutableDefinitionView,
    _pin_decoder,
)

LEGACY_SCHEMA = "restore-current-components-review-v1"
SCHEMA = "restore-current-components-review-v2"
PINNED_SCHEMA = "restore-current-components-review-v3"
CURRENT_SCHEMAS = (SCHEMA,PINNED_SCHEMA)
PAGE = 0x4000
_CODEC = dc.sha(Path(__file__).read_bytes())
_OBJECT_SCOPE = contextvars.ContextVar('definition_object_scope', default=None)


class _OwnedObjectSet(dict):
    """One operation's mutable set with immutable descriptor values.

    The version describes actual mutations of this owned set, not a cached
    digest. Publication still authenticates every backing file independently.
    """
    __slots__=("_version",)
    def __init__(self):
        if hasattr(self,"_version"):raise TypeError("owned object set already initialized")
        dict.__init__(self);object.__setattr__(self,"_version",0)
    def __setattr__(self,*args):raise TypeError("owned object set version")
    def __delattr__(self,*args):raise TypeError("owned object set version")
    def _changed(self):object.__setattr__(self,"_version",self._version+1)
    def __setitem__(self,key,value):
        if (not isinstance(value,dict) or set(value)!={'sha256','size'} or value['sha256']!=key
                or type(key) is not str or type(value['size']) is not int or value['size']<0):
            raise ValueError('invalid owned object descriptor')
        if key in self and self[key]==value:return
        row=_resources.freeze(value)
        if not getattr(row,'_proof_frozen',False):raise TypeError('owned descriptor is not closed')
        dict.__setitem__(self,key,row);self._changed()
    def __delitem__(self,key):dict.__delitem__(self,key);self._changed()
    def clear(self):
        if self:dict.clear(self);self._changed()
    def pop(self,key,*default):
        if key not in self:return dict.pop(self,key,*default)
        value=dict.pop(self,key);self._changed();return value
    def popitem(self):
        result=dict.popitem(self);self._changed();return result
    def update(self,other=(),**kw):
        rows=other.items() if hasattr(other,'items') else other
        for key,value in rows:self[key]=value
        for key,value in kw.items():self[key]=value
    def setdefault(self,key,default=None):
        if key not in self:self[key]=default
        return self[key]
    def __ior__(self,other):self.update(other);return self
    @classmethod
    def fromkeys(cls,keys,value=None):
        result=cls()
        for key in keys:result[key]=value
        return result


class ObjectAccess:
    """Request-owned authentication set, never a cache or persisted authority.

    Cached parsed values count as consumed too. Publication reauthenticates
    their backing objects and every object written by this computation. An
    untouched object's digest is inherited; full snapshot checks still read it.
    """
    def __init__(self, root):
        self.root = Path(root)
        self.consumed, self.written = _OwnedObjectSet(), _OwnedObjectSet()
        self.observe_rows = False
        self.row_reads = {}

    def add(self, root, descriptor, *, written=False):
        if Path(root) != self.root:
            return
        values = self.written if written else self.consumed
        key = descriptor['sha256']
        row = {'sha256': key, 'size': descriptor['size']}
        if key in values and values[key] != row:
            raise ValueError('ambiguous immutable object identity')
        values[key] = row

    def authenticate(self, root):
        if Path(root) != self.root:
            raise ValueError('object authentication owner differs')
        objects = {**self.consumed, **self.written}
        return sum(_read(root, row, parse=False) for row in objects.values())

    def bind_publication(self, root):
        """Bind exact objects to the one operation's final publication guard.

        Do not scan/re-authenticate a second overlapping set here. Cached input
        snapshots were authenticated on read; constructed output is writer-owned.
        before_publish still rereads both sets from disk, including size/hash
        changes, after all child/root durability barriers and under the same lock.
        Unframed verification retains immediate full authentication.
        """
        from .definition_resources import current,read
        frame=current()
        if frame is None:return self.authenticate(root)
        if Path(root)!=self.root:raise ValueError('object authentication owner differs')
        objects={**self.consumed,**self.written}
        total=0
        for row in objects.values():
            digest=row['sha256']
            if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest):
                raise ValueError('invalid component identity')
            raw=read(Path(root)/'objects'/(digest+'.json'),sha256=digest,size=row['size'])
            total+=len(raw)
        return total

    def require_changes(self, groups, changes):
        """Every new object reference must originate in this prepared write.

        Descriptor comparison is outside the publication lock. Unchanged
        inherited references are not read; the immutable parent binds them.
        """
        for name, group in changes.items():
            order=order_object(group)
            old_order=order_object(groups[name]) if name in groups else None
            if order is not None and order!=old_order:
                registered=self.written.get(order['sha256']) or self.consumed.get(order['sha256'])
                if registered!={'sha256':order['sha256'],'size':order['size']}:
                    raise ValueError('new source order lacks prepared write authentication')
            for row in changed_reference_rows(group, groups.get(name,{})):
                registered = self.written.get(row['sha256']) or self.consumed.get(row['sha256'])
                if registered != {'sha256':row['sha256'], 'size':row['size']}:
                    raise ValueError('new immutable object lacks prepared write authentication')


def changed_reference_rows(group,previous):
    """Authenticate new values across explicit storage-kind/domain changes.

    A scalar object's sentinel key is not a coordinate lookup. Distinct
    reference namespaces require authentication, never a speculative equality.
    Ordinary equal-domain indexes keep their existing sparse delta traversal.
    """
    from .definition_group_index import MetadataMap
    def refs(value):
        return {'value':value['object']} if value.get('kind')=='value' else value.get('chunks',{})
    proposed,inherited=refs(group),refs(previous)
    same=(group.get('kind')=='value')==(previous.get('kind')=='value')
    if isinstance(proposed,MetadataMap) and isinstance(inherited,MetadataMap) and same and proposed.index.domain==inherited.index.domain:
        keys=proposed.changed_keys(inherited)
        prior=lambda key:inherited.get(key)
    else:
        prior_keys=set(inherited) if same else set()
        keys=proposed.keys()
        prior=lambda key:inherited[key] if key in prior_keys else None
    for key in keys:
        row=proposed.get(key)
        if row is not None and row!=prior(key):yield row


@contextlib.contextmanager
def object_access(root):
    access = ObjectAccess(root)
    token = _OBJECT_SCOPE.set(access)
    try:
        # The operation owns child-name durability as well as its read/write
        # set. Parent manifests explicitly drain names before they can refer
        # to them; file-content barriers remain at each immutable write.
        with durable_objects(root):
            yield access
    finally:
        _OBJECT_SCOPE.reset(token)


def _seal(value):
    from .definition_group_index import record
    sealed = dc.seal(record(value))
    if value.get("schema") in CURRENT_SCHEMAS and "groups" in value:
        sealed["groups"] = value["groups"]
    return sealed


def _authenticate(header, original, *, tool_authority=None):
    from .definition_resources import operation,current as resource_frame
    scope=operation() if tool_authority is not None else contextlib.nullcontext(resource_frame())
    with scope as frame:
        if tool_authority is not None:
            if tool_authority.get('sha256')!=header['backend_sha256']:
                raise ValueError('owner native authority differs from decoder')
            frame.bind_tool_authority(tool_authority)
        elif frame is not None and frame.tool_authority is not None:
            raise ValueError('dependency_conflict: owner tool authority changed')
        if dc.sha(Path(__file__).read_bytes()) != _CODEC:
            raise ValueError("component implementation changed; restart owner")
        if dc.sha(Path(dc.__file__).read_bytes()) != dc._CODEC_SHA256:
            raise ValueError("checkpoint tooling changed; restart owner")
        if any(k.startswith(("AMIGA_REVERSING_", "M68K_")) for k in os.environ):
            raise ValueError("component state requires default settings")
        if header["schema"] != dc.SCHEMA:
            raise ValueError("incompatible current definition schema")
        from amiga_reversing.tools import definition_resources as resources
        try:
            raw = resources.read(original,sha256=header['input']['sha256'],size=header['input']['size'],category="original-input")
        except ValueError as error:
            raise ValueError('original input bytes do not match current state') from error
        if {"size": len(raw), "sha256": dc.sha(raw)} != header["input"]:
            raise ValueError("original input bytes do not match current state")
        if dc.cb.native_backend_identity(dc.ROOT)["sha256"] != header["backend_sha256"]:
            raise ValueError("incompatible current state backend")
        return raw


def _fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


_DIRECTORY_SCOPE = contextvars.ContextVar("definition_directory_scope", default=None)


@contextlib.contextmanager
def durable_objects(root):
    """Durable immutable names before returning a grouped constructor.

    File contents still sync before rename. The directory sync is grouped, not
    omitted. A failed scope may leave unreferenced names; every later put also
    registers existing names, so retry never assumes an orphan was durable.
    """
    root = Path(root).absolute()
    previous = _DIRECTORY_SCOPE.get()
    if previous is not None and previous[0] == root:
        yield
        return
    scope = (root, set(), previous)
    token = _DIRECTORY_SCOPE.set(scope)
    try:
        yield
        _flush_object_names(root)
    finally:
        _DIRECTORY_SCOPE.reset(token)


def _flush_object_names(root):
    """Pay only this owner's pending name debt before any parent root write.

    A sync failure leaves the debt pending and prevents publication. Successful
    drains clear it so scope exit cannot repeat the same durability boundary.
    Other owner scopes and unscoped writers keep their own existing barriers.
    """
    scope=_DIRECTORY_SCOPE.get();root=Path(root).absolute()
    while scope is not None:
        if scope[0]==root:
            for directory in sorted(scope[1]):
                _fsync_directory(directory)
                # A different-owner nested builder cannot hide older debt for
                # this same physical root. One successful barrier pays every
                # pending reference to that directory in the scope chain.
                owner=scope
                while owner is not None:
                    if owner[0]==root:owner[1].discard(directory)
                    owner=owner[2]
        scope=scope[2]


def _durable_directory(directory):
    directory = Path(directory).absolute()
    scope = _DIRECTORY_SCOPE.get()
    if scope is not None and directory.parent == scope[0]:
        scope[1].add(directory)
    else:
        _fsync_directory(directory)


def _put(root, value, *, category="definition"):
    return _put_bytes(root,dc.canonical(value),category=category)


def _put_bytes(root,raw,*,category="definition"):
    """Existing durable writer for one operation-owned canonical byte string."""
    if type(raw) is not bytes:raise ValueError("prepared record bytes required")
    digest = dc.sha(raw)
    directory = root / "objects"
    directory.mkdir(mode=0o700, exist_ok=True)
    path = directory / (digest + ".json")
    if path.exists():
        if path.read_bytes() != raw:
            raise ValueError("immutable component was changed")
    else:
        fd, temporary = tempfile.mkstemp(prefix=".pending-", dir=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o400)
            os.replace(temporary, path)
        finally:
            Path(temporary).unlink(missing_ok=True)
    _durable_directory(directory)
    descriptor = {"sha256": digest, "size": len(raw)}
    from amiga_reversing.tools import definition_resources as resources

    if resources.current() is not None:
        # The writer owns exact canonical bytes until the final guard. Do not
        # reread or eagerly decode output merely to warm a derived pool. Real
        # consumers validate/decode on demand through the same immutable reader.
        resources.produced(path,raw,sha256=digest,category=category)

    access = _OBJECT_SCOPE.get()
    if access is not None:
        access.add(root, descriptor, written=True)
    return descriptor


def _read(root, descriptor, *, parse=True, category="definition"):
    if hasattr(root,"read_logical"):
        value=root.read_logical(descriptor)
        return value if parse else len(dc.canonical(value))
    digest = descriptor["sha256"]
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("invalid component identity")
    access = _OBJECT_SCOPE.get()
    # Index/group headers already belong to the operation's authenticated
    # metadata set (and staged metadata has its own publisher guard). Carry
    # actual definition payloads, not a duplicate metadata authentication set.
    if access is not None and category=='definition' and digest not in access.written:
        access.add(root, descriptor)
    from amiga_reversing.tools import definition_resources as resources
    try:
        raw = resources.read(root / "objects" / (digest + ".json"),sha256=digest,size=descriptor['size'],force=not parse,category=category)
    except ValueError as error:
        raise ValueError('component bytes do not match identity') from error
    return resources.parsed(raw,identity=digest) if parse else len(raw)


def _partition_key(row, path):
    if path == ["source_selections"]:
        return row["section_index"], row["source_offset"]
    if path == ["source_globals", "labels"]:
        return row.get("source_section_index", 0), row.get("source_offset", 0)
    if path[0] == "definitions" and path[1] in (
        "facts",
        "spans",
        "labels",
        "label_requests",
    ):
        return row["section_index"], row["offset"]
    if (
        path[0] == "policy"
        and path[1]
        in (
            "entry_comments",
            "seeded_entities",
            "seeded_code_labels",
            "seeded_code_entrypoints",
        )
        and type(row.get("addr")) is int
    ):
        return row.get("hunk") or 0, row["addr"]
    return None


def _ordered_bucket(path, row):
    if path == ['source_dependencies','rows']:
        return f"{row.get('section',0):08x}:{row['consumer']:08x}"
    if path == ["source_globals", "declarations"]:
        if row.get("kind") != 3:return "other"
        if 'name' in row:return "layout:"+row['name']
        if row.get('nominal_type_plus_one'):
            return f"nominal:{row['nominal_type_plus_one']}:{row.get('nominal_field_plus_one',0)}"
        raise ValueError('unnamed declaration has no canonical nominal producer')
    return f"{row.get('source_section_index', 0):08x}:{row.get('source_offset', 0) // PAGE:08x}"



SOURCE_ORDER_SCHEMA = "restore-source-order-v1"


def order_reference(root, keys):
    """Source-defining order in the existing immutable object store."""
    return {"schema": SOURCE_ORDER_SCHEMA, "object": _put(root, list(keys))}


def order_object(group):
    if group.get("kind") != "ordered-list" or isinstance(group.get("order"), list):
        return None
    order = group.get("order")
    if (
        not isinstance(order, dict)
        or set(order) != {"schema", "object"}
        or order["schema"] != SOURCE_ORDER_SCHEMA
    ):
        raise ValueError("invalid source order binding")
    return order["object"]


def order_keys(root, group):
    descriptor = order_object(group)
    if descriptor is None:
        return group["order"]
    access = _OBJECT_SCOPE.get()
    if access is not None:
        access.add(root, descriptor)
    rows = _read(root, descriptor)
    if not isinstance(rows, list) or any(not isinstance(k, str) for k in rows):
        raise ValueError("invalid source order rows")
    return rows

def _ordered_group(path, value, put):
    """Ordered current cells; changed lengths never renumber unrelated objects."""
    chunks, order, occurrences = {}, [], defaultdict(int)
    previous = None
    for row in value:
        bucket = _ordered_bucket(path, row)
        if bucket != previous:
            key = bucket + ":" + str(occurrences[bucket])
            occurrences[bucket] += 1
            order.append(key)
            chunks[key] = {"bucket": bucket, "rows": []}
            previous = bucket
        chunks[key]["rows"].append(row)
    for chunk in chunks.values():
        rows = chunk.pop("rows")
        chunk.update(put(rows), count=len(rows))
        if path == ['source_dependencies','rows']:
            chunk.update(start=rows[0]['consumer'],end=rows[0]['consumer']+1)
    # All source-definition orders are cold immutable data. Queries comparing
    # selected cells do not need every unrelated declaration/expression key.
    order={'schema':SOURCE_ORDER_SCHEMA,'object':put(order)}
    return {"path": path, "kind": "ordered-list", "count": len(value), "order": order, "chunks": chunks}


CONTROL_SITES = 'native-control-site-v1'


def control_site_rows(rows):
    """Stable site/producer occurrence IDs, never global discovery ordinals.

    A cell replaces ALL contributions at one native source site. These IDs do
    not pretend an incidental origin is a sufficient independent support.
    """
    counts=defaultdict(int);result=[]
    for row in sorted(rows,key=dc.canonical):
        identity={k:row[k] for k in ('kind','section_index','offset','reason','source_section_index',
            'source_offset','code_start_evidence_kind','has_runtime_address','runtime_address') if k in row}
        producer=dc.sha(dc.canonical(identity));occurrence=counts[producer];counts[producer]+=1
        result.append([producer+':'+str(occurrence),row])
    return result


def control_site_value(group, chunks):
    if group.get('row_identity')!=CONTROL_SITES or group.get('page_size')!=1 or group['path'] not in (
            ['definitions','facts'],['definitions','spans']):raise ValueError('unsupported native control-site schema')
    result=[]
    for key,rows in sorted(chunks):
        if rows!=control_site_rows([r for _,r in rows]):raise ValueError('native control producer identity differs')
        if any(key!=f"{r['section_index']:08x}:{r['offset']:08x}" for _,r in rows):raise ValueError('native control site owner differs')
        result.extend(r for _,r in rows)
    if len(result)!=group['count']:raise ValueError('incomplete native control-site contributions')
    return result


def _group_layout(path, value, put, *, control_sites=False, policy_records=True):
    if len(path)==2 and path[0]=='policy' and isinstance(value,(list,tuple)):
        from . import definition_physical_policy as physical
        if path[1] in physical.FAMILIES and physical.eligible(path[1],value):
            return physical.layout(path,list(value),put)
    if policy_records and len(path)==2 and path[0]=='policy':
        from .definition_policy_records import FAMILIES,layout
        if path[1] in FAMILIES and isinstance(value,(list,tuple)):return layout(path,list(value),put)
    if control_sites and path in (['definitions','facts'],['definitions','spans']):
        cells=defaultdict(list)
        for row in value:cells[f"{row['section_index']:08x}:{row['offset']:08x}"].append(row)
        chunks={key:{**put(control_site_rows(rows)),'start':rows[0]['offset'],
            'end':max(r['offset']+max(1,r.get('size',1)) for r in rows),'count':len(rows)} for key,rows in sorted(cells.items())}
        return {'path':path,'kind':'paged-list','row_identity':CONTROL_SITES,'page_size':1,'count':len(value),'chunks':chunks}

    if path==['source_globals','symbol_program']:
        from .source_symbol_program import partition
        return partition(value,put)
    if path == ['review_notes']:
        chunks={}
        for row in value:
            key=row['note_id']
            if key in chunks:raise ValueError('duplicate current review note')
            chunks[key]={**put([row]),'count':1,'start':row['addr'],'end':row.get('end',row['addr'])}
        return {'path':path,'kind':'ordered-list','scope_keys':'note_id','order':sorted(chunks),'chunks':chunks,'count':len(chunks)}

    if path == ['policy','entry_register_seeds'] and isinstance(value,list) and all(
            type(r.get('entry_offset')) is int for r in value) and len({(r['entry_offset'],r['register']) for r in value})==len(value):
        order=[];chunks={}
        for row in value:
            from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
            _,payload=target_catalog_manual_payload('target.code.register_seed.add',{
                'hunk':row.get('hunk') or 0,'addr':row['entry_offset'],'register':row['register'],'struct_name':row.get('struct_name') or 'unknown'})
            key=f"{row['entry_offset']:08x}:{row['register']}"
            order.append(key);chunks[key]={**put([row]),'start':row['entry_offset'],'end':row['entry_offset']+1,
                'types':[row['struct_name']] if row.get('struct_name') else [],'count':1,'bucket':key,
                'assertion_id':payload['register_seed']['register_seed_id']}
        return {'path':path,'kind':'ordered-list','scope_keys':'register-seed','order':order,'chunks':chunks,'count':len(value)}
    if path == ['policy','custom_structs'] and isinstance(value,list):
        chunks={}
        for ordinal,row in enumerate(value):
            if row['name'] in chunks:raise ValueError('ambiguous named type owner')
            from amiga_reversing.disasm.target_metadata import custom_type_references
            chunks[row['name']]={**put([[ordinal,row]]),'ordinal':ordinal,'references':custom_type_references(row)}
        return {'path':path,'kind':'paged-list','scope_keys':'name','count':len(value),'chunks':chunks}
    if path in (["source_globals", "declarations"], ["source_globals", "expressions"], ['source_dependencies','rows']) and isinstance(value, list):
        return _ordered_group(path, value, put)
    if (
        isinstance(value, list)
        and value
        and all(_partition_key(r, path) is not None for r in value)
    ):
        page_size = 2 if path == ["source_selections"] else 1 if path in (["source_globals", "labels"],["definitions","labels"],["definitions","label_requests"]) else PAGE
        pages = defaultdict(list)
        for ordinal, row in enumerate(value):
            section, offset = _partition_key(row, path)
            pages[f"{section:08x}:{offset // page_size:08x}"].append([ordinal, row])
        chunks = {}
        for key, rows in sorted(pages.items()):
            offsets = [_partition_key(r, path)[1] for _, r in rows]
            ends = [
                o + max(1, r.get("source_size", r.get("size", 1)))
                for o, (_, r) in zip(offsets, rows, strict=True)
            ]
            chunks[key] = {**put(rows), "start": min(offsets), "end": max(ends)}
        if path == ["source_globals", "labels"]:
            scope = None
            prior_section = None
            for ordinal, row in sorted(enumerate(value), key=lambda pair: (pair[1].get("source_section_index", 0), pair[1].get("source_offset", 0), pair[0])):
                section, offset = _partition_key(row, path)
                if section != prior_section:
                    scope, prior_section = None, section
                key = f"{section:08x}:{offset:08x}"
                name = row.get("name", "")
                if name and not name.startswith(".") and "\\" not in name:
                    scope = [key, ordinal]
                chunks[key]["scope"] = scope
        return {
            **({"page_size": page_size} if page_size != PAGE else {}),
            "path": path,
            "kind": "paged-list",
            "count": len(value),
            "chunks": chunks,
        }
    if len(path)==2 and path[0]=="source_routine_boundaries":
        from .definition_routine_index import detail
        return {"path":path,"kind":"value","object":put(value),"start":value["start"],"end":value["end"],"closed":value["closed"],
                "extent_detail":detail(value)}
    return {"path": path, "kind": "value", "object": put(value)}


def _group(root, path, value, *, control_sites=False):
    group=_group_layout(path, value, lambda rows: _put(root, rows),control_sites=control_sites)
    if group.get('row_identity')==CONTROL_SITES or group.get('policy_records')=='accepted-policy-records-v1' or group.get('physical_policy')=='accepted-physical-rows-v1':
        from .definition_group_index import MetadataMap
        group['chunks']=MetadataMap.create(root,group['chunks'])
    return group


def _group_identity(path, value, *, policy_records=True):
    """Reconstruct existing storage identities from portable current facts.

    No I/O, discovery or new authority: import/export can verify the same
    component contract ordinary writers read directly from their manifest.
    """

    def identify(rows):
        raw = dc.canonical(rows)
        return {"sha256": dc.sha(raw), "size": len(raw)}

    return _group_layout(path, value, identify,policy_records=policy_records)


def _prepare_root_selection(store,manifest):
    from . import definition_root_selection as selection
    plan=None
    if not (store.root/'HEAD').exists() or selection.indexed(store.root):
        pins=[manifest.root_pin]
        # Canonical child roots become committed WITH their project root.
        # Compare existing authoritative owner indexes, never all staged roots.
        if 'owners' in manifest:
            from .definition_project_index import OwnerIndex
            new=OwnerIndex(store.root,manifest['owners'])
            previous=store.resolve_head()
            if previous is None:names=new.keys()
            else:
                _,raw_parent=selection.read_committed(store.root,selection.current(store.root))
                parent=json.loads(raw_parent)
                names=new.changed_keys(OwnerIndex(store.root,parent['owners']))
            for name in names:
                if name not in new:continue
                revision=new[name]
                frame=_resources.current()
                owned=[value for root,value in getattr(frame,'generated_roots',{}).values()
                       if root==store.root and value['revision']==revision and value.get('header',{}).get('member')==name]
                if owned:
                    if len({value.root_pin for value in owned})!=1:raise ValueError('ambiguous canonical root generation')
                    child_pin=owned[-1].root_pin
                else:child_pin=selection.RootSelection(store.root).resolve(revision)
                raw_child=selection.read_snapshot(store.root,child_pin)
                child=json.loads(raw_child)
                if child.get('revision')!=revision or child!=dc.seal(child):raise ValueError('invalid canonical root publication')
                pin=selection.RootPin(revision,dc.sha(raw_child))
                if pin!=child_pin:raise ValueError('canonical root binding differs')
                pins.append(pin)
        plan=selection.RootSelection(store.root).prepare(manifest.root_pin,pins)
        _flush_object_names(store.root)
    return plan

class GeneratedRoot(dict):
    """One stager's root/pin; not a committed selector or body repacker."""
    __slots__=('root_pin','producer_frame','selection_plan')
    def __init__(self,value,pin,frame):
        import weakref
        super().__init__(value)
        object.__setattr__(self,'root_pin',pin)
        object.__setattr__(self,'selection_plan',None)
        object.__setattr__(self,'producer_frame',None if frame is None else weakref.ref(frame))
    def __setattr__(self,*args):raise TypeError('immutable root binding')
    def __deepcopy__(self,memo):return copy.deepcopy(dict(self),memo)


def _persist_manifest(store, manifest):
    """Persist immutable current state without publishing any HEAD.

    The same constructor is used by ordinary publication and off-lock staging;
    child constructors retain their file-before-name and directory barriers.
    """
    from .definition_group_index import prepared, record
    if manifest.get("schema") == LEGACY_SCHEMA:
        raise ValueError("legacy owner metadata requires explicit migration")
    if manifest.get("schema") in CURRENT_SCHEMAS:
        manifest = prepared(store.root, manifest)
    # All immutable child contents already passed file fsync before rename.
    # Their names must be durable before a manifest can name those children.
    _flush_object_names(store.root)
    manifest = _seal(manifest)
    raw = dc.canonical(record(manifest))
    from . import definition_root_selection as selection
    pin=selection.RootPin(manifest['revision'],dc.sha(raw))
    archived=not (store.root/'HEAD').exists() or selection.indexed(store.root)
    path=selection.snapshot_path(store.root,pin) if archived else store.path(manifest['revision'])
    path.parent.mkdir(mode=0o700,exist_ok=True)
    if path.exists():
        if path.read_bytes() != raw:
            raise ValueError("immutable manifest was changed")
    else:
        fd, temp = tempfile.mkstemp(prefix=".manifest-pending-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temp, 0o400)
            os.replace(temp, path)
            _fsync_directory(path.parent)
        finally:
            Path(temp).unlink(missing_ok=True)
    from amiga_reversing.tools import definition_resources as resources
    if resources.current() is not None:
        resources.read(path,sha256=dc.sha(raw),size=len(raw),force=True,category='manifest')
    frame=resources.current()
    generated=GeneratedRoot(manifest,pin,frame)
    if frame is not None:
        if not hasattr(frame,'generated_roots'):frame.generated_roots={}
        frame.generated_roots[id(generated)]=(store.root,generated)
    if not hasattr(store,'_publish_component_head'):
        object.__setattr__(generated,'selection_plan',_prepare_root_selection(store,generated))
    return generated


@_resources.scoped
def _publish(store, manifest, *, fault=None, component_publication=None):
    """One publisher: durable child/root state before atomic HEAD replacement."""
    frame=_resources.current()
    owned=getattr(frame,'generated_roots',{})
    if (not isinstance(manifest,GeneratedRoot) or owned.get(id(manifest))!=(store.root,manifest)):
        manifest=_persist_manifest(store,manifest)
    elif manifest!=_seal(manifest):raise ValueError('prepared root manifest changed')
    if fault:
        fault("manifest_durable")
    if hasattr(store, "_publish_component_head"):
        if component_publication is None:store._publish_component_head(manifest,fault=fault)
        else:store._publish_component_head(manifest,fault=fault,prepared=component_publication)
        return manifest
    from . import definition_root_selection as selection
    plan=manifest.selection_plan
    if plan is not None:
        if plan.after['current']!=manifest.root_pin.record():raise ValueError('prepared root selection differs')
        if fault:fault('root_selection_staged')
    fd, temp = tempfile.mkstemp(prefix=".head-pending-", dir=store.root)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write((dc.canonical(plan.after).decode() if plan is not None else manifest["revision"]) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        if fault:
            fault("head_pending_durable")
        from amiga_reversing.tools.definition_resources import before_publish
        before_publish()
        if plan is not None:selection.RootSelection(store.root).require_current(plan)
        os.replace(temp, store.root / "HEAD")
        _fsync_directory(store.root)
        if fault:
            fault("head_published")
    finally:
        Path(temp).unlink(missing_ok=True)
    return manifest


def _record_input_affinity(manifest):
    return dc.sha(
        dc.canonical(
            {
                "header": manifest["header"],
                "groups": {
                    name: group
                    for name, group in manifest["groups"].items()
                    if name not in ("record_projection_inputs", "policy/entry_comments")
                },
            }
        )
    )


def import_current(store, document, original, *, expected_parent, capture_type_inputs=False, owned_bodies=None):
    """One-time migration from a validated materialized checkpoint, no replay."""
    prior=None
    if expected_parent is not None:
        parent=json.loads(store.path(expected_parent).read_bytes())
        if parent.get('revision')!=expected_parent:
            raise ValueError('migration parent disagrees with requested revision')
        if parent.get('schema')==dc.SCHEMA:
            # Historical flat state is a fully authenticated migration input,
            # never a component facade or a second ordinary writable form.
            dc.validate(parent,original)
        else:
            prior=CurrentDefinitions(store,parent,original)
    raw = dc.validate(document, original)
    from .source_identifier_records import validate_document as validate_identifiers
    validate_identifiers(document,raw)
    from amiga_reversing.tools import definition_type_scopes as type_scopes
    from . import source_symbol_program as symbols
    canonical=symbols.present(document)
    capture_type_inputs=capture_type_inputs or canonical
    semantic=symbols.resolved(document) if canonical else document
    inputs = type_scopes.capture(semantic, raw,canonical_output=canonical) if capture_type_inputs else document.get("source_type_inputs", {})
    inputs = dict(inputs)
    boundaries = inputs.pop('__routines__', document.get('source_routine_boundaries', {}))
    if document.get("source_definition_admission_sha256") != dc.sha(
        dc.canonical(
            {
                k: document[k]
                for k in ("source_globals", "source_selections", "source_presentation")
            }
        )
    ):
        raise ValueError("source definition admission mismatch")
    with store._lock(exclusive=True):
        if store._head_unlocked() != expected_parent:
            raise ValueError("stale component writer base")
        groups = {}
        header = {
            k: v
            for k, v in document.items()
            if k
            not in (
                "revision",
                "admission_policy_sha256",
                "source_definition_admission_sha256",
                "policy",
                "definitions",
                "source_globals",
                "source_selections",
                "source_presentation",
                "record_projection_inputs",
                "source_record_views",
                "source_routine_inputs",
                "source_expression_ownership",
                "source_policy_inputs",
                "review_notes",
                "legacy_audit",
                "predicate_reviews",
                "source_dependencies",
                "source_type_inputs",
                "source_routine_boundaries",
                "source_scope_epoch",
            )
        }
        for name in ("policy", "definitions", "source_globals"):
            if not document[name]:
                groups[name] = _group(store.root, [name], {})
            for field, value in document[name].items():
                if canonical and name=='source_globals' and field=='expressions':continue
                groups[name + "/" + field] = _group(store.root, [name, field], value,control_sites="symbol_program" in document["source_globals"])
        for name in ("source_selections", "source_presentation"):
            if canonical and name=='source_selections':continue
            groups[name] = _group(store.root, [name], document[name])
        if 'review_notes' in document:
            groups['review_notes']=_group(store.root,['review_notes'],document['review_notes'])
        if 'legacy_audit' in document:
            groups['legacy_audit']=_group(store.root,['legacy_audit'],document['legacy_audit'])
        for key,row in document.get('predicate_reviews',{}).items():
            groups['predicate_reviews/'+key]=_group(store.root,['predicate_reviews',key],row)
        if capture_type_inputs or 'source_scope_epoch' in document:
            epoch=document.get('source_scope_epoch',{'schema':'accepted-routine-scope-epoch-v1',
                'admitted_entry_inputs':dc.sha(dc.canonical(document['policy'].get('entry_register_seeds',[])))})
            groups['source_scope_epoch']=_group(store.root,['source_scope_epoch'],epoch)
        from amiga_reversing.disasm import restoration_owner_definitions as owners
        owners.validate(document)
        if owners.GROUP in document:
            groups[owners.GROUP] = _group(store.root, [owners.GROUP], document[owners.GROUP])
        if 'source_dependencies' in document:
            groups['source_dependencies'] = _group(store.root, ['source_dependencies'], {k:v for k,v in document['source_dependencies'].items() if k!='rows'})
            if not canonical:groups['source_dependency_rows'] = _group(store.root,['source_dependencies','rows'],document['source_dependencies']['rows'])
        if "source_record_views" in document:
            if not isinstance(document["source_record_views"], list):
                raise ValueError("incompatible source record-view binding")
            for view in document["source_record_views"]:
                if (
                    not isinstance(view, dict)
                    or not isinstance(view.get("dependencies"), dict)
                    or view.get("schema") != "constant-base-source-record-view-v1"
                    or view.get("dependencies", {}).get("input") != document["input"]
                    or view.get("dependencies", {}).get("backend_sha256")
                    != document["backend_sha256"]
                ):
                    raise ValueError("incompatible source record-view binding")
            groups["source_record_views"] = _group(
                store.root, ["source_record_views"], document["source_record_views"]
            )
        if "source_routine_inputs" in document:
            from amiga_reversing.tools.definition_routine_inputs import (
                SCHEMAS as routine_schemas,
            )

            views = document["source_routine_inputs"]
            if not isinstance(views, list) or any(
                not isinstance(v, dict)
                or v.get("schema") not in routine_schemas
                or v.get("dependencies", {}).get("input") != document["input"]
                or v.get("dependencies", {}).get("backend_sha256")
                != document["backend_sha256"]
                for v in views
            ):
                raise ValueError("incompatible routine source-input binding")
            groups["source_routine_inputs"] = _group(
                store.root, ["source_routine_inputs"], views
            )
        from amiga_reversing.tools import definition_expression_ownership as eo

        eo.validate_document(document)
        if eo.GROUP in document:
            groups[eo.GROUP] = _group(store.root, [eo.GROUP], document[eo.GROUP])
        if "record_projection_inputs" in document:
            groups["record_projection_inputs"] = _group(
                store.root,
                ["record_projection_inputs"],
                document["record_projection_inputs"],
            )
        from .definition_source_routing import PROFILE,FAMILY_DOMAIN,INTERVAL_DOMAIN,CONTROL_IDENTITIES
        routing=False
        if prior is not None:
            routing=(prior.manifest.get('source_routing')==PROFILE and
                     all(prior.manifest['header'].get(k)==document.get(k) for k in ('input','backend_sha256','context')))
        from . import definition_policy_records as policies
        groups.update(policies.admit(store.root,groups))
        from . import definition_physical_policy as physical
        authority=physical.admit(store.root,document,groups,owned_bodies=owned_bodies,
            admit_source_frontier=expected_parent is None)
        groups.update(authority)
        for retired in authority.removed:groups.pop(retired,None)
        if routing:
            from .definition_group_index import MetadataMap
            routed=MetadataMap.create(store.root,groups,groups=True,domain=FAMILY_DOMAIN)
            scope_dependencies=type_scopes.dependencies(routed)
        else:scope_dependencies = type_scopes.dependencies(groups)
        for name, value in inputs.items():
            record = copy.deepcopy(value)
            binding = {k: document[k] for k in ("input", "backend_sha256", "context")}
            if record.get("schema") != type_scopes.SCHEMA or record.get("name") != name:
                raise ValueError("incompatible source-type input definition")
            if record.get("closed") and record.get("binding") != binding:
                raise ValueError("source-type input binding changed")
            if capture_type_inputs:
                record=policies.bind_proof(record,groups)
                record['dependencies']=policies.proof_dependencies(record,scope_dependencies)
                record['incoming_type_dependencies'] = type_scopes.incoming_type_dependencies(groups,name)
            elif record.get("dependencies") != scope_dependencies:
                raise ValueError("stale source-type input dependencies")
            groups[type_scopes.PREFIX+name] = _group(store.root, ["source_type_inputs", name], record)
        for key,record in boundaries.items():
            if record.get('schema') not in {type_scopes.ROUTINE_SCHEMA,type_scopes.CONTROL_SCHEMA} or record.get('binding')!={k:document[k] for k in ('input','backend_sha256','context')}:
                raise ValueError('routine boundary input binding differs')
            if record.get('schema')==type_scopes.CONTROL_SCHEMA:
                units=[u for u in document['source_selections'] if u['section_index']==0
                       and record['start']<=u['source_offset']<record['end']]
                subject=type_scopes.control_subject(document,units,record.get('calls',[]),native_call_inputs=record.get('native_call_inputs')) if units else None
                if (record.get('semantic_closed') is not False or type(record.get('closed')) is not bool or
                    key!=f'{record["start"]:08x}' or record.get('control_subject')!=subject or
                    record['closed'] and (not units or units[0]['source_offset']!=record['start'] or
                        units[-1]['source_offset']+units[-1]['source_size']!=record['end'])):
                    raise ValueError('stale control extent definitions; require explicit admission')
            if capture_type_inputs:
                record=policies.bind_proof(record,groups)
                record={**record,'dependencies':policies.proof_dependencies(record,scope_dependencies)}
            groups[type_scopes.ROUTINES+key]=_group(store.root,['source_routine_boundaries',key],record)
        if 'symbol_program' in document['source_globals']:
            from .definition_control_regions import admit_boundaries
            groups.update(admit_boundaries(store.root,document,raw,groups))
        manifest = {"schema": SCHEMA, "header": header, "groups": groups}
        if prior is not None and prior.manifest.get('tool_authority') is not None:
            authority=prior.manifest['tool_authority']
            if header['backend_sha256']!=authority['sha256']:
                raise ValueError('changed engine requires explicit authority re-admission')
            manifest.update(schema=PINNED_SCHEMA,tool_authority=authority)
        if "record_projection_inputs" in document:
            from amiga_reversing.tools.definition_record_dependencies import (
                dependency_subject,
                semantic_policy_sha256,
            )

            inputs = document["record_projection_inputs"]
            if (
                inputs.get("schema") != "record-projection-use-index-review-v2"
                or inputs.get("input") != document["input"]
                or inputs.get("backend_sha256") != document["backend_sha256"]
                or inputs.get("semantic_policy_sha256")
                != semantic_policy_sha256(document["policy"])
                or inputs.get("dependency_subject_sha256")
                != dependency_subject(document)
            ):
                raise ValueError("stale record projection inputs at migration")
            manifest["record_projection_affinity"] = _record_input_affinity(manifest)
        if capture_type_inputs:
            from . import definition_region_storage
            from . import source_symbol_program as symbols
            if document.get('source_globals',{}).get('symbol_program',{}).get('schema') == symbols.SCHEMA or any(record.get('region_storage') for record in boundaries.values()):
                from . import definition_owned_program as primary
                if not canonical and primary.GROUP not in groups:
                    groups['source_globals/expressions']=definition_region_storage.partition_expressions(store,document,groups['source_globals/expressions'])
                manifest={**manifest,'groups':groups}
                manifest=definition_region_storage.bind_admission(store,manifest)
                groups=manifest["groups"]
        from . import definition_owned_program as owned_program
        if canonical:
            groups=owned_program.admit(store,document,groups)
            manifest={**manifest,'groups':groups}
        if routing:
            from .definition_group_index import MetadataMap
            from .definition_routine_index import prepare,FIELD
            groups=MetadataMap.create(store.root,groups,groups=True,domain=FAMILY_DOMAIN)
            manifest={**manifest,'source_routing':PROFILE,'source_dependency_metadata':CONTROL_IDENTITIES,'groups':groups}
            manifest[FIELD]=prepare(store.root,groups,domain=INTERVAL_DOMAIN)
        manifest = _publish(store, manifest)
    return CurrentDefinitions(store, manifest, original)


class CurrentDefinitions:
    def __init__(self, store, manifest, original):
        from .definition_group_index import opened
        binding=getattr(manifest,'root_pin',None)
        manifest = opened(store.root, manifest)
        if manifest.get("schema") not in (*CURRENT_SCHEMAS, LEGACY_SCHEMA) or manifest != _seal(manifest):
            raise ValueError("incompatible or modified component manifest")
        from .definition_routine_index import require_binding
        require_binding(manifest)
        self.store, self.manifest, self.original = store, manifest, Path(original)
        self.revision = manifest["revision"]
        if (manifest.get('schema')==PINNED_SCHEMA)!=('tool_authority' in manifest):
            raise ValueError('owner native authority requires its versioned schema')
        self.raw = _authenticate(manifest["header"], original,tool_authority=self.tool_authority)
        self._loaded = {}
        self.root_binding=binding
        self._prepared_root=False

    @property
    def tool_authority(self):
        project=getattr(self.store,'project',None)
        return self.manifest.get('tool_authority') if project is None else project.record.get('tool_authority')

    @classmethod
    def open(cls, store, original, *, revision):
        from .definition_resources import read
        # Root bytes belong to the same request authentication lifetime as
        # their selected children. An immutable facade is not path currency.
        from . import definition_root_selection as selection
        expected=revision.revision if isinstance(revision,selection.RootPin) else revision
        raw,binding=store.read_root(revision)
        manifest=GeneratedRoot(json.loads(raw),binding,None) if binding is not None else json.loads(raw)
        if manifest.get("revision") != expected:
            raise ValueError("manifest disagrees with requested revision")
        return cls(store, manifest, original)

    @classmethod
    def from_prepared(cls,store,original,manifest):
        frame=_resources.current()
        if (not isinstance(manifest,GeneratedRoot) or manifest.producer_frame is None
                or manifest.producer_frame() is not frame or frame is None
                or getattr(frame,'generated_roots',{}).get(id(manifest))!=(store.root,manifest)):
            raise ValueError('prepared root requires its live producer ownership')
        value=cls(store,manifest,original)
        value._prepared_root=True
        value._prepared_frame=manifest.producer_frame
        return value

    def migrate_metadata(self, *, expected_revision, fault=None):
        """Explicit one-time current-state encoding migration; no discovery."""
        from .definition_resources import operation
        with operation():
            if expected_revision != self.revision:
                raise ValueError("stale metadata migration base")
            from .definition_metadata_migration import migration_groups,migration_manifest
            groups=migration_groups(self)
            if groups is None:
                raise ValueError("already admitted; owner metadata already indexed")
            candidate=migration_manifest(self,groups)
            with self.store._lock(exclusive=True):
                if self.store._head_unlocked() != expected_revision:
                    raise ValueError("stale metadata migration base")
                self._fresh_export_subject(self.original)
                self.authenticate_objects()
                manifest = _publish(self.store, candidate, fault=fault)
            return self._successor(manifest)

    def migrate_source_routing(self, *, expected_revision, fault=None):
        """Explicit primary-record admission; payload facts and bytes unchanged."""
        from .definition_source_routing import PROFILE,FAMILY_DOMAIN,INTERVAL_DOMAIN,CONTROL_IDENTITIES
        from .definition_group_index import MetadataMap
        from .definition_routine_index import prepare,FIELD
        if expected_revision!=self.revision:raise ValueError('stale source routing admission')
        if (self.manifest.get('source_routing')==PROFILE and
                self.manifest.get('source_dependency_metadata')==CONTROL_IDENTITIES and
                self.manifest['groups'].dependency_identity('source_globals/labels') is not None):
            from .definition_project_index import OwnerIndex
            from . import definition_owned_program as owned_program
            needs_program=('source_globals/symbol_program' in self.manifest['groups'] and not owned_program.present(self))
            return self if (not needs_program and self.manifest['groups'].index.writable and
                OwnerIndex(self.store.root,self.manifest[FIELD]['index']).writable) else self.migrate_metadata(expected_revision=expected_revision)
        self._fresh_export_subject(self.original)
        self.authenticate_objects()
        groups={}
        for name,group in self.manifest['groups'].items():
            value=dict(group)
            if 'chunks' in value:value['chunks']=dict(value['chunks'])
            groups[name]=value
        groups=MetadataMap.create(self.store.root,groups,groups=True,domain=FAMILY_DOMAIN)
        from .definition_physical_policy import rebind_encoding
        groups=rebind_encoding(self,groups)
        from .definition_type_scopes import dependencies
        if dependencies(groups)!=dependencies(self.manifest['groups']):
            raise ValueError('source routing admission changed semantic dependency definitions')
        manifest={**self.manifest,'source_routing':PROFILE,
                  'source_dependency_metadata':CONTROL_IDENTITIES,'groups':groups}
        manifest[FIELD]=prepare(self.store.root,groups,domain=INTERVAL_DOMAIN)
        with self.store._lock(exclusive=True):
            if self.store._head_unlocked()!=expected_revision:raise ValueError('stale source routing admission')
            manifest=_publish(self.store,manifest,fault=fault)
        return self._successor(manifest)

    def _chunk(self, key, descriptor):
        access = _OBJECT_SCOPE.get()
        if access is not None:
            access.add(self.store.root, descriptor)
        identity = descriptor["sha256"]
        if identity not in self._loaded:
            self._loaded[identity] = _read(self.store.root, descriptor)
        value = self._loaded[identity]
        observe_component_rows(key,identity,value)
        return value

    def _borrow_value(self, name, *, group=None):
        """Borrow ordered JSON for trusted internal read-only checks only.

        Same authenticated chunks and complete ordinal check as value(), with
        no deep copy for a fingerprint/validator that cannot mutate its input.
        Do not expose the returned mutable containers or pass them to a writer.
        No semantic result or cross-request analysis cache is retained here.
        """
        if group is None and name not in self.manifest['groups']:
            from . import definition_owned_program as primary
            if primary.present(self) and name in primary.LEGACY:
                if name=='source_dependency_rows':
                    return [r for d in self.manifest['groups'][primary.PROOFS]['chunks'].values() for r in primary.observations(self,d)]
                units,expressions=primary.interchange(self)
                return units if name=='source_selections' else expressions
        group = self.manifest["groups"][name] if group is None else group
        if group.get('physical_policy'):
            from .definition_physical_policy import full
            return full(self,name,group)
        if name=='source_dependency_rows' and group.get('schema')=='accepted-source-sites-v1':
            from .definition_owned_program import observations
            return [r for d in group['chunks'].values() for r in observations(self,d,name=name,group=group)]
        if group.get('owner_policy_schema'):
            from .definition_physical_policy import interchange
            return interchange(self)
        if group.get('policy_records'):
            from .definition_policy_records import full
            return full(self,name,group)
        if group['kind']=='symbol-program':
            from .source_symbol_program import materialize
            return materialize(self,group)
        if group["kind"] == "value":
            return self._chunk(name, group["object"])
        if group["kind"] == "ordered-list":
            order=order_keys(self.store.root,group)
            if len(order) != len(set(order)) or set(order) != set(group["chunks"]):
                raise ValueError("invalid ordered component index")
            rows = []
            for key in order:
                chunk = group["chunks"][key]
                values = self._chunk(name, chunk)
                if not isinstance(values, list) or len(values) != chunk["count"]:
                    raise ValueError("invalid ordered component count")
                rows.extend(values)
            if len(rows) != group["count"]:
                raise ValueError("incomplete ordered component")
            return rows
        if 'row_identity' in group:
            return control_site_value(group,((k,self._chunk(name,d)) for k,d in group['chunks'].items()))
        rows = [r for d in group["chunks"].values() for r in self._chunk(name, d)]
        rows.sort(key=lambda r: r[0])
        if [r[0] for r in rows] != list(range(group["count"])):
            raise ValueError("component row ordinals are incomplete or duplicated")
        return [r[1] for r in rows]

    def value(self, name):
        borrowed = self._borrow_value(name)
        if name not in self.manifest['groups']:return copy.deepcopy(borrowed)
        if self.manifest["groups"][name]["kind"] in ("value","symbol-program") or self.manifest['groups'][name].get('owner_policy_schema'):
            return copy.deepcopy(borrowed)
        return [copy.deepcopy(row) for row in borrowed]

    def _iter_rows(self, name):
        """Borrow flat read-only rows for internal checks, in unspecified order.

        Uses the same authenticated immutable components as value(), retaining
        its complete/unique ordinal check without copying every field. Public
        value() still returns independent mutable copies. No derived index or
        persisted authority is added.
        """
        if name not in self.manifest['groups']:
            for row in self._borrow_value(name):yield MappingProxyType(row)
            return
        group = self.manifest["groups"][name]
        if group.get('policy_records') or group.get('physical_policy'):
            for row in self._borrow_value(name):yield MappingProxyType(row)
            return
        if group["kind"] == "value":
            rows = self._chunk(name, group["object"])
            if not isinstance(rows, list):
                raise ValueError("row iteration requires a current list")
            for row in rows:
                yield MappingProxyType(row)
            return
        if group["kind"] == "ordered-list":
            for row in self._borrow_value(name):
                yield MappingProxyType(row)
            return
        if group["kind"] != "paged-list":
            raise ValueError("unrecognized current definition representation")
        if 'row_identity' in group:
            for row in self._borrow_value(name):yield MappingProxyType(row)
            return
        count = group["count"]
        seen = bytearray(count)
        found = 0
        for descriptor in group["chunks"].values():
            for ordinal, row in self._chunk(name, descriptor):
                if (
                    type(ordinal) is not int
                    or not 0 <= ordinal < count
                    or seen[ordinal]
                ):
                    raise ValueError(
                        "component row ordinals are incomplete or duplicated"
                    )
                seen[ordinal] = 1
                found += 1
                yield MappingProxyType(row)
        if found != count:
            raise ValueError("component row ordinals are incomplete or duplicated")

    def authenticate_objects(self, *, definitions_only=False):
        from .definition_routine_index import verify
        verify(self)
        total = 0
        groups=self.manifest['groups']
        for name,group in groups.items():
            if hasattr(groups,'dependency_identity'):groups.dependency_identity(name,verify=True)
            if definitions_only and group['path'][0] in {'legacy_audit','predicate_reviews'}:
                # Optional audit is not an input to the emitter. Explicit
                # full snapshot verification still authenticates this object.
                continue
            refs = (
                [group["object"]]
                if group["kind"] == "value"
                else group["chunks"].values()
            )
            for descriptor in refs:
                total += _read(self.store.root, descriptor, parse=False)
            order=order_object(group)
            if order is not None:total+=_read(self.store.root,order,parse=False)
        return total

    def _successor(self, manifest):
        """Own a new facade without scanning either complete chunk inventory.

        Shared request resources already own authenticated parsed pages. A
        successor need not copy a second per-view inventory to retain them.
        """
        child = CurrentDefinitions(self.store, manifest, self.original)

        # Parsed pages are request-owned/disposable. Do not walk both complete
        # metadata inventories merely to retain a handful of loaded rows.
        return child

    def document(self):
        """Full materialization is explicit, for export/wider analysis only."""
        self.authenticate_objects()
        document = copy.deepcopy(self.manifest["header"])
        from . import definition_owned_program as owned_program
        for name, group in self.manifest["groups"].items():
            if name in (owned_program.GROUP,owned_program.PROOFS):continue
            if group.get('owner_policy_schema'):continue
            target = document
            for part in group["path"][:-1]:
                target = target.setdefault(part, {})
            target[group["path"][-1]] = (copy.deepcopy(self._chunk(name,group['object']))
                if name=='source_dependencies' and 'source_dependency_rows' in self.manifest['groups'] else self.value(name))
        owned_program.project_interchange(self,document)
        from . import definition_physical_policy as physical
        if self.manifest['groups'].get(physical.GROUP,{}).get('owner_policy_schema'):
            if not self.manifest['groups'][physical.GROUP].get('namespace_only'):
                document[physical.GROUP]=physical.interchange(self,policy=document['policy'])
            physical.project_dependency_header(self,document)
        from .definition_policy_records import project_document
        project_document(self,document)
        document["admission_policy_sha256"] = dc.sha(dc.canonical(document["policy"]))
        document["source_definition_admission_sha256"] = dc.sha(
            dc.canonical(
                {
                    k: document[k]
                    for k in (
                        "source_globals",
                        "source_selections",
                        "source_presentation",
                    )
                }
            )
        )
        from amiga_reversing.tools import definition_expression_ownership as eo

        eo.validate_document(document)
        return dc.seal(document)

    def _fresh_export_subject(self, original):
        # A pinned export may target an older revision, never silently HEAD.
        # Authenticate its immutable manifest and every component, not history.
        from . import definition_root_selection as selection
        if self.root_binding is not None and selection.indexed(self.store.root):
            if self._prepared_root:
                if self._prepared_frame() is not _resources.current():raise ValueError('prepared root producer expired')
                raw=selection.read_snapshot(self.store.root,self.root_binding)
            else:_,raw=selection.read_committed(self.store.root,self.root_binding)
            manifest=json.loads(raw)
        else:manifest=json.loads(self.store.path(self.revision).read_bytes())
        from .definition_group_index import record
        if manifest != record(self.manifest) or manifest != dc.seal(manifest):
            raise ValueError("component manifest changed during export")
        return _authenticate(manifest["header"], original,tool_authority=self.tool_authority)

    def _source_snapshot(self, original):
        """Private, isolated DTO input, not a resealed legacy checkpoint.

        Each JSON component is freshly authenticated and parsed exactly once.
        Values belong to this call: do not borrow the interactive view's mutable
        Python objects. The native renderer gets the same explicit definitions.
        """
        raw = self._fresh_export_subject(original)
        document = dict(self.manifest["header"])
        from . import definition_owned_program as owned_program
        for group in self.manifest["groups"].values():
            if group['path'][0]==owned_program.GROUP:continue
            if group['path'][0]==owned_program.PROOFS:
                for descriptor in group['chunks'].values():_read(self.store.root,descriptor,parse=False)
                continue
            if group['path'][0] in {'legacy_audit','predicate_reviews'}:
                # Optional migration compatibility, not source or a release
                # dependency. Its own reader authenticates it when requested.
                continue
            if group["path"][0] in {"source_type_inputs",'source_routine_boundaries','source_dependencies','source_scope_epoch'} or group["path"] in (["record_projection_inputs"], ["source_policy_inputs"], ["review_notes"]):
                # Analysis/edit observations are not emitter inputs. Still
                # authenticate their bytes; do not parse them for export.
                for row in ([group['object']] if group['kind']=='value' else group['chunks'].values()):
                    _read(self.store.root,row,parse=False)
                order=order_object(group)
                if order is not None:_read(self.store.root,order,parse=False)
                continue
            if group.get('physical_policy'):
                from .definition_physical_policy import full
                value=copy.deepcopy(full(self,'/'.join(group['path']),group,fresh=True))
            elif group.get('policy_records'):
                from .definition_policy_records import full
                value=copy.deepcopy(full(self,'/'.join(group['path']),group,fresh=True))
            elif group['kind']=='symbol-program':
                from .source_symbol_program import materialize
                value=materialize(self,group)
            elif group["kind"] == "value":
                value = _read(self.store.root, group["object"])
            elif group["kind"] == "ordered-list":
                order=order_keys(self.store.root,group)
                if len(order) != len(set(order)) or set(order) != set(group["chunks"]):
                    raise ValueError("invalid ordered component index")
                value = []
                for key in order:
                    descriptor = group["chunks"][key]
                    rows = _read(self.store.root, descriptor)
                    if len(rows) != descriptor["count"]:
                        raise ValueError("invalid ordered component count")
                    value.extend(rows)
                if len(value) != group["count"]:
                    raise ValueError("incomplete ordered component")
            elif 'row_identity' in group:
                value=control_site_value(group,((k,_read(self.store.root,d)) for k,d in group['chunks'].items()))
            elif group["kind"] == "paged-list":
                rows = [
                    r
                    for d in group["chunks"].values()
                    for r in _read(self.store.root, d)
                ]
                rows.sort(key=lambda r: r[0])
                if [r[0] for r in rows] != list(range(group["count"])):
                    raise ValueError(
                        "component row ordinals are incomplete or duplicated"
                    )
                value = [r[1] for r in rows]
            else:
                raise ValueError("unknown component representation")
            if group['path']==['policy','custom_structs'] and group.get('scope_keys')=='name' and any(
                    'references' in descriptor for descriptor in group['chunks'].values()):
                if not group.get('policy_records') and group!=_group_identity(group['path'],value,policy_records=False):
                    raise ValueError('type reference index differs from current definitions')
            target = document
            for part in group["path"][:-1]:
                target = target.setdefault(part, {})
            target[group["path"][-1]] = value
        owned_program.project_interchange(self,document,dependencies=False)
        from .definition_policy_records import project_document
        project_document(self,document)
        document["revision"] = self.revision
        views=[v for v in document.get('source_routine_inputs',[]) if 'entry_definition' in v]
        if views:
            # Accepted input lookup ownership is an emitter validation input;
            # unrelated optional diagnostic payload remains outside this DTO.
            from .definition_policy_records import entry_lookup_provenance
            document['source_dependencies']=entry_lookup_provenance(self,views,fresh=True)
        dc.validate_definition_rows(document, raw)
        from amiga_reversing.tools import definition_expression_ownership as eo

        eo.validate_document(document)
        return document, raw

    def record_array_projection(self, *, section, start, end, struct_name, array_count):
        """Bounded read-only planning, never dependency-closed edit admission.

        One-time migration binds the observations to exact component references.
        A semantic component edit invalidates that affinity. Version 2 excludes
        only entry comments; source/input/tool checks remain. No whole-document
        materialization or analysis is needed for these immutable queries.
        """
        from amiga_reversing.tools import definition_record_dependencies as rd

        self._fresh_export_subject(self.original)
        if "record_projection_inputs" not in self.manifest[
            "groups"
        ] or self.manifest.get("record_projection_affinity") != _record_input_affinity(
            self.manifest
        ):
            raise ValueError("stale or missing record projection affinity")
        index = self.value("record_projection_inputs")
        result = rd.select_owner_candidates(
            index,
            member_size=len(self.raw),
            section=section,
            start=start,
            end=end,
            struct_name=struct_name,
        )
        records = self.value("policy/custom_structs")
        matched = [r for r in records if r["name"] == struct_name]
        if (
            len(matched) != 1
            or type(array_count) is not int
            or not 0 <= array_count <= 65535
        ):
            raise ValueError("unproved record type/count")
        size = matched[0]["size"]
        if not size or (array_count and size * array_count != end - start):
            raise ValueError("record owner/count/stride mismatch")
        queries = [
            {**use["input"], "array_count": array_count} for use in result["candidates"]
        ]
        decoder, _ = _pin_decoder(self.manifest["header"]["backend_sha256"])
        result["projections"] = rd.project(
            {"custom_structs": records}, struct_name, queries, dll=decoder
        )
        result["revision"] = self.revision
        result["latest_head_claimed"] = False
        result["semantic_analysis_runs"] = 0
        self._fresh_export_subject(self.original)
        return result

    def edit_session(self):
        """Explicit review lane; semantic preparation is lazy and separately timed."""
        from amiga_reversing.tools.definition_edit_session import RecordEditSession

        return RecordEditSession(self)

    def set_routine_source_inputs(
        self,
        *,
        start,
        end,
        enabled_registers=None,
        from_call=None,
        entry_context=None,
        expected_revision,
        fault=None,
    ):
        """Scoped scalar source-input view; not a global value/alias edit."""
        from amiga_reversing.tools.definition_routine_inputs import save

        return save(
            self,
            start=start,
            end=end,
            enabled_registers=enabled_registers,
            from_call=from_call,
            entry_context=entry_context,
            expected_revision=expected_revision,
            fault=fault,
        )

    def reset_routine_source_inputs(self, *, start, expected_revision, fault=None):
        from amiga_reversing.tools.definition_routine_inputs import save

        return save(
            self,
            start=start,
            reset=True,
            expected_revision=expected_revision,
            fault=fault,
        )

    def bind_record_view(
        self, *, producer, end, struct_name, count, expected_revision, fault=None
    ):
        """Review lane: locally derived source-input typing, not global type flow."""
        from amiga_reversing.tools.definition_record_view import save

        return save(
            self,
            producer=producer,
            end=end,
            struct_name=struct_name,
            count=count,
            expected_revision=expected_revision,
            fault=fault,
        )

    def remove_record_view(self, *, producer, expected_revision, fault=None):
        from amiga_reversing.tools.definition_record_view import save

        return save(
            self,
            producer=producer,
            expected_revision=expected_revision,
            remove=True,
            fault=fault,
        )

    def record_dependency_scope(self, *, start, end, struct_name):
        from amiga_reversing.tools.definition_record_dependencies import (
            dependency_scope,
        )

        return dependency_scope(
            self, self.original, start=start, end=end, struct_name=struct_name
        )

    def update_review_note(self,note_id,expected,replacement,*,objects):
        """Compare one current note, preserving unrelated live state atomically."""
        from amiga_reversing.disasm import restoration_current_notes as notes
        with self.store._lock(exclusive=True):
            head=self.store._head_unlocked()
            live=CurrentDefinitions.open(self.store,self.original,revision=head)
            if live.manifest['header']!=self.manifest['header']:
                raise ValueError('note owner/input binding changed')
            # A source change during preflight cannot silently re-anchor a note.
            if any(live.manifest['groups'].get(k)!=self.manifest['groups'].get(k)
                   for k in ('source_selections','accepted_source_program','source_globals/labels')):
                raise ValueError('stale note source scope; refresh and retry')
            group=live.manifest['groups'].get(notes.GROUP)
            if group is not None and (group['kind']!='ordered-list' or group.get('scope_keys')!='note_id'):
                raise ValueError('incompatible current note component')
            descriptor=group['chunks'].get(note_id) if group else None
            values=live._chunk(notes.GROUP,descriptor) if descriptor else []
            if len(values)>1 or (values[0] if values else None)!=expected:
                raise ValueError('conflicting_undo_or_note_write: preserve current note and refresh')
            if replacement is not None and replacement.get('binding')!=notes.binding(live):
                raise ValueError('review-note owner/input mismatch')
            chunks=dict(group['chunks']) if group else {}
            if replacement is None:chunks.pop(note_id,None)
            else:
                chunks[note_id]={**_put(self.store.root,[replacement]),'count':1,
                    'start':replacement['addr'],'end':replacement.get('end',replacement['addr'])}
            from .definition_group_index import MetadataMap
            if not isinstance(live.manifest['groups'], MetadataMap):
                raise ValueError('legacy owner metadata requires explicit migration')
            replacement_group=({'path':[notes.GROUP],'kind':'ordered-list','scope_keys':'note_id',
                'order':sorted(chunks),'chunks':chunks,'count':len(chunks)} if chunks else None)
            groups=live.manifest['groups'].changed({notes.GROUP:replacement_group} if chunks else {},
                () if chunks else (notes.GROUP,))
            authenticated=objects.bind_publication(self.store.root)
            manifest=_publish(self.store,{**live.manifest,'groups':groups})
        result=live._successor(manifest)
        result.commit_profile={'semantic_analysis_runs':0,'whole_document_materialized':False,
            'changed_note_components':1,'authenticated_component_bytes':authenticated,
            'effective_parent_revision':live.revision}
        return result

    def replace_comment(self, *, offset, text, expected_revision, fault=None):
        from .definition_comment_edit import edit
        return edit(self,offset=offset,text=text,expected_revision=expected_revision,
                    operation='replace',fault=fault)

    def add_comment(self, *, offset, text, expected_revision, fault=None):
        from .definition_comment_edit import edit
        return edit(self,offset=offset,text=text,expected_revision=expected_revision,
                    operation='add',fault=fault)

    def remove_comment(self, *, offset, expected_revision, fault=None):
        from .definition_comment_edit import edit
        return edit(self,offset=offset,text=None,expected_revision=expected_revision,
                    operation='remove',fault=fault)

    @contextlib.contextmanager
    def _native_scope(self):
        """Carry this immutable revision's explicit tool custody to consumers."""
        if self.tool_authority is None:
            yield
            return
        from .definition_resources import operation
        with operation() as frame:
            frame.bind_tool_authority(self.tool_authority)
            dc.cb.native_backend_identity(dc.ROOT)
            yield

    def view(self):
        with self._native_scope():
            return ComponentView(self)

    def prepare_update(self, document, *, ignore_groups=(), remove_groups=(), compose_groups=(), objects=None, owned_bodies=None, accepted_preimage=None):
        """Prepare changed immutable objects off the writer lock.

        The full read set is conservative. Only explicitly lexical/disposable
        groups may move concurrently; publication rechecks everything else.
        This consumes accepted decisions, never an analyser cache or a journal.
        Authored comments may also be changed by this transaction: retain the
        proposed delta and compose exact comment cells at publication. This
        does not admit concurrent movement of any semantic/source dependency.
        """
        allowed_removals={'record_projection_inputs', 'source_policy_inputs'}
        source_inverse=False
        if 'source_routine_inputs' in remove_groups:
            from . import definition_owned_program as primary,definition_expression_ownership as ownership
            if not primary.present(self) or 'source_globals/symbol_program' in self.manifest['groups']:
                raise ValueError('entry inverse needs its accepted named source authority')
            before=self.document();model=ownership.Transaction(self)
            ownership.validate_document(document)
            if any(document.get(k) for k in (*ownership.VIEW_GROUPS,ownership.GROUP)):
                raise ValueError('entry inverse retains source ownership')
            if (document['source_globals']['expressions']!=model.baseline or
                    any(document[k]!=before[k] for k in ('policy','definitions','source_presentation')) or
                    any(document['source_globals'][k]!=v for k,v in before['source_globals'].items() if k!='expressions')):
                raise ValueError('entry inverse changed non-owned dependencies')
            units={u['source_offset']:u for u in document['source_selections'] if u['section_index']==0}
            for view in model.view_groups['source_routine_inputs']:
                if [units[k] for k in sorted(units) if view['start']<=k<view['end']]!=view['base_units']:
                    raise ValueError('entry inverse does not restore accepted source')
            restored={u['source_offset']:u for view in model.view_groups['source_routine_inputs'] for u in view['base_units']}
            expected=[restored.get(u['source_offset'],u) if u['section_index']==0 else u for u in before['source_selections']]
            if document['source_selections']!=expected:raise ValueError('entry inverse changed unowned source')
            allowed_removals.update(ownership.VIEW_GROUPS);allowed_removals.add(ownership.GROUP)
            source_inverse=True
        if 'source_expression_ownership' in remove_groups and not source_inverse:
            from . import definition_region_storage as regions,definition_routine_inputs as routines
            before=self.document()
            from .definition_expression_ownership import validate_document
            validate_document(before)
            expected=regions.context_definitions(before)
            actual=document.get(routines.GROUP,[])
            identity=lambda rows:[{k:r[k] for k in ('schema','start','end','request','dependencies')} for r in rows]
            if not expected or identity(expected)!=identity(actual):
                raise ValueError('accepted context intent changed during ownership retirement')
            routines.validate_call_contexts(document)
            allowed_removals.add('source_expression_ownership')
        if (set(ignore_groups) - {'policy/entry_comments', 'record_projection_inputs', 'review_notes'} or
                set(remove_groups) - allowed_removals):
            raise ValueError('semantic dependencies cannot be ignored or removed')
        compose_groups=frozenset(compose_groups)
        if compose_groups-{'policy/entry_comments'} or compose_groups & (set(ignore_groups)|set(remove_groups)):
            raise ValueError('only authored comment cells may compose during wider preparation')
        if objects is not None:
            from .definition_resources import current as resource_frame
            if objects is not _OBJECT_SCOPE.get() or objects.root!=self.store.root or resource_frame() is None:
                raise ValueError('prepared publication needs its active object and resource scope')
            objects.publication_frame=resource_frame()
        dc.validate(document, self.original)
        from . import source_symbol_program as symbols,definition_type_scopes as type_scopes
        canonical=symbols.present(document)
        rederive_scopes=canonical or 'source_scope_epoch' in self.manifest['groups']
        retired_proofs=set()
        fresh_types=fresh_routines=None
        proof_work=None
        if rederive_scopes:
            if canonical:symbols.validate(document,self.raw)
            if accepted_preimage is not None:
                if canonical:raise ValueError('owned raw proof replacement cannot certify a symbol program')
                fresh_types,fresh_routines,owned_routines,proof_work=type_scopes.capture_owned_binding(
                    self,accepted_preimage,document,self.raw)
                # The selected producer owns complete replacements for these
                # roots. Preserve every unrelated proof byte-for-byte, even
                # when its old dependency guard will now conservatively fail.
                types={**document.get('source_type_inputs',{}),**fresh_types}
                routines={k:v for k,v in document.get('source_routine_boundaries',{}).items() if k not in owned_routines}
                routines.update(fresh_routines)
                retired_proofs={type_scopes.ROUTINES+k for k in owned_routines-fresh_routines.keys()}
            else:
                fresh=type_scopes.capture(symbols.resolved(document) if canonical else document,self.raw,canonical_output=canonical)
                fresh_types={k:v for k,v in fresh.items() if k!='__routines__'}
                fresh_routines=fresh.get('__routines__',{})
                types,routines=fresh_types,fresh_routines
                expected_proofs={type_scopes.PREFIX+name for name in types} | {type_scopes.ROUTINES+key for key in routines}
                retired_proofs={name for name in self.manifest['groups'] if name.startswith((type_scopes.PREFIX,type_scopes.ROUTINES)) and name not in expected_proofs}
            document={**document,'source_type_inputs':types,'source_routine_boundaries':routines,
                'source_scope_epoch':{'schema':'accepted-routine-scope-epoch-v1',
                    'admitted_entry_inputs':dc.sha(dc.canonical(document['policy'].get('entry_register_seeds',[])))}}
        if ('source_globals/identifier_contract' in self.manifest['groups'] and
                document.get('source_globals',{}).get('identifier_contract') is None):
            if not canonical:raise ValueError('identifier contract cannot be dropped')
            retired_proofs.add('source_globals/identifier_contract')
        from amiga_reversing.disasm import restoration_owner_definitions as owners
        owners.validate(document)
        if any(document.get(key) != value for key, value in self.manifest['header'].items()):
            raise ValueError('semantic update changed immutable subject binding')
        from . import definition_owned_program as owned_program
        from . import definition_physical_policy as physical
        use_owned=canonical or owned_program.present(self) and physical.source_cells_eligible(document)
        changes = {}
        if owners.GROUP in document and owners.GROUP not in self.manifest['groups']:
            changes[owners.GROUP] = _group(self.store.root, [owners.GROUP], document[owners.GROUP])
        if 'source_dependencies' in document and 'source_dependencies' not in self.manifest['groups']:
            changes['source_dependencies'] = _group(self.store.root, ['source_dependencies'], document['source_dependencies'])
        # Definitions may add a previously empty policy field. Never silently
        # drop it just because admission omitted the empty component.
        existing = self.manifest['groups']
        for family in ('policy', 'definitions', 'source_globals'):
            for field, value in document[family].items():
                name = family+'/'+field
                if use_owned and name in owned_program.LEGACY:continue
                if name not in existing and name not in ignore_groups and name not in remove_groups:
                    changes[name] = _group(self.store.root, [family, field], value,control_sites=canonical)
        from . import definition_expression_ownership as expression_ownership
        for name in (*expression_ownership.VIEW_GROUPS,expression_ownership.GROUP):
            if name in document and name not in existing:
                expression_ownership.validate_document(document)
                changes[name]=_group(self.store.root,[name],document[name])
        for name, group in self.manifest['groups'].items():
            if name in {owned_program.GROUP,owned_program.PROOFS} or use_owned and name in owned_program.LEGACY:continue
            # The keyed authority is produced below from accepted definitions.
            # Its cold independent-assertion projection can disappear when the
            # last layout is removed; that does not retract source ownership or
            # make the projection another writable authority.
            if name==physical.GROUP and physical.authority_present(group):continue
            if name in ignore_groups or name in remove_groups or name in retired_proofs:
                continue
            if accepted_preimage is not None and (
                    name.startswith(type_scopes.PREFIX) and name.removeprefix(type_scopes.PREFIX) not in fresh_types or
                    name.startswith(type_scopes.ROUTINES) and name.removeprefix(type_scopes.ROUTINES) not in fresh_routines):
                # Complete unchanged proof objects are already the durable
                # authority. Neither reopen nor rebind unrelated proof rows.
                continue
            value = document
            for part in group['path']:
                value = value[part]
            if name=='source_dependencies' and ('source_dependency_rows' in self.manifest['groups'] or use_owned):
                value={k:v for k,v in value.items() if k!='rows'}
                old_value=self._chunk(name,group['object'])
            else:old_value=self.value(name)
            if group['path'] in (["policy"], ["definitions"], ["source_globals"]) and old_value == {}:
                # Empty root markers preserve containers; their child fields
                # remain independent definitions (including ignored lanes).
                continue
            if value != old_value:
                changes[name] = _group(self.store.root, group['path'], value,control_sites=canonical)
        if 'source_scope_epoch' in self.manifest['groups'] and document['policy'].get('entry_register_seeds',[])!=self.value('policy/entry_register_seeds'):
            # Wider reconciliation may introduce escaping consumers/callers.
            # Only the bounded routine writer can preserve the prior closure.
            changes['source_scope_epoch']=_group(self.store.root,['source_scope_epoch'],{
                'schema':'accepted-routine-scope-epoch-v1','admitted_entry_inputs':dc.sha(dc.canonical(document['policy'].get('entry_register_seeds',[])))})
        if use_owned:
            if owned_bodies is None:raise ValueError('canonical publication needs the actual owned native body output')
            changes[owned_program.GROUP]=owned_program.layout(document,lambda v:_put(self.store.root,v),owned=owned_bodies)
            changes[owned_program.PROOFS]=owned_program.dependency_layout(document,lambda v:_put(self.store.root,v))
            retired_proofs.update(set(self.manifest['groups']) & owned_program.LEGACY)
        from . import definition_physical_policy as physical
        effective=self.manifest['groups'].proposed(changes,removed=set(remove_groups)|retired_proofs)
        # Admission and validation must see the same primary indexed records
        # that publication will install, including freshly produced labels.
        changes={name:effective[name] for name in changes}
        admission=physical.admit(self.store.root,document,effective,owned_bodies=owned_bodies,
            admit_source_frontier=physical.authority_present(self.manifest['groups'].get(physical.GROUP)))
        changes.update(admission)
        retired_proofs.update(admission.removed)
        for name in admission.removed:changes.pop(name,None)
        if rederive_scopes:
            from . import definition_policy_records as policies
            from .definition_policy_records import admit
            effective=self.manifest['groups'].proposed(changes,removed=set(remove_groups)|retired_proofs)
            changes.update(admit(self.store.root,effective))
            # Bind newly solved proofs to the exact staged primary definitions.
            proposed=self.manifest['groups'].proposed(changes,removed=set(remove_groups)|retired_proofs)
            dependency=type_scopes.dependencies(proposed)
            for name,record in fresh_types.items():
                key=type_scopes.PREFIX+name
                record=policies.bind_proof(record,proposed)
                record={**record,'dependencies':policies.proof_dependencies(record,dependency),
                        'incoming_type_dependencies':type_scopes.incoming_type_dependencies(proposed,name)}
                changes[key]=_group(self.store.root,['source_type_inputs',name],record)
            for key,record in fresh_routines.items():
                record=policies.bind_proof(record,proposed)
                changes[type_scopes.ROUTINES+key]=_group(self.store.root,['source_routine_boundaries',key],{**record,'dependencies':policies.proof_dependencies(record,dependency)})
        if canonical:
            from .definition_control_regions import admit_boundaries
            proposed=self.manifest['groups'].proposed(changes,removed=set(remove_groups)|retired_proofs)
            changes.update(admit_boundaries(self.store.root,document,self.raw,proposed))
        if rederive_scopes and (canonical or any(record.get('region_storage') for record in document['source_routine_boundaries'].values())):
            from . import definition_region_storage as regions
            expressions='source_globals/expressions'
            if not use_owned:
                changes[expressions]=regions.partition_expressions(self.store,document,
                    changes.get(expressions,self.manifest['groups'][expressions]))
            proposed=self.manifest['groups'].proposed(changes,removed=set(remove_groups)|retired_proofs)
            bound=regions.bind_admission(self.store,{**self.manifest,'groups':proposed},
                **({'proof_keys':{type_scopes.ROUTINES+k for k in fresh_routines}} if accepted_preimage is not None else {}))['groups']
            changes.update({name:bound[name] for name in bound.changed_keys(proposed)})
        # Conservative wider preparation shares publication, not a second
        # exact-parent writer. Full authentication remains explicit here.
        prepared = ScopedComponentUpdate(self, changes,
            {name:group for name,group in self.manifest['groups'].items() if name not in set(ignore_groups)|compose_groups},
            inventory_ignored=frozenset(ignore_groups)|compose_groups,removed=frozenset(remove_groups)|retired_proofs,
            compose=bool(compose_groups),objects=objects)
        prepared.owned_proof_work=proof_work
        return prepared


def root_metadata(manifest):
    return {key:value for key,value in manifest.items() if key not in {'groups','revision','routine_attribution_index'}}



class _ProofOwnerReference:
    """A strong request-owned reference, never a persisted hash or cache key.

    Immutable page ownership makes eviction safe; an owned mutable set binds
    its mutation version separately. Other mutable envelopes still bind by
    value. Every consumed backing file remains in the final guard.
    """
    __slots__=("_owner",)
    def __init__(self,owner):object.__setattr__(self,"_owner",owner)
    def __setattr__(self,*args):raise TypeError("immutable publication reference")
    def __delattr__(self,*args):raise TypeError("immutable publication reference")
    def __hash__(self):return id(self._owner)
    def __eq__(self,other):return type(other) is type(self) and self._owner is other._owner


def _publication_identity(value):
    """Exact request inputs; indexed values bind roots without enumerating them."""
    from .definition_group_index import MetadataMap
    if type(value) is _OwnedObjectSet:
        return ("owned-object-set",_ProofOwnerReference(value),value._version)
    if type(value) in (_resources.FrozenDict,_resources.FrozenList) and getattr(value,"_proof_frozen",False):
        return ("immutable-page",_ProofOwnerReference(value))
    if isinstance(value, MetadataMap):
        if value.index.legacy is not None:raise TypeError('legacy index requires full verification')
        return ('metadata', str(value.root), str(value.index.root), value.groups,
                _publication_identity(value.descriptor), value.index.domain, value.index.typed)
    if type(value).__module__==__package__+'.definition_append_current':
        # The append view is an immutable primary root, not an unsupported
        # mutable manifest. Bind its physical generation and canonical owner;
        # logical equality cannot substitute a different committed packing.
        from .definition_append_current import Groups,Extent
        if type(value) is Groups:
            current=value.current
            current.store._owned(current.tree)
            current.store._frame()
            root=('extent',current.tree.wire().hex()) if isinstance(current.tree,Extent) else ('prepared',_ProofOwnerReference(current.tree))
            return ('append-groups',str(current.store.data.absolute()),current.owner,root)
    if isinstance(value, dict):
        return ('dict', frozenset((_publication_identity(k), _publication_identity(v)) for k,v in value.items()))
    if isinstance(value, (list,tuple)):
        return ('list' if isinstance(value,list) else 'tuple', tuple(_publication_identity(v) for v in value))
    if isinstance(value, (set,frozenset)):
        return ('set', frozenset(_publication_identity(v) for v in value))
    if value is None or type(value) in (str,int,bool):
        return (type(value).__name__,value)
    raise TypeError('publication input has no immutable identity')


class _PublicationProof:
    """One commit's verified logical result, never bytes or cross-request state.

    Opaque callbacks keep the existing under-lock verification. A known pure
    dependency guard explicitly binds all of its captured semantic inputs.
    Authentication of consumed/written bytes and final HEAD remain separate.
    """
    def __init__(self, frame):
        self.frame=frame;self.logical=self.ownership=self.staged=None
        self.parent=self.parent_claim=self.head_binding=None
        self.profile=dict(logical_proof_derivations=0,logical_proof_reuses=0,
                          ownership_proof_derivations=0,ownership_proof_reuses=0)

    def _live_frame(self):
        from .definition_resources import current
        if current() is not self.frame:
            raise ValueError('publication proof resource scope ended; refresh and retry')

    def binding(self, update, live):
        self._live_frame()
        guard=update.reconcile
        inputs=getattr(guard,'publication_inputs',None) if guard is not None else None
        access=update.objects
        from .definition_physical_policy import source_result_identity
        try:
            return (str(update.base.store.root),getattr(update.base.store,'owner',None),
                    str(update.base.original),str(live.original),
                    _publication_identity(update.base.manifest),_publication_identity(live.manifest),
                    _publication_identity(update.changes),_publication_identity(update.expected),
                    _publication_identity(update.removed),_publication_identity(update.inventory_ignored),
                    update.compose,getattr(update,'derived_source_authority',False),
                    source_result_identity(getattr(update,'source_results',())),guard,_publication_identity(inputs),
                    None if access is None else (str(access.root),getattr(access,'publication_frame',None),_publication_identity(access.consumed),_publication_identity(access.written)))
        except TypeError:
            return None

    def bind_parent(self, parent, head):
        """Operation-owned exact participant, separate from logical result key.

        No capability is inferred from logical equality. Parent/header bytes and
        selected objects remain in the same frame's final authentication set.
        Old plain HEAD callers keep their existing full verification path.
        """
        self._live_frame()
        pin=getattr(parent,'root_binding',None)
        if pin is None or head is None:return
        # A prepared facade may predate this commit's resource frame. Enrol
        # its exact root and actual original/tool inputs, not just its logical
        # key, before borrowing it. The final publisher reauthenticates these
        # bytes; no fresh semantic facade or family derivation is required.
        _,binding=parent.store.read_root(pin)
        if binding!=pin:raise ValueError('prepared exact root differs; refresh and retry')
        raw=_authenticate(parent.manifest['header'],parent.original,tool_authority=parent.tool_authority)
        if raw!=parent.raw:raise ValueError('prepared original differs; refresh and retry')
        self.parent=parent
        self.parent_claim=(pin.revision,pin.snapshot,str(parent.original),id(parent.raw))
        self.head_binding=_resources.freeze(head)

    def prepared_parent(self):
        self._live_frame()
        if self.parent is None:return None
        pin=getattr(self.parent,'root_binding',None)
        actual=None if pin is None else (pin.revision,pin.snapshot,str(self.parent.original),id(self.parent.raw))
        if actual!=self.parent_claim:raise ValueError('prepared exact parent changed; refresh and retry')
        return self.parent

    def require_changes(self, access, groups, changes):
        self._live_frame()
        try:key=(_publication_identity(groups),_publication_identity(changes),
                 str(access.root),_publication_identity(access.consumed),_publication_identity(access.written))
        except TypeError:key=None
        if key is not None and key==self.ownership:
            self.profile['ownership_proof_reuses']+=1
            return
        access.require_changes(groups,changes)
        self.profile['ownership_proof_derivations']+=1
        self.ownership=key

    def reusable(self, update):
        return update.reconcile is None or getattr(update.reconcile,'publication_inputs',None) is not None

    @staticmethod
    def physical_root(manifest):
        pin=getattr(manifest,'root_pin',None)
        plan=getattr(manifest,'selection_plan',None)
        return (None if pin is None else (pin.revision,pin.snapshot),
                None if plan is None else (_publication_identity(plan.before),_publication_identity(plan.after)))

    def require_logical(self, update, live):
        self._live_frame()
        if not self.reusable(update) or self.logical is None or self.logical[0]!=self.binding(update,live):
            raise ValueError('prepared logical certificate changed; refresh and retry')
        self.profile['logical_proof_reuses']+=1

    def bind_stage(self, update, live, manifest, objects):
        key=self.binding(update,live)
        self.staged=(key,_publication_identity(manifest),_publication_identity(objects.consumed),_publication_identity(objects.written),self.physical_root(manifest)) if key is not None else None

    def check_stage(self, update, live, manifest, objects):
        if self.staged is None:return
        actual=(self.binding(update,live),_publication_identity(manifest),_publication_identity(objects.consumed),_publication_identity(objects.written),self.physical_root(manifest))
        if actual!=self.staged:
            raise ValueError('prepared publication inputs changed; refresh and retry')

class ScopedComponentUpdate:
    """Sparse publication of native-reconciled source decisions on a read set.

    A request may supply its consumed/written object set. Other callers retain
    complete authentication; full export/verification never uses this scope.
    """
    def __init__(self, base, changes, expected, *, objects=None, inventory_ignored=None, reconcile=None, removed=(), fault=None, compose=False, _restore_prior=None, _source_proof=None, _source_results=()):
        from .definition_physical_policy import reconcile_changes,GROUP as authority_group
        explicit_authority=authority_group in changes
        self.source_results=tuple(_source_results)
        changes=reconcile_changes(base,changes,frozenset(removed),source_results=self.source_results)
        self.derived_source_authority=not explicit_authority and authority_group in changes
        self.base, self.changes, self.expected = base, changes, expected
        self.objects = objects
        self.inventory_ignored = inventory_ignored
        self.reconcile = reconcile
        self.compose = compose or reconcile is not None
        self.fault = fault
        self.removed = frozenset(removed)
        if self.removed & self.changes.keys():
            raise ValueError("conflicting group replacement and retraction")
        from .source_identifier_records import validate_changes
        validate_changes(base,changes,self.removed,restore_prior=_restore_prior)
        from .source_symbol_program import validate_changes as validate_symbol_changes
        validate_symbol_changes(base,changes,self.removed,restore_prior=_restore_prior,proof=_source_proof,protection=(expected,reconcile))

    @staticmethod
    def publish_records(current,batch,materializer,*,backend="components"):
        """One logical handoff; default physical encoding remains downstream."""
        if getattr(current.store,"backend",None)=="append-first":
            return current.publish_batch(batch)
        if backend!="components":raise ValueError("append primary publisher is not installed; no storage fallback")
        return batch.consume(current,materializer)

    @classmethod
    def restore(cls, current, prior, expected, *, ignored=()):
        """Restore accepted component decisions, authenticating changed objects.

        This is an exact semantic inverse; dependency composition stays with
        the ordinary solver when another semantic owner has moved. Group
        additions can retract, but other root metadata must still match.
        """
        if prior.manifest['header'] != current.manifest['header']:
            raise ValueError('inverse immutable subject differs')
        groups=current.manifest['groups']; previous=prior.manifest['groups']
        if root_metadata(prior.manifest)!=root_metadata(current.manifest):
            raise ValueError('scoped inverse root metadata differs')
        # The accepted prior root already owns a complete inverse. Compare
        # primary changed paths, not every unrelated family/owner record.
        names=(groups.changed_keys(previous) if hasattr(groups,'changed_keys') else groups.keys()|previous.keys())
        names=set(names)-set(ignored)
        removed={name for name in names if name not in previous}
        changes={name:previous[name] for name in names if name in previous and previous[name]!=groups.get(name)}
        access=ObjectAccess(current.store.root)
        for name,group in changes.items():
            old=groups.get(name,{})
            order=order_object(group)
            if order is not None and order!=order_object(old):access.add(current.store.root,order)
            for row in changed_reference_rows(group,old):
                access.add(current.store.root,row)
        return cls(current,changes,expected,objects=access,inventory_ignored=ignored,removed=removed,_restore_prior=prior)

    def _checked_changes(self, live, *, merge, proof=None):
        key=proof.binding(self,live) if proof is not None else None
        if key is not None and proof.reusable(self) and proof.logical is not None and proof.logical[0]==key:
            proof.profile['logical_proof_reuses']+=1
            return proof.logical[1]
        changes=self._derive_changes(live,merge=merge,proof=proof)
        if proof is not None:
            proof.profile['logical_proof_derivations']+=1
            proof.logical=(proof.binding(self,live),changes)
        return changes

    def _derive_changes(self, live, *, merge, proof=None):
        if self.objects is not None and getattr(self.objects,'publication_frame',None) is not None:
            from .definition_resources import current as resource_frame
            if self.objects.publication_frame is not resource_frame():
                raise ValueError('prepared publication resource scope ended; refresh and retry')
        base = self.base
        if live.manifest["header"] != base.manifest["header"]:
            raise ValueError("dependency_conflict: scoped input binding changed")
        if root_metadata(live.manifest) != root_metadata(base.manifest):
            raise DefinitionDependencyConflict(['root metadata'])
        changed = [name for name, value in self.expected.items()
                   if live.manifest["groups"].get(name) != value]
        if any(name not in self.expected or name not in base.manifest['groups']
               for name in self.removed):
            raise ValueError('group retraction requires an exact accepted dependency')
        if self.inventory_ignored is not None:
            # Absent group lookups remain dependencies, including at the final
            # locked check. Staging is not acceptance of a stale proof.
            before,after=base.manifest['groups'],live.manifest['groups']
            candidates=(before.changed_keys(after) if hasattr(before,'changed_keys') else before.keys() ^ after.keys())
            changed.extend(name for name in candidates if name not in self.inventory_ignored
                           and (name in before)!=(name in after))
        if changed:
            raise DefinitionDependencyConflict(changed)
        changes = self.changes
        if self.reconcile is not None:
            self.reconcile(base, live)
        if self.compose and merge:
            from amiga_reversing.tools.definition_component_merge import merge as compose
            changes = compose(base, live, changes,derived_source_authority=self.derived_source_authority,source_results=self.source_results)
            if self.objects is not None:
                if proof is None:self.objects.require_changes(live.manifest['groups'], changes)
                else:proof.require_changes(self.objects,live.manifest['groups'],changes)
        return changes

    def stage(self, live, *, proof=None):
        """Prepare this exact dependency delta without moving any HEAD.

        Ordinary and coordinated publication share the same reconciliation,
        immutable layout and object authentication set.
        """
        from .definition_group_index import MetadataMap
        if self.objects is not None:
            if proof is None:self.objects.require_changes(self.base.manifest['groups'],self.changes)
            else:proof.require_changes(self.objects,self.base.manifest['groups'],self.changes)
        changes=self._checked_changes(live,merge=True,proof=proof)
        if not isinstance(live.manifest['groups'],MetadataMap):
            raise ValueError('legacy owner metadata requires explicit migration')
        with object_access(self.base.store.root) as staged:
            groups=live.manifest['groups'].changed(changes,self.removed)
            manifest={**copy.deepcopy(root_metadata(live.manifest)),'groups':groups}
            if 'routine_attribution_index' in live.manifest:
                manifest['routine_attribution_index']=live.manifest['routine_attribution_index']
            if 'record_projection_inputs' in self.removed:manifest.pop('record_projection_affinity',None)
            manifest=_persist_manifest(self.base.store,manifest)
        if proof is not None:proof.bind_stage(self,live,manifest,staged)
        return manifest,staged

    @_resources.scoped
    def commit(self):
        base = self.base
        if base.manifest["schema"] not in CURRENT_SCHEMAS:
            raise ValueError("legacy owner metadata requires explicit migration")
        from .definition_resources import current as resource_frame
        proof=_PublicationProof(resource_frame()) if resource_frame() is not None else None
        staging_seconds = 0.0
        for attempt in range(1, 9):
            started = time.perf_counter()
            from . import definition_root_selection as selection
            head=(selection.RootSelection(base.store.root).head() if selection.indexed(base.store.root) else None)
            observed = base.store.resolve_head()
            if observed is None:
                raise ValueError("semantic owner disappeared")
            pin=None
            if head is not None:
                pin=(selection.RootSelection(base.store.root).resolve(observed,head=head)
                     if hasattr(base.store,'project') else selection.RootPin.read(head['current']))
                if pin.revision!=observed or selection.RootSelection(base.store.root).head()!=head:continue
            live = (base if (base.root_binding==pin if pin is not None else observed==base.revision) else
                    CurrentDefinitions.open(base.store, base.original, revision=pin or observed))
            manifest,staged_objects=self.stage(live,proof=proof)
            component_publication=None
            prepare_component=getattr(base.store,'prepare_component_head',None)
            if prepare_component is not None:
                component_publication=prepare_component(manifest,live)
                if component_publication is None:
                    staging_seconds+=time.perf_counter()-started
                    continue
            if head is not None:
                planned=(component_publication[2].selection_plan if component_publication is not None else manifest.selection_plan)
                if planned is None:raise ValueError('missing exact publication envelope')
                if component_publication is None:
                    if planned.before!=head:
                        staging_seconds+=time.perf_counter()-started
                        continue
                else:
                    # Existing project preparation checked logical owner and
                    # callable dependencies; bind its exact owner selection too.
                    if selection.RootSelection(base.store.root).resolve(observed,head=planned.before)!=live.root_binding:
                        staging_seconds+=time.perf_counter()-started
                        continue
                if proof is not None:
                    # Refuse any changed staged participants before certifying.
                    # Logical validation remains outside the exclusive lock.
                    proof.check_stage(self,live,manifest,staged_objects)
                    if proof.staged is not None and proof.reusable(self):
                        self._checked_changes(live,merge=False,proof=proof)
                        proof.check_stage(self,live,manifest,staged_objects)
                        proof.require_logical(self,live)
                        proof.bind_parent(live,planned.before)
            staging_seconds += time.perf_counter() - started
            if self.fault:
                self.fault('metadata_staged')
            with base.store._lock(exclusive=True):
                if (selection.RootSelection(base.store.root).head()!=(proof.head_binding if proof is not None and proof.parent is not None else planned.before) if head is not None else
                        base.store._head_unlocked()!=observed):
                    # Retry only immutable container reconciliation/staging.
                    # The existing dependency checker decides true conflicts.
                    continue
                if head is None and component_publication is not None:
                    if not base.store.component_head_current(component_publication):continue
                elif head is None and manifest.selection_plan is not None:
                    from .definition_root_selection import RootSelection
                    if RootSelection(base.store.root).head()!=manifest.selection_plan.before:continue
                # Same authenticated participant; final byte/tool guards below
                # still recheck actual consumed/new data. No semantic reopen.
                fresh=(proof.prepared_parent() if head is not None and proof is not None else None)
                if fresh is None:fresh=CurrentDefinitions.open(base.store,base.original,revision=pin or observed)
                if proof is not None:proof.check_stage(self,fresh,manifest,staged_objects)
                if proof is not None and proof.parent is not None:proof.require_logical(self,fresh)
                else:self._checked_changes(fresh,merge=False,proof=proof)
                authenticated = (fresh.authenticate_objects() if self.objects is None
                                 else self.objects.bind_publication(fresh.store.root))
                metadata_authenticated = staged_objects.bind_publication(fresh.store.root)
                consumed_count = None if self.objects is None else len(self.objects.consumed)
                written_count = None if self.objects is None else len(self.objects.written)
                # Reuses the one publisher: immutable root bytes are compared
                # again; original/tool checks and final HEAD guard stay intact.
                base.store.publication_parent=fresh
                try:
                    if component_publication is None:manifest=_publish(base.store,manifest,fault=self.fault)
                    else:manifest=_publish(base.store,manifest,fault=self.fault,component_publication=component_publication)
                finally:del base.store.publication_parent
            break
        else:
            raise ValueError('publication_retry_limit: parent repeatedly changed; refresh and retry')
        result = fresh._successor(manifest)
        result.commit_profile = {"base_revision": base.revision, "result_revision": result.revision,
            "effective_parent_revision": fresh.revision, "changed_components": len(self.changes)+len(self.removed),
            "reconciled_components": (sum(fresh.manifest['groups'].get(name)!=base.manifest['groups'].get(name)
                for name in self.inventory_ignored) if self.reconcile is None and self.inventory_ignored is not None
                else int(fresh.revision != base.revision)),
            "authenticated_component_bytes": authenticated,
            "authentication_boundary": "final operation guard" if resource_frame() is not None else "immediate full authentication",
            "authenticated_consumed_objects": consumed_count,
            "authenticated_written_objects": written_count,
            "authenticated_staged_metadata_bytes": metadata_authenticated,
            "staged_metadata_objects": len(staged_objects.written),
            "immutable_staging_attempts": attempt,
            "superseded_immutable_stages": attempt-1,
            "immutable_staging_seconds": staging_seconds,
            "publication_written_objects": None if self.objects is None else len(self.objects.written)-written_count,
            "whole_document_written_under_lock": False,
            "logical_verification": None if proof is None else dict(proof.profile)}
        return result


class DefinitionDependencyConflict(ValueError):
    def __init__(self, changed_components):
        self.changed_components = sorted(changed_components)
        super().__init__('dependency_conflict: current semantic definitions changed ('+
                         ', '.join(self.changed_components)+'); refresh and retry')


class ComponentView(ImmutableDefinitionView):
    def __init__(self, current):
        self.current = current
        self.revision = current.revision
        self._raw = current.raw
        self._document = {**current.manifest["header"], "revision": self.revision}
        self.decoder_identity = self._document["backend_sha256"]
        self._pinned_decoder, self._decoder_fd = _pin_decoder(self.decoder_identity)
        self.input_identity = dict(self._document["input"])
        self._closed = False
        self._source_scopes = None

    def query(self, offset, *, expected_revision, rendered=False):
        with self.current._native_scope():
            return self._query(offset, expected_revision=expected_revision, rendered=rendered)

    def _query(self, offset, *, expected_revision, rendered=False):
        from .definition_group_index import MetadataMap
        started = time.perf_counter()
        self._fresh(expected_revision)
        canonical='source_globals/symbol_program' in self.current.manifest['groups']
        if type(offset) is not int or not 0 <= offset < len(self._raw):
            raise ValueError("source offset outside authenticated member")
        from . import definition_owned_program as owned_program
        if owned_program.present(self.current):
            _,_,cell=owned_program.SourceRead.open(self.current).point(offset)
            units=[owned_program.unit(cell)]
        else:
            group = self.current.manifest["groups"]["source_selections"]
            if group["kind"] != "paged-list":
                raise ValueError("source selection group has no address partition")
            from .definition_group_index import MetadataMap
            chunks = group["chunks"]
            if isinstance(chunks, MetadataMap):
                # Raw source units are disjoint admitted spans. A unit may extend
                # beyond its start page, so choose the predecessor, not just an
                # exact page. Legacy inline inputs retain their old read contract.
                descriptor = chunks.floor(f"{0:08x}:{offset//group.get('page_size',PAGE):08x}")
                descriptors = [descriptor] if descriptor is not None else []
            else:
                descriptors = chunks.values()
            units = [row for d in descriptors if d["start"] <= offset < d["end"]
                     for _, row in self.current._chunk("source_selections", d)]
        if canonical:
            from .source_symbol_program import selected
            units=copy.deepcopy(units)
            for unit in units:
                if unit['kind']=='instruction':
                    if type(unit.get('source_symbol_row')) is not int:raise ValueError('canonical instruction source needs versioned admission')
                    unit['instruction_definition']=selected(self.current,4,unit['source_symbol_row'],instruction=unit['instruction_definition'])
            self._source_scopes=[]
        self._source_units = {u["source_offset"]: u for u in units}
        self._spans = [
            {
                "section_index": u["section_index"],
                "offset": u["source_offset"],
                "size": u["source_size"],
            }
            for u in units
            if u["kind"] == "instruction"
        ]
        self._spans.sort(key=lambda r: r["offset"])
        self._starts = [r["offset"] for r in self._spans]
        self._facts = defaultdict(list)
        self._incoming = defaultdict(list)
        self._labels = defaultdict(list)
        self._label_requests = defaultdict(list)
        self._seeds = defaultdict(list)
        if not canonical and (self._source_scopes is None or self.current.manifest["groups"]["source_globals/labels"].get("page_size") == 1):
            label_group = self.current.manifest["groups"]["source_globals/labels"]
            self._source_scopes = []
            if label_group["kind"] == "paged-list" and label_group.get("page_size") == 1:
                if isinstance(label_group["chunks"], MetadataMap):
                    nearest = label_group["chunks"].floor(f"{0:08x}:{offset:08x}")
                else:
                    candidates = [d for d in label_group["chunks"].values() if d["start"] <= offset]
                    nearest = max(candidates, key=lambda d: d["start"], default=None)
                scope = nearest.get("scope") if nearest else None
                if scope is not None:
                    key, ordinal = scope
                    rows = self.current._chunk("source_globals/labels", label_group["chunks"][key])
                    matches = [r for n, r in rows if n == ordinal]
                    if len(matches) != 1:
                        raise ValueError("invalid source-scope owner index")
                    label = matches[0]
                    name = label.get("name", "")
                    if nearest.get('scope_binding'):
                        from .definition_binding_program import binding
                        location,name=binding(self.current,nearest['scope_binding'])
                        if location['target']!=['source',0,label.get('source_offset',0)]:
                            raise ValueError('source-scope owner role differs')
                    if not name or name.startswith(".") or "\\" in name or label.get("source_offset", 0) > offset:
                        raise ValueError("invalid source-scope owner")
                    self._source_scopes.append((label.get("source_offset", 0), name[:63]))
            else:
                labels = self.current.value("source_globals/labels")
                for label in sorted(labels, key=lambda r: r.get("source_offset", 0)):
                    name = label.get("name", "")
                    if name and not name.startswith(".") and "\\" not in name:
                        self._source_scopes.append((label.get("source_offset", 0), name[:63]))
        result = super().query(
            offset, expected_revision=expected_revision, rendered=rendered
        )
        containing = [
            u
            for u in units
            if u["source_offset"] <= offset < u["source_offset"] + u["source_size"]
        ]
        if len(containing) > 1:
            raise ValueError("ambiguous accepted source ownership")
        result["source_unit"] = None
        if containing:
            unit = containing[0]
            # Source-defining ownership, not an inferred native catalog or a
            # payload preview. In particular, opaque assets stay opaque.
            result["source_unit"] = {
                k: copy.deepcopy(unit[k])
                for k in (
                    "section_index",
                    "source_offset",
                    "source_size",
                    "kind",
                    "selected_owner",
                )
                if k in unit
            }
        if "source_routine_inputs" in self.current.manifest["groups"]:
            for view in self.current._iter_rows("source_routine_inputs"):
                from .definition_routine_inputs import REGION_SCHEMA,PREVIOUS_REGION_SCHEMA,LEGACY_REGION_SCHEMA
                context=view.get('call_context') or ({'request':view['request']} if view.get('schema') in (REGION_SCHEMA,PREVIOUS_REGION_SCHEMA,LEGACY_REGION_SCHEMA) else None)
                if view["start"] <= offset < view["end"] and context:
                    result["source_input_view"] = {
                        "scope": "call-context source interpretation; global policy unchanged",
                        "inputs": copy.deepcopy(view["inputs"]),
                        "from_call": copy.deepcopy(context["request"]),
                        "callee": view["start"],
                        "memory_stack_platform": "unknown",
                    }
                    entry = context.get("entry_cells")
                    if entry is not None:
                        result["source_input_view"]["observed_entry"] = {
                            "identity": entry["identity"],
                            "context": entry["evidence"]["context"],
                            "enabled": entry["enabled"],
                            "scope": "only this accepted entry context; no global pointee or lifetime proof",
                        }
        if rendered:
            from amiga_reversing.tools.source_definition_records import (
                render_entry_comment,
            )

            comments = self.current.manifest["groups"].get("policy/entry_comments")
            rows = []
            if comments:
                if comments["kind"] == "value":
                    rows = self.current.value("policy/entry_comments")
                else:
                    key = f"{0:08x}:{offset // PAGE:08x}"
                    if key in comments["chunks"]:
                        rows = [
                            r
                            for _, r in self.current._chunk(
                                "policy/entry_comments", comments["chunks"][key]
                            )
                        ]
            boundary = result["rendered_source_span"]["offset"]
            texts = [
                r["comment"]
                for r in rows
                if r.get("addr") == boundary
                and r.get("hunk", 0) in (0, None)
                and r.get("comment")
            ]
            result["entry_comments"] = texts
            result["rendered_instruction"] = (
                "".join(render_entry_comment(self._pinned_decoder, t) for t in texts)
                + result["rendered_instruction"]
            )
            result["render_rows_built"] += len(texts)
        result.update(
            schema=SCHEMA,
            scope="component_revision_rendered_lookup",
            facts_loaded=False,
            unavailable=[
                "unloaded facts/inbound indexes",
                "native edit catalog contexts",
                "full listing line number",
            ],
        )
        result["query_seconds"] = time.perf_counter() - started
        return result


def observe_component_rows(key,identity,value):
    """Count real materialization for both canonical primary readers."""
    access=_OBJECT_SCOPE.get()
    if access is None or not access.observe_rows:return
    from . import definition_owned_program as owned_program
    if key==owned_program.GROUP:
        rows={'calls':0,'rows':1,'source_offsets':[value[1]],'typed_expression_rows':len(value[5])}
    elif key==owned_program.PROOFS:
        rows={'calls':0,'rows':len(value[3]),'source_offsets':[value[1]]}
    else:rows={'calls':0,'rows':len(value) if isinstance(value,list) else 1}
    read=access.row_reads.setdefault((key,identity),rows)
    read['calls']+=1
    if key=='source_selections':read['source_offsets']=[row['source_offset'] for _,row in value]
