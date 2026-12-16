"""Opt-in primary records: direct binary extents and one committed HEAD.

No object-file locator or nested component index is used. Keys are semantic
owner/family/site identities. Logical hashes omit placement; physical pins do not.
"""
import contextlib,fcntl,hashlib,json,os,struct,tempfile,base64
from pathlib import Path
from dataclasses import dataclass
from bisect import bisect_left
from . import definition_resources as resources
from .definition_root_selection import RootPin

SCHEMA='restore-append-primary-v2'
_REF=struct.Struct('>QI32s32sH')
PRIMARY_HEADER_MAX=65536-512-3-2-1-_REF.size  # existing extent/key limits, no padding
_SOURCE=Path(__file__);_SHA=hashlib.sha256(_SOURCE.read_bytes()).hexdigest()
def auth():resources.read(_SOURCE,sha256=_SHA,category='tool-source')
def sha(raw):return hashlib.sha256(raw).digest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def key_bytes(key):
    raw=key.encode('utf-8')
    if not raw or len(raw)>512:raise ValueError('append key bound')
    return raw

def same_input_store(left,right):
    """Index capabilities share a physical source, never an owner facade.

    Source/media/tool authority is still checked by each Current. This only
    joins index claims in one operation at the exact physical tree below.
    Do not normalize aliases or grant another file the same proof.
    """
    return isinstance(left,AppendStore) and isinstance(right,AppendStore) and left.data==right.data

def digit(key,prefix):return key[len(prefix)]+1 if len(key)>len(prefix) else 0

def child_at(children,slot):
    at=bisect_left(children,(slot,))
    return children[at][1] if at<len(children) and children[at][0]==slot else None

def common(a,b):
    n=next((n for n,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
    return a[:n]

class PrimaryRecord(dict):
    """One authoritative typed claim with a skippable direct body extent."""
    def __init__(self,header,body):dict.__init__(self,header=resources.freeze(header),body=resources.freeze(body))
    def _immutable(self,*a,**k):raise TypeError('immutable accepted primary record')
    __setitem__=__delitem__=clear=pop=popitem=setdefault=update=__ior__=_immutable
    def __deepcopy__(self,memo):return self


@dataclass(frozen=True,slots=True,eq=False)
class DraftPrimary:
    key:str
    header:object
    body:object
    meaning:bytes
    frame:object


@dataclass(frozen=True,slots=True,eq=False)
class DraftValue:
    key:str
    raw:bytes
    value:object
    meaning:bytes
    frame:object

@dataclass(frozen=True,slots=True,eq=False)
class DraftTree:
    kind:str
    prefix:bytes
    key:object
    value:object
    children:tuple
    meaning:bytes
    height:int
    frame:object

@dataclass(frozen=True,slots=True)
class PreparedBinding:
    # Internal typed lifetime, deliberately not an authenticated physical pin.
    revision:str
    frame:object

@dataclass(frozen=True,slots=True)
class Extent:
    offset:int
    size:int
    digest:bytes
    meaning:bytes
    height:int=0
    def wire(self):return _REF.pack(self.offset,self.size,self.digest,self.meaning,self.height)
    def row(self):return base64.b64encode(self.wire()).decode()
    @classmethod
    def read(cls,raw):
        if isinstance(raw,str):raw=base64.b64decode(raw,validate=True)
        value=cls(*_REF.unpack(raw))
        if not 0<value.size<=65536 or value.offset>2**63-1-value.size or value.height>16:raise ValueError('append extent bounds')
        return value

@dataclass(frozen=True,slots=True)
class StagedUpdate:
    """Exact updater-owned parent, complete delta and resulting primary refs."""
    store:object
    parent:object
    tree:object
    changes:object
    references:object
    frame:object
    def require(self,store,tree):
        if store is not self.store or store._frame() is not self.frame or tree is not self.tree:
            raise ValueError('changed frontier exact root/operation differs')
    def points(self,keys,before=None):
        self.require(self.store,self.tree);keys=tuple(keys)
        if before is not None and (not same_input_store(before.store,self.store) or before.root!=self.parent or before.frame is not self.frame):
            raise ValueError('changed point parent/operation differs')
        missing=[k for k in keys if before is None or k not in before.keys]
        extra=self.store.select(self.parent,missing)
        result=object.__new__(SelectedRecords)
        result.store=self.store;result.root=self.tree;result.frame=self.frame
        result.keys=keys;result.targets=tuple(key_bytes(k) for k in keys)
        result.frontiers=[None]*len(keys);result.resolved={}
        for i,key in enumerate(keys):
            if key in self.changes:ref=self.references[key]
            else:
                selected=extra if key in missing else before
                ref=selected.find(self.store,self.parent,key)
            result.resolved[i]=ref
        return result
    def ranges(self,prefixes,before=None,*,closed=False):
        self.require(self.store,self.tree);prefixes=tuple(prefixes)
        old=() if before is None else before.prefixes
        missing=[p for p in prefixes if not any(key_bytes(p).startswith(q) for q in old)]
        extra=self.store.select_ranges(self.parent,missing) if missing else None
        if closed and extra is not None and any(key not in self.changes for key in extra.references):
            raise ValueError('new range consumer has no owned replacement; wider closure required')
        result=object.__new__(SelectedRanges)
        result.store=self.store;result.root=self.tree;result.frame=self.frame
        result.prefixes=tuple(sorted({key_bytes(p) for p in prefixes}));result.references={}
        if before is not None:
            if not same_input_store(before.store,self.store) or before.root!=self.parent or before.frame is not self.frame:
                raise ValueError('changed range parent/operation differs')
            result.references.update({k:v for k,v in before.references.items() if any(key_bytes(k).startswith(p) for p in result.prefixes)})
        if extra is not None:result.references.update(extra.references)
        for key in self.changes:
            if any(key_bytes(key).startswith(p) for p in result.prefixes):
                if self.references[key] is None:result.references.pop(key,None)
                else:result.references[key]=self.references[key]
        return result

class SelectedRecords:
    """Lazy, operation-owned authenticated frontier for related point reads.

    Only routing is shared. Each value remains an independently authenticated
    extent and is read only on request. No frontier survives its exact root or
    operation, and pending routes never enumerate siblings or read payloads.
    """
    def __init__(self,store,tree,keys):
        self.store,self.root,self.frame=store,tree,store._frame()
        self.keys=tuple(keys);self.targets=tuple(key_bytes(k) for k in keys)
        if len(self.keys)!=len(set(self.keys)):raise ValueError('duplicate selected key')
        self.frontiers=[tree for _ in self.keys];self.resolved={}
    def find(self,store,tree,key):
        if not same_input_store(store,self.store) or tree!=self.root or store._frame() is not self.frame:
            raise ValueError('selected routing root/operation differs')
        try:index=self.keys.index(key)
        except ValueError:raise ValueError('key outside selected routing frontier') from None
        while index not in self.resolved:
            current=self.frontiers[index]
            if current is None:self.resolved[index]=None;break
            kind,p,a,b=store.node(current)
            # Advance every still-shared route through this authenticated node.
            # Diverged routes stay untouched until their consumer asks for them.
            for i,ref in enumerate(self.frontiers):
                if i in self.resolved or ref!=current:continue
                if kind=='leaf':self.resolved[i]=b if a==self.keys[i] else None
                elif not self.targets[i].startswith(p):self.resolved[i]=None
                else:self.frontiers[i]=child_at(a,digit(self.targets[i],p))
        return self.resolved[index]

class SelectedRanges:
    """One exact-root authenticated positive/absence frontier; values stay lazy."""
    def __init__(self,store,tree,prefixes):
        self.store,self.root,self.frame=store,tree,store._frame()
        self.prefixes=tuple(sorted({key_bytes(p) for p in prefixes}));self.references={}
        def walk(node,wanted):
            if node is None or not wanted:return
            kind,p,a,b=store.node(node)
            relevant=tuple(q for q in wanted if p.startswith(q) or q.startswith(p))
            if not relevant:return
            if kind=='leaf':
                if any(p.startswith(q) for q in relevant):self.references[a]=b
                return
            covered=any(p.startswith(q) for q in relevant)
            slots=None if covered else {digit(q,p) for q in relevant}
            for slot,child in a:
                if slots is None or slot in slots:walk(child,relevant)
        walk(tree,self.prefixes)
    def find(self,store,tree,key):
        if not same_input_store(store,self.store) or tree!=self.root or store._frame() is not self.frame:
            raise ValueError('range frontier exact root/lifetime differs')
        if not any(key_bytes(key).startswith(p) for p in self.prefixes):raise ValueError('key outside authenticated range frontier')
        return self.references.get(key)
    def items(self,store,tree,prefix):
        self.find(store,tree,prefix) # also proves an empty prefix/absence scope
        return ((key,ref) for key,ref in self.references.items() if key.startswith(prefix))

class RootReads:
    """One operation's authenticated point/range/order proofs at an exact tree.

    References belong to the primary tree, not a derived index. Bodies remain
    lazy; a proved header/range can supply its value without another lookup.
    No evidence crosses a different physical tree or operation. Final fresh
    extent authentication is still owned by OperationFrame.check().
    """
    def __init__(self,store,tree):
        self.store,self.tree,self.frame=store,tree,store._frame()
        self.refs={};self.points={};self.headers={};self.values={};self.prefixes=set();self.floors={};self.observed=set()
    @property
    def root(self):return self.tree
    @property
    def keys(self):return self.refs.keys()  # Resolved positive AND absence claims.
    def require(self,tree):
        if tree!=self.tree or self.store._frame() is not self.frame:raise ValueError('selected input exact root/operation lifetime differs')
    def close(self):
        for name in ('refs','points','headers','values','prefixes','floors','observed'):getattr(self,name).clear()
        self.frame=None
    def prime(self,keys):
        self.require(self.tree)
        missing=tuple(dict.fromkeys(k for k in keys if k not in self.refs and k not in self.points and not any(k.startswith(p) for p in self.prefixes)))
        if missing:
            selection=self.store.select(self.tree,missing)
            self.points.update((k,selection) for k in missing)
    def find(self,store,tree,key):
        self.require(tree)
        if not same_input_store(store,self.store):raise ValueError('selected input store differs')
        key_bytes(key)
        if key not in self.refs:
            if any(key.startswith(p) for p in self.prefixes):
                self.refs[key]=None;self.observed.add(key)
            else:
                self.prime([key]);self.refs[key]=self.points[key].find(store,tree,key)
        return self.refs[key]
    def borrow(self,tree,key,selection):
        self.require(tree)
        if selection is None or selection is self:return
        # Verify the supplied capability even when this exact-root owner has
        # already consumed the key. Do not install a self-delegating frontier.
        ref=selection.find(self.store,tree,key)
        if key in self.refs and self.refs[key]!=ref:raise ValueError('selected input reference differs')
        self.refs[key]=ref
    def get(self,tree,key,default=None,*,selection=None):
        self.borrow(tree,key,selection)
        if key not in self.values:
            ref=self.find(self.store,tree,key)
            # A prior header/range/floor already owns the lookup proof. Body
            # consumption is still a real store.value/read_extent operation.
            value=self.store.value(key,ref) if ref is not None else None
            self.observed.add(key);self.values[key]=value
            if isinstance(value,PrimaryRecord):self.headers[key]=value['header']
        value=self.values[key]
        return default if self.refs[key] is None else value
    def metadata(self,tree,key,default=None,*,selection=None):
        self.borrow(tree,key,selection)
        if key not in self.headers:
            ref=self.find(self.store,tree,key)
            value=self.store.primary_header(key,ref)[0] if ref is not None else None
            self.observed.add(key);self.headers[key]=value
        value=self.headers[key]
        return default if self.refs[key] is None else value
    def ranges(self,paths):
        self.require(self.tree);paths=tuple(sorted(set(paths)))
        for path in paths:key_bytes(path)
        missing=[p for p in paths if not any(p.startswith(q) for q in self.prefixes)]
        if missing:
            selection=self.store.select_ranges(self.tree,missing)
            for k,ref in selection.references.items():
                if k in self.refs and self.refs[k]!=ref:raise ValueError('selected input reference changed')
                self.refs[k]=ref;self.observed.add(k)
            self.prefixes.update(missing)
        return RootReadRanges(self,paths)
    def items(self,store,tree,prefix):
        self.require(tree)
        if not same_input_store(store,self.store) or not any(prefix.startswith(p) for p in self.prefixes):raise ValueError('range outside selected input proof')
        return ((k,r) for k,r in sorted(self.refs.items()) if r is not None and k.startswith(prefix))
    def metadata_items(self,tree,prefix,*,selection=None):
        self.require(tree);self.ranges([prefix])
        return ((key,self.metadata(tree,key)) for key,_ in self.items(self.store,tree,prefix))
    def floor(self,tree,key):
        self.require(tree)
        if key not in self.floors:
            found=self.store.floor(tree,key,with_reference=True)
            self.floors[key]=found[0] if found is not None else None
            if found is not None:
                k,ref=found
                if k in self.refs and self.refs[k]!=ref:raise ValueError('ordered input reference changed')
                self.refs[k]=ref;self.observed.add(k)
        return self.floors[key]

class RootReadRanges:
    def __init__(self,reads,paths):self.reads,self.paths=reads,paths
    @property
    def store(self):return self.reads.store
    @property
    def root(self):return self.reads.tree
    @property
    def frame(self):return self.reads.frame
    @property
    def prefixes(self):return tuple(key_bytes(p) for p in self.paths)
    @property
    def references(self):
        self.reads.require(self.reads.tree)
        return {k:r for k,r in self.reads.refs.items() if r is not None and any(k.startswith(p) for p in self.paths)}
    def find(self,store,tree,key):
        if not any(key.startswith(p) for p in self.paths):raise ValueError('key outside selected input range')
        return self.reads.find(store,tree,key)
    def items(self,store,tree,prefix):
        self.find(store,tree,prefix)
        if not any(prefix.startswith(p) for p in self.paths):raise ValueError('prefix outside selected input range')
        return ((k,r) for k,r in sorted(self.references.items()) if k.startswith(prefix))

class AppendStore:
    backend='append-first'
    def __init__(self,root):
        auth();self.root=Path(root);self.data=self.root/'DATA';self.head=self.root/'HEAD'
        self.work=dict(reservations=0,reserved_bytes=0,written_bytes=0,read_bytes=0,nodes=0,
            data_syncs=0,head_syncs=0,directory_syncs=0,reservation_locks=0,publication_locks=0,value_parse_bytes=0,
            retries=0,abandoned_bytes=0)
        self.written=[];self.locked=False
    @classmethod
    def create(cls,root):
        root=Path(root)
        if root.exists():raise ValueError('append admission requires a fresh empty store')
        root.mkdir(mode=0o700)
        with (root/'DATA').open('xb') as f:f.flush();os.fsync(f.fileno())
        result=cls(root);result.directory_sync();return result
    def directory_sync(self):
        fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd);self.work['directory_syncs']+=1
        finally:os.close(fd)
    @contextlib.contextmanager
    def lock(self,publication=False):
        with self.data.open('r+b') as f:
            fcntl.flock(f,fcntl.LOCK_EX)
            self.work['publication_locks' if publication else 'reservation_locks']+=1
            self.locked=publication
            try:yield f
            finally:self.locked=False;fcntl.flock(f,fcntl.LOCK_UN)
    def put(self,raw,meaning,height=0):
        if self.locked:raise ValueError('append construction under publication lock')
        if not 0<len(raw)<=65536:raise ValueError('append record bound')
        with self.lock() as f:
            offset=os.fstat(f.fileno()).st_size
            if offset>2**63-1-len(raw):raise ValueError('append offset overflow')
            os.ftruncate(f.fileno(),offset+len(raw));self.work['reservations']+=1;self.work['reserved_bytes']+=len(raw)
        fd=os.open(self.data,os.O_WRONLY|os.O_NOFOLLOW)
        try:
            count=0
            while count<len(raw):
                n=os.pwrite(fd,raw[count:],offset+count)
                if n<=0:raise OSError('append short write')
                count+=n;self.work['written_bytes']+=n
        finally:os.close(fd)
        ref=Extent(offset,len(raw),sha(raw),meaning,height);self.written.append(ref)
        if resources.current() is None:raise ValueError('append staging requires an operation-owned final guard')
        resources.read_extent(self.data,ref.offset,ref.size,ref.digest.hex(),category='index')
        return ref
    def _frame(self):
        frame=resources.current()
        if frame is None:raise ValueError('append operation-owned access requires a frame')
        return frame
    def read_set(self,tree):
        self._owned(tree)
        frame=self._frame()
        if not hasattr(frame,'append_read_sets'):frame.append_read_sets={}
        key=(self.data,tree)
        if key not in frame.append_read_sets:frame.append_read_sets[key]=RootReads(self,tree)
        return frame.append_read_sets[key]
    def _owned(self,ref):
        if isinstance(ref,(DraftTree,DraftValue,DraftPrimary)) and ref.frame is not self._frame():
            raise ValueError('append prepared lifetime ended')
    def read(self,ref,*,category="index"):
        if self.locked:raise ValueError('append decode under publication lock')
        frame=self._frame()
        if not hasattr(frame,'append_bytes'):frame.append_bytes={}
        key=(str(self.data),ref.offset,ref.size,ref.digest)
        if key not in frame.append_bytes:
            raw=resources.read_extent(self.data,ref.offset,ref.size,ref.digest.hex(),category=category)
            self.work['read_bytes']+=len(raw);frame.append_bytes[key]=raw
        return frame.append_bytes[key]
    def node(self,ref):
        self._owned(ref)
        if isinstance(ref,DraftTree):
            return ('leaf',ref.prefix,ref.key,ref.value) if ref.kind=='leaf' else ('branch',ref.prefix,ref.children,None)
        frame=self._frame()
        if not hasattr(frame,'append_nodes'):frame.append_nodes={}
        key=(str(self.data),ref)
        if key in frame.append_nodes:return frame.append_nodes[key]
        self.work['nodes']+=1;raw=self.read(ref)
        if raw[:1]==b'K':
            n=struct.unpack('>H',raw[1:3])[0];name=raw[3:3+n].decode();value=Extent.read(raw[3+n:])
            if (key_bytes(name)!=raw[3:3+n] or ref.height!=0 or
                    ref.meaning!=sha(b'K'+name.encode()+value.meaning)):raise ValueError('append leaf meaning')
            decoded=('leaf',name.encode(),name,value)
        elif raw[:1]==b'R':
            n=struct.unpack('>H',raw[1:3])[0];prefix=raw[3:3+n]
            count=struct.unpack('>H',raw[3+n:5+n])[0];at=5+n
            if n>512 or not 2<=count<=257 or len(raw)!=at+count*(2+_REF.size):raise ValueError('append route shape')
            children=tuple((struct.unpack('>H',raw[i:i+2])[0],Extent.read(raw[i+2:i+2+_REF.size])) for i in range(at,len(raw),2+_REF.size))
            if ([slot for slot,_ in children]!=sorted(set(slot for slot,_ in children)) or
                    children[-1][0]>256 or ref.height!=1+max(c.height for _,c in children) or
                    ref.meaning!=self.branch_meaning(prefix,children)):raise ValueError('append route meaning')
            decoded=('branch',prefix,children,None)
        else:raise ValueError('append node tag')
        frame.append_nodes[key]=decoded;return decoded
    def decode_index(self,raw,*,charged_bytes=None):
        self.work['value_parse_bytes']+=len(raw) if charged_bytes is None else charged_bytes
        return resources.freeze(json.loads(raw))
    def primary_header(self,key,ref):
        self._owned(ref)
        if isinstance(ref,DraftPrimary):return ref.header,ref.body
        frame=self._frame()
        if not hasattr(frame,'append_primary'):frame.append_primary={}
        token=(str(self.data),key,ref)
        if token in frame.append_primary:return frame.append_primary[token]
        raw=self.read(ref);n=struct.unpack('>H',raw[1:3])[0];at=3+n
        if raw[:1]!=b'T' or raw[3:at].decode()!=key:raise ValueError('typed primary key/tag differs')
        size=struct.unpack('>H',raw[at:at+2])[0];at+=2
        if not 0<size<=PRIMARY_HEADER_MAX:raise ValueError('typed primary header bound')
        encoded=raw[at:at+size];at+=size
        header=self.decode_index(encoded,charged_bytes=len(raw));flag=raw[at:at+1];at+=1
        if flag not in (b'0',b'1') or len(raw)!=at+(_REF.size if flag==b'1' else 0):raise ValueError('typed primary body reference shape')
        body=Extent.read(raw[at:]) if flag==b'1' else None
        if (('alias_of' in header)!=(body is None) or ref.height!=0 or
            ref.meaning!=sha(b'T'+key.encode()+encoded+(body.meaning if body else b''))):raise ValueError('typed primary logical binding differs')
        frame.append_primary[token]=(header,body);return header,body
    def metadata(self,tree,key,default=None,*,selection=None):
        return self.read_set(tree).metadata(tree,key,default,selection=selection)
    def metadata_items(self,tree,prefix,*,selection=None):
        refs=selection.items(self,tree,prefix) if selection is not None else self.references(tree,prefix)
        for key,ref in refs:yield key,self.primary_header(key,ref)[0]
    def references(self,tree,prefix):
        selected=self.select_ranges(tree,[prefix]);yield from selected.items(self,tree,prefix)
    def value(self,key,ref,*,body=False):
        self._owned(ref)
        if isinstance(ref,DraftValue):
            if ref.key!=key:raise ValueError('append draft value owner/key')
            return ref.value
        frame=self._frame()
        if not hasattr(frame,'append_values'):frame.append_values={}
        identity=(str(self.data),key,ref)
        if identity in frame.append_values:return frame.append_values[identity]
        if not body and (isinstance(ref,DraftPrimary) or self.read(ref)[:1]==b'T'):
            header,body=self.primary_header(key,ref)
            result=PrimaryRecord(header,self.value(key,body,body=True) if body is not None else None)
            frame.append_values[identity]=result;return result
        raw=self.read(ref,category="definition" if "\x1fr\x1f" in key else "index");n=struct.unpack('>H',raw[1:3])[0]
        if raw[:1]!=b'V' or raw[3:3+n].decode()!=key or sha(raw)!=ref.meaning:raise ValueError('append value owner/key')
        result=(resources.freeze(json.loads(raw[3+n:])) if '\x1fr\x1f' in key else self.decode_index(raw[3+n:]))
        frame.append_values[identity]=result;return result
    def leaf(self,key,value):
        if isinstance(value,PrimaryRecord):
            k=key_bytes(key);header=value['header'];encoded=canonical(header)
            if len(encoded)>PRIMARY_HEADER_MAX:raise ValueError('typed primary header bound')
            body=None if 'alias_of' in header else self.leaf(key,value['body']).value
            meaning=sha(b'T'+k+encoded+(body.meaning if body else b''))
            typed=DraftPrimary(key,header,body,meaning,self._frame())
            return DraftTree('leaf',k,key,typed,(),sha(b'K'+k+meaning),0,self._frame())
        k=key_bytes(key);raw=b'V'+struct.pack('>H',len(k))+k+canonical(value)
        if len(raw)>65536:raise ValueError('append record bound')
        v=DraftValue(key,raw,resources.freeze(value),sha(raw),self._frame())
        return DraftTree('leaf',k,key,v,(),sha(b'K'+k+v.meaning),0,self._frame())
    @staticmethod
    def branch_meaning(prefix,children):
        return sha(b'R'+struct.pack('>H',len(prefix))+prefix+b''.join(struct.pack('>H',slot)+child.meaning for slot,child in children))
    def branch(self,p,children):
        children=tuple(sorted(children))
        if not children:return None
        if len(children)==1:return children[0][1]
        height=1+max(c.height for _,c in children)
        if height>16:raise ValueError('append route depth unsupported')
        return DraftTree('branch',p,None,None,children,self.branch_meaning(p,children),height,self._frame())
    def seal(self,tree):
        self._owned(tree)
        if isinstance(tree,Extent):return tree
        if isinstance(tree,DraftValue):return self.put(tree.raw,tree.meaning)
        frame=self._frame()
        if not hasattr(frame,'append_sealed'):frame.append_sealed={}
        # Operation identity only; no digest-to-locator authority or root scan.
        if tree in frame.append_sealed:return frame.append_sealed[tree]
        if isinstance(tree,DraftPrimary):
            body=self.seal(tree.body) if tree.body is not None else None
            name=tree.key.encode();header=canonical(tree.header)
            raw=b'T'+struct.pack('>H',len(name))+name+struct.pack('>H',len(header))+header+(b'1'+body.wire() if body else b'0')
            result=self.put(raw,tree.meaning);frame.append_sealed[tree]=result;return result
        if tree.kind=='leaf':
            value=self.seal(tree.value);name=tree.key.encode();raw=b'K'+struct.pack('>H',len(name))+name+value.wire()
        else:
            children=tuple((slot,self.seal(c)) for slot,c in tree.children)
            raw=b'R'+struct.pack('>H',len(tree.prefix))+tree.prefix+struct.pack('>H',len(children))+b''.join(struct.pack('>H',slot)+c.wire() for slot,c in children)
        result=self.put(raw,tree.meaning,tree.height);frame.append_sealed[tree]=result;return result
    def find(self,tree,key):
        target=key_bytes(key)
        while tree:
            kind,p,a,b=self.node(tree)
            if kind=='leaf':return b if a==key else None
            if not target.startswith(p):return None
            tree=child_at(a,digit(target,p))
        return None
    def value_identity(self,tree,key):
        ref=self.find(tree,key)
        if ref is None:raise ValueError('missing primary record identity')
        return ref.meaning.hex()
    def select(self,tree,keys):return SelectedRecords(self,tree,keys)
    def select_ranges(self,tree,prefixes):return SelectedRanges(self,tree,prefixes)
    def get(self,tree,key,default=None,*,selection=None):
        return self.read_set(tree).get(tree,key,default,selection=selection)
    def subtree(self,tree,prefix):
        wanted=key_bytes(prefix)
        while tree:
            kind,p,a,b=self.node(tree)
            if p.startswith(wanted):return tree
            if kind=='leaf' or not wanted.startswith(p):return None
            tree=child_at(a,digit(wanted,p))
        return None
    def keys(self,tree,prefix=''):
        tree=self.subtree(tree,prefix) if prefix else tree
        def walk(node):
            if node is None:return
            kind,p,a,b=self.node(node)
            if kind=='leaf':
                if a.startswith(prefix):yield a
            else:
                for _,child in a:yield from walk(child)
        yield from walk(tree)
    def items(self,tree,prefix=''):
        selected=self.subtree(tree,prefix) if prefix else tree
        def walk(node):
            if node is None:return
            kind,p,a,b=self.node(node)
            if kind=='leaf':
                if a.startswith(prefix):yield a,self.value(a,b)
            else:
                for _,child in a:yield from walk(child)
        yield from walk(selected)
    def floor(self,tree,key,*,with_reference=False):
        target=key_bytes(key);candidate=None
        def last(node):
            while node:
                kind,p,a,b=self.node(node)
                if kind=='leaf':return (a,b) if with_reference else a
                node=a[-1][1]
        while tree:
            kind,p,a,b=self.node(tree)
            if kind=='leaf':return ((a,b) if with_reference else a) if p<=target else candidate
            if not target.startswith(p):return last(tree) if p<target else candidate
            slot=digit(target,p);at=bisect_left(a,(slot,))
            if at:candidate=last(a[at-1][1])
            tree=a[at][1] if at<len(a) and a[at][0]==slot else None
        return candidate
    def diff(self,a,b,prefix):
        a=self.subtree(a,prefix) if prefix else a;b=self.subtree(b,prefix) if prefix else b
        def walk(a,b):
            if a is not None and b is not None and a.meaning==b.meaning:return
            if a is None or b is None:
                yield from self.keys(a or b,prefix);return
            ka,pa,aa,ab=self.node(a);kb,pb,ba,bb=self.node(b)
            if ka==kb=='leaf' and aa==ba:
                yield aa;return
            # Align compressed prefixes; matched unchanged subtrees are skipped
            # by authenticated meaning even after insertion/removal shifts a root.
            p=common(pa,pb)
            if ka=='branch' and pa==p:
                left=dict(aa)
            else:left={digit(pa,p):a}
            if kb=='branch' and pb==p:
                right=dict(ba)
            else:right={digit(pb,p):b}
            for slot in sorted(left.keys()|right.keys()):
                yield from walk(left.get(slot),right.get(slot))
        return list(walk(a,b))
    def changed_many(self,tree,changes,*,capture=None):
        updates={key_bytes(k):(k,v) for k,v in changes.items()}
        if capture is not None:capture.update({key:None for key in changes})
        def replacement(name,value):
            result=self.leaf(name,value)
            if capture is not None:capture[name]=result.value
            return result
        def apply(node,updates):
            if not updates:return node
            if node is None:
                entries={k:v for k,v in updates.items() if v[1] is not None}
                if not entries:return None
                if len(entries)==1:
                    name,value=next(iter(entries.values()));return replacement(name,value)
                ordered=sorted(entries);p=common(ordered[0],ordered[-1]);children={}
            else:
                kind,p,a,b=self.node(node)
                # An absent deletion outside this compressed subtree is a no-op.
                updates={k:v for k,v in updates.items() if v[1] is not None or k.startswith(p)}
                if not updates:return node
                if kind=='leaf' and set(updates)=={p}:
                    name,value=updates[p]
                    if value is None:return None
                    candidate=replacement(name,value)
                    if candidate.meaning==node.meaning:
                        if capture is not None:capture[name]=b
                        return node
                    return candidate
                first,last=min(updates),max(updates);shared=common(p,common(first,last))
                if shared==p and kind=='branch':children=dict(a)
                else:children={digit(p,shared):node}
                p=shared;entries=updates
            partitions={}
            for target,pair in entries.items():partitions.setdefault(digit(target,p),{})[target]=pair
            changed=False
            for slot,subset in partitions.items():
                previous=children.get(slot);child=apply(previous,subset)
                if child is not previous:changed=True
                if child is None:children.pop(slot,None)
                else:children[slot]=child
            if node is not None and not changed and kind=='branch' and shared==p:return node
            return self.branch(p,children.items())
        return apply(tree,updates)
    def changed(self,tree,key,value):return self.changed_many(tree,{key:value})
    def head_bytes(self):return self.head.read_bytes() if self.head.exists() else None
    def state(self,raw=None):
        raw=self.head_bytes() if raw is None else raw
        if raw is None:return None,None
        row=json.loads(raw)
        if row.get('schema')!=SCHEMA:raise ValueError('not an append primary store')
        tree,history=Extent.read(row['tree']),Extent.read(row['history'])
        if row['current']!=self.pin(tree).record():raise ValueError('append current binding')
        return tree,history
    def pin(self,tree):
        if not isinstance(tree,Extent):raise ValueError('unsealed append tree has no physical pin')
        return RootPin(tree.meaning.hex(),sha(tree.wire()).hex())
    def binding(self,tree):
        self._owned(tree)
        return self.pin(tree) if isinstance(tree,Extent) else PreparedBinding(tree.meaning.hex(),self._frame())
    def resolve(self,selection=None):
        tree,history=self.state()
        if tree is None:raise ValueError('append store uncommitted')
        if selection is None:selection=self.pin(tree)
        key='L/'+selection if isinstance(selection,str) else 'S/'+selection.snapshot
        row=self.get(history,key)
        if row is None:raise ValueError('append root never committed')
        actual=RootPin.read(row['pin']);ref=Extent.read(row['tree'])
        if self.pin(ref)!=actual or (actual.revision!=selection if isinstance(selection,str) else actual!=selection):raise ValueError('append exact root mismatch')
        return ref
    def stage(self,changes,*,expected=None,validate=lambda tree:None,tree=None,with_witness=False):
        before=self.head_bytes();base,history=self.state(before)
        tree=base if tree is None else tree
        if expected is not None and (base is None or self.pin(base)!=expected):raise ValueError('append stale exact parent')
        validate(base)
        parent=tree;references={} if with_witness else None
        tree=self.changed_many(tree,changes,capture=references) if with_witness else self.changed_many(tree,changes)
        if tree is None:raise ValueError('append empty primary')
        return StagedUpdate(self,parent,tree,resources.freeze(changes),resources.freeze(references),self._frame()) if with_witness else tree
    def commit(self,changes,*,expected=None,validate=lambda tree:None,gate=lambda phase:None,staged=None,outcome=None):
        start=len(self.written);published=False
        try:
            before=self.head_bytes();_,history=self.state(before)
            tree=self.stage(changes,expected=expected,validate=validate,tree=staged)
            if outcome is not None:
                from .definition_publication_outcome import PreparedOutcome
                if type(outcome) is not PreparedOutcome:raise ValueError('unowned publication outcome')
                outcome.require(tree,expected)
            tree=self.seal(tree)
            pin=self.pin(tree);entry={'pin':pin.record(),'tree':tree.row()}
            archive={'S/'+pin.snapshot:entry}
            if self.get(history,'L/'+pin.revision) is None:archive['L/'+pin.revision]=entry
            history=self.seal(self.changed_many(history,archive))
            gate('data_appended')
            with self.data.open('rb') as f:os.fsync(f.fileno())
            self.work['data_syncs']+=1;gate('data_synced')
            raw=canonical({'schema':SCHEMA,'current':pin.record(),'tree':tree.row(),'history':history.row()})
            if len(raw)>512:raise ValueError('append HEAD bound')
            with self.lock(publication=True):
                if self.head_bytes()!=before:raise ValueError('append HEAD moved; retry required')
                fd,name=tempfile.mkstemp(prefix='.HEAD-',dir=self.root)
                try:
                    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();gate('head_written');os.fsync(f.fileno())
                    self.work['head_syncs']+=1;gate('head_synced')
                    # Preserve normal originals/tool checks, plus every consumed
                    # and newly produced selected span. No JSON/routing in lock.
                    resources.before_publish();gate('checked')
                    os.replace(name,self.head);published=True;gate('replaced');self.directory_sync();gate('directory_synced')
                finally:Path(name).unlink(missing_ok=True)
            return pin if outcome is None else outcome.complete(pin,tree,self.work)

        except BaseException:
            if not published:self.work['abandoned_bytes']+=sum(ref.size for ref in self.written[start:])
            raise

    def authenticate_originals(self):
        proof=getattr(self,'input_lease',None)
        if proof is not None:self._frame().hold_input_lease(proof)
        for path,expected,category in (*getattr(self,'input_code_claims',()),*getattr(self,'original_claims',())):
            resources.read(path,sha256=expected,category=category)

    def resolve_head(self):
        tree,_=self.state()
        return self.pin(tree).revision if tree else None
    def current_root(self):
        tree,_=self.state()
        return self.pin(tree) if tree else None
    def _head_unlocked(self):return self.resolve_head()
    @contextlib.contextmanager
    def _lock(self,exclusive=False):
        with self.data.open('rb') as f:
            fcntl.flock(f,fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:yield
            finally:fcntl.flock(f,fcntl.LOCK_UN)
    def open_current(self,original=None,revision=None):
        from .definition_append_current import AppendCurrent
        tree=self.resolve(revision)
        project=getattr(self,'project',None)
        return project.at(tree).open_owner(self.logical_owner) if project is not None else AppendCurrent(self,tree,self.logical_owner,self.bound_source)
