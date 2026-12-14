"""Opt-in primary records: direct binary extents and one committed HEAD.

No object-file locator or nested component index is used. Keys are semantic
owner/family/site identities. Logical hashes omit placement; physical pins do not.
"""
import contextlib,fcntl,hashlib,json,os,struct,tempfile,base64
from pathlib import Path
from dataclasses import dataclass
from . import definition_resources as resources
from .definition_root_selection import RootPin

SCHEMA='restore-append-primary-v1'
_REF=struct.Struct('>QI32s32sH')
_SOURCE=Path(__file__);_SHA=hashlib.sha256(_SOURCE.read_bytes()).hexdigest()
def auth():resources.read(_SOURCE,sha256=_SHA,category='tool-source')
def sha(raw):return hashlib.sha256(raw).digest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def bits(key):
    raw=key.encode()
    if not raw or len(raw)>512:raise ValueError('append key bound')
    return ''.join('1'+format(n,'08b') for n in raw)+'0'
def prefix_bits(key):return bits(key)[:-1]
def pack_bits(p):return struct.pack('>H',len(p))+int(p+'0'*((-len(p))%8) or '0',2).to_bytes((len(p)+7)//8,'big')
def unpack_bits(raw):
    size=struct.unpack('>H',raw[:2])[0];n=(size+7)//8
    if size>4609 or len(raw)<2+n:raise ValueError('append prefix bound')
    return ''.join(format(v,'08b') for v in raw[2:2+n])[:size],2+n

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

class AppendStore:
    backend='append-first'
    def __init__(self,root):
        auth();self.root=Path(root);self.data=self.root/'DATA';self.head=self.root/'HEAD'
        self.work=dict(reservations=0,reserved_bytes=0,written_bytes=0,read_bytes=0,nodes=0,
            data_syncs=0,head_syncs=0,directory_syncs=0,reservation_locks=0,publication_locks=0,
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
    def read(self,ref,*,category="index"):
        if self.locked:raise ValueError('append decode under publication lock')
        raw=resources.read_extent(self.data,ref.offset,ref.size,ref.digest.hex(),category=category)
        self.work['read_bytes']+=len(raw);return raw
    def node(self,ref):
        self.work['nodes']+=1;raw=self.read(ref)
        if raw[:1]==b'K':
            n=struct.unpack('>H',raw[1:3])[0];key=raw[3:3+n].decode();value=Extent.read(raw[3+n:])
            if ref.height!=0 or ref.meaning!=sha(b'K'+key.encode()+value.meaning):raise ValueError('append leaf meaning')
            return 'leaf',bits(key),key,value
        if raw[:1]==b'B':
            p,n=unpack_bits(raw[1:]);a=Extent.read(raw[1+n:1+n+_REF.size]);b=Extent.read(raw[1+n+_REF.size:])
            if ref.height!=1+max(a.height,b.height) or ref.meaning!=sha(b'B'+pack_bits(p)+a.meaning+b.meaning):raise ValueError('append branch meaning')
            return 'branch',p,a,b
        raise ValueError('append node tag')
    def value(self,key,ref):
        raw=self.read(ref,category="definition" if "\x1fr\x1f" in key else "index");n=struct.unpack('>H',raw[1:3])[0]
        if raw[:1]!=b'V' or raw[3:3+n].decode()!=key or sha(raw)!=ref.meaning:raise ValueError('append value owner/key')
        return resources.freeze(json.loads(raw[3+n:]))
    def leaf(self,key,value):
        k=key.encode();raw=b'V'+struct.pack('>H',len(k))+k+canonical(value)
        value_ref=self.put(raw,sha(raw));raw=b'K'+struct.pack('>H',len(k))+k+value_ref.wire()
        return self.put(raw,sha(b'K'+k+value_ref.meaning))
    def branch(self,p,a,b):
        height=1+max(a.height,b.height)
        if height>16:raise ValueError('append route depth unsupported')
        raw=b'B'+pack_bits(p)+a.wire()+b.wire()
        return self.put(raw,sha(b'B'+pack_bits(p)+a.meaning+b.meaning),height)
    def get(self,tree,key,default=None):
        target=bits(key)
        while tree:
            kind,p,a,b=self.node(tree)
            if kind=='leaf':return self.value(a,b) if a==key else default
            if not target.startswith(p):return default
            tree=b if target[len(p)]=='1' else a
        return default
    def subtree(self,tree,prefix):
        wanted=prefix_bits(prefix)
        while tree:
            kind,p,a,b=self.node(tree)
            if p.startswith(wanted):return tree
            if not wanted.startswith(p) or kind=='leaf':return None
            tree=b if wanted[len(p)]=='1' else a
        return None
    def items(self,tree,prefix=''):
        tree=self.subtree(tree,prefix) if prefix else tree
        if tree is None:return
        kind,p,a,b=self.node(tree)
        if kind=='leaf':
            if a.startswith(prefix):yield a,self.value(a,b)
        else:
            yield from self.items(a,prefix);yield from self.items(b,prefix)
    def floor(self,tree,key):
        target=bits(key);candidate=None
        def last(node):
            while node:
                kind,p,a,b=self.node(node)
                if kind=='leaf':return a
                node=b
        while tree:
            kind,p,a,b=self.node(tree)
            if kind=='leaf':return a if a<=key else candidate
            if not target.startswith(p):return last(tree) if p<target else candidate
            if target[len(p)]=='1':candidate=last(a);tree=b
            else:tree=a
        return candidate
    def diff(self,a,b,prefix):
        a=self.subtree(a,prefix);b=self.subtree(b,prefix)
        def walk(a,b):
            if a is not None and b is not None and a.meaning==b.meaning:return
            if a is None or b is None:
                yield from (k for k,_ in self.items(a or b,prefix));return
            ka,pa,aa,ab=self.node(a);kb,pb,ba,bb=self.node(b)
            if ka==kb=='leaf' and aa==ba:
                yield aa;return
            if ka==kb=='branch' and pa==pb:
                yield from walk(aa,ba);yield from walk(ab,bb);return
            left=dict(self.items(a,prefix));right=dict(self.items(b,prefix))
            yield from (k for k in left.keys()|right.keys() if left.get(k)!=right.get(k))
        return list(walk(a,b))
    def changed(self,tree,key,value):
        target=bits(key)
        if tree is None:return None if value is None else self.leaf(key,value)
        kind,p,a,b=self.node(tree)
        n=next((i for i,(x,y) in enumerate(zip(p,target)) if x!=y),min(len(p),len(target)))
        if n<len(p):
            if value is None:return tree
            leaf=self.leaf(key,value)
            return self.branch(p[:n],leaf,tree) if target[n]=='0' else self.branch(p[:n],tree,leaf)
        if kind=='leaf':
            if value is None:return None
            return tree if self.value(a,b)==value else self.leaf(key,value)
        if target[len(p)]=='0':
            child=self.changed(a,key,value)
            return b if child is None else self.branch(p,child,b)
        child=self.changed(b,key,value)
        return a if child is None else self.branch(p,a,child)
    def head_bytes(self):return self.head.read_bytes() if self.head.exists() else None
    def state(self,raw=None):
        raw=self.head_bytes() if raw is None else raw
        if raw is None:return None,None
        row=json.loads(raw)
        if row.get('schema')!=SCHEMA:raise ValueError('not an append primary store')
        tree,history=Extent.read(row['tree']),Extent.read(row['history'])
        if row['current']!={'revision':tree.meaning.hex(),'snapshot':tree.digest.hex()}:raise ValueError('append current binding')
        return tree,history
    def pin(self,tree):return RootPin(tree.meaning.hex(),tree.digest.hex())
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
    def stage(self,changes,*,expected=None,validate=lambda tree:None,tree=None):
        before=self.head_bytes();base,history=self.state(before)
        tree=base if tree is None else tree
        if expected is not None and (base is None or self.pin(base)!=expected):raise ValueError('append stale exact parent')
        validate(base)
        for key,value in sorted(changes.items()):tree=self.changed(tree,key,value)
        if tree is None:raise ValueError('append empty primary')
        return tree
    def commit(self,changes,*,expected=None,validate=lambda tree:None,gate=lambda phase:None,staged=None):
        before=self.head_bytes();_,history=self.state(before)
        tree=self.stage(changes,expected=expected,validate=validate,tree=staged)
        pin=self.pin(tree);entry={'pin':pin.record(),'tree':tree.row()}
        if self.get(history,'L/'+pin.revision) is None:history=self.changed(history,'L/'+pin.revision,entry)
        history=self.changed(history,'S/'+pin.snapshot,entry)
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
                os.replace(name,self.head);gate('replaced');self.directory_sync();gate('directory_synced')
            finally:Path(name).unlink(missing_ok=True)
        return pin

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
        return AppendCurrent(self,self.resolve(revision),self.logical_owner,self.bound_source)
