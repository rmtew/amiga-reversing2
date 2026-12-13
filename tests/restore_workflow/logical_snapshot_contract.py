"""Non-operational identity/publication proof, not a Restore store or route.

The existing fixed uint32 source coordinate domain bounds this small model.
Two explicit child slots exercise identity independently of routing compression.
Their absolute capacity/cost is reported; this is NOT a chosen production codec.
No digest-to-location table is used by producer, reader, inverse or publication.
"""
from dataclasses import dataclass, replace, field
from pathlib import Path
import contextlib
import fcntl
import os
import stat
import struct
import tempfile
import json
import re
from tests.restore_workflow.extent_feasibility import canonical, sha

HEADER=struct.Struct('>4sIHB I H')
# Presence, logical child, physical frame, offset/length, external set/size,
# generation. Zero presence means complete absence, never unknown value.
SLOT=struct.Struct('>B32s32sQI32sQI')
ZERO=bytes(32)
SCHEMA='logical-physical-root-contract-v1'
_PROOF=object()
from amiga_reversing.tools.definition_key_encoding import EMPTY


@dataclass(frozen=True)
class Ref:
    logical:str
    physical:str
    offset:int
    length:int
    pack:str|None
    pack_size:int
    generation:int
    _proof:object=field(default=None,repr=False,compare=False)

    def __post_init__(self):
        for identity in (self.logical,self.physical,*(() if self.pack is None else (self.pack,))):
            if not isinstance(identity,str) or re.fullmatch('[0-9a-f]{64}',identity) is None:raise ValueError('invalid digest')
        if any(type(v) is not int for v in (self.offset,self.length,self.pack_size,self.generation)) or not (
                0<=self.offset<1<<64 and 0<self.length<1<<32 and 0<=self.pack_size<1<<64 and 0<=self.generation<1<<32):raise ValueError('invalid bounded extent')
        if self.pack is not None and self.offset+self.length>self.pack_size:raise ValueError('extent outside set')
    def wire(self):return {k:getattr(self,k) for k in ('logical','physical','offset','length','pack','pack_size','generation')}
    def claim(self):return tuple(self.wire().values())
    def proven(self,owner):return self._proof==(_PROOF,self.claim(),owner)
    def _accepted(self,owner):return replace(self,_proof=(_PROOF,self.claim(),owner))


@dataclass(frozen=True)
class Node:
    owner:str
    kind:int
    payload:bytes
    children:tuple=()

    def __post_init__(self):
        if not isinstance(self.owner,str) or not self.owner or len(self.owner.encode())>65535 or type(self.kind) is not int or not 0<=self.kind<256:
            raise ValueError('invalid typed owner/kind')
        if type(self.payload) is not bytes or type(self.children) is not tuple or any(child is not None and type(child) is not Ref for child in self.children):
            raise ValueError('mutable/unclassified logical record')
    def logical_bytes(self):
        owner=self.owner.encode();parts=[b'LOG1',len(owner).to_bytes(2,'big'),owner,
            bytes([self.kind]),len(self.payload).to_bytes(4,'big'),self.payload,len(self.children).to_bytes(2,'big')]
        for child in self.children:
            # Canonical typed slots carry the existing complete-empty identity,
            # not a variable-width omission or an unknown value.
            parts.append(bytes.fromhex(EMPTY if child is None else child.logical))
        return b''.join(parts)

    @property
    def logical(self):return sha(self.logical_bytes())


class Pack:
    def __init__(self,store,generation):
        self.store=store;self.generation=generation;self.data=bytearray();self.records=0;self.owned=[]
    def put(self,node):
        owner=node.owner.encode()
        parts=[HEADER.pack(b'PHY1',self.generation,len(owner),node.kind,len(node.payload),len(node.children)),owner,node.payload]
        for child in node.children:
            if child is None:parts.append(SLOT.pack(0,ZERO,ZERO,0,0,ZERO,0,0));continue
            if not child.proven(node.owner):raise ValueError('unproved child binding')
            if child.pack is None and child.generation!=self.generation:raise ValueError('unsealed foreign generation')
            parts.append(SLOT.pack(1 if child.pack is None else 2,bytes.fromhex(child.logical),bytes.fromhex(child.physical),
                child.offset,child.length,ZERO if child.pack is None else bytes.fromhex(child.pack),child.pack_size,child.generation))
        raw=b''.join(parts);logical_bytes=node.logical_bytes()
        ref=Ref(sha(logical_bytes),sha(raw),len(self.data),len(raw),None,0,self.generation)._accepted(node.owner)
        self.data.extend(raw);self.records+=1;self.owned.append((ref,node.owner))
        self.store.work['logical_hash_bytes']+=len(logical_bytes)
        self.store.work['frame_hash_bytes']+=len(raw)
        self.store.work['records_constructed']+=1
        self.store.work['record_bytes_constructed']+=len(raw)
        return ref
    def seal(self,root):
        if root.pack is not None or root.generation!=self.generation:raise ValueError('foreign root')
        raw=bytes(self.data);identity=sha(raw)
        self.store.immutable(self.store.root/'sets'/(identity+'.records'),raw)
        self.store.work['set_hash_bytes']+=len(raw)
        for ref,owner in self.owned:
            self.store.pending.append((replace(ref,pack=identity,pack_size=len(raw))._accepted(owner),owner))
        return replace(root,pack=identity,pack_size=len(raw))._accepted(self.owned[-1][1])


@dataclass(frozen=True)
class Pin:
    revision:str
    snapshot:str
    _approval:object=field(default=None,repr=False,compare=False)
    def wire(self):return {'revision':self.revision,'snapshot':self.snapshot}
    @property
    def approved(self):return self._approval==(_PROOF,self.revision,self.snapshot)
    def _published(self):return replace(self,_approval=(_PROOF,self.revision,self.snapshot))


def envelope(ref,owner):
    # The same natural fixed-width typed reference as a child, not a second
    # root locator encoding or decimal generation/offset header.
    name=owner.encode()
    if ref.pack is None:raise ValueError('unsealed root envelope')
    return (b'ROOT1'+len(name).to_bytes(2,'big')+name+bytes.fromhex(ref.logical)+
        SLOT.pack(2,bytes.fromhex(ref.logical),bytes.fromhex(ref.physical),ref.offset,ref.length,
                  bytes.fromhex(ref.pack),ref.pack_size,ref.generation))


class Store:
    def __init__(self,root):
        self.root=Path(root);self.root.mkdir(exist_ok=True,parents=True);self.pending=[];self.consumed={};self.file_bindings={};self.reset()
    def reset(self):
        self.work={k:0 for k in ('record_reads','record_read_bytes','record_parse_bytes','logical_hash_bytes','frame_hash_bytes',
            'records_constructed','record_bytes_constructed','set_hash_bytes','written_bytes','file_syncs','directory_syncs','root_read_bytes','head_read_bytes','head_write_bytes','root_hash_bytes','existing_immutable_read_bytes')}
    def sync_dir(self,directory):
        fd=os.open(directory,os.O_RDONLY)
        try:os.fsync(fd);self.work['directory_syncs']+=1
        finally:os.close(fd)
    def immutable(self,path,raw):
        path.parent.mkdir(exist_ok=True)
        if path.exists():
            existing=path.read_bytes();self.work['existing_immutable_read_bytes']+=len(existing)
            if existing!=raw:raise ValueError('immutable object changed')
        else:
            fd,temp=tempfile.mkstemp(dir=path.parent)
            try:
                with os.fdopen(fd,'wb') as out:
                    out.write(raw);out.flush();os.fsync(out.fileno());self.work['file_syncs']+=1
                os.chmod(temp,0o400)
                try:os.link(temp,path)
                except FileExistsError:
                    if path.read_bytes()!=raw:raise ValueError('competing immutable content')
                self.work['written_bytes']+=len(raw)
            finally:Path(temp).unlink(missing_ok=True)
        self.sync_dir(path.parent)
    def read(self,ref,owner,*,record=True):
        if ref.pack is None or min(ref.offset,ref.length,ref.pack_size)<0 or ref.offset+ref.length>ref.pack_size:raise ValueError('unbound extent')
        path=self.root/'sets'/(ref.pack+'.records');named=path.lstat()
        if not stat.S_ISREG(named.st_mode):raise ValueError('not an owned regular set')
        with path.open('rb') as inp:
            before=os.fstat(inp.fileno());inp.seek(ref.offset);raw=inp.read(ref.length);after=os.fstat(inp.fileno())
        named_after=path.lstat()
        binding=(named.st_dev,named.st_ino,named.st_size)
        previous=self.file_bindings.get(path)
        if previous is not None and previous!=binding:raise ValueError('leased set replaced')
        if ((before.st_dev,before.st_ino)!=(named.st_dev,named.st_ino) or
            (before.st_dev,before.st_ino)!=(named_after.st_dev,named_after.st_ino) or
            before.st_size!=ref.pack_size or after.st_size!=ref.pack_size or len(raw)!=ref.length or sha(raw)!=ref.physical):raise ValueError('physical extent differs')
        self.file_bindings[path]=binding
        self.work['record_reads']+=1;self.work['record_read_bytes']+=len(raw);self.work['frame_hash_bytes']+=len(raw)
        try:magic,generation,owner_size,kind,size,count=HEADER.unpack_from(raw)
        except struct.error as exc:raise ValueError('truncated header') from exc
        if magic!=b'PHY1' or generation!=ref.generation:raise ValueError('stale generation')
        at=HEADER.size;actual_owner=raw[at:at+owner_size].decode();at+=owner_size
        payload=raw[at:at+size];at+=size
        if actual_owner!=owner or at+count*SLOT.size!=len(raw):raise ValueError('owner or extent shape differs')
        children=[]
        for _ in range(count):
            flag,logical,physical,offset,length,pack,total,gen=SLOT.unpack_from(raw,at);at+=SLOT.size
            if flag==0:
                if any((logical!=ZERO,physical!=ZERO,offset,length,pack!=ZERO,total,gen)):raise ValueError('forged complete absence')
                children.append(None)
            elif flag in (1,2):
                if flag==1 and (pack!=ZERO or total or gen!=generation):raise ValueError('mixed local context')
                child=Ref(logical.hex(),physical.hex(),offset,length,ref.pack if flag==1 else pack.hex(),ref.pack_size if flag==1 else total,gen)
                children.append(child._accepted(owner) if ref.proven(owner) else child)
            else:raise ValueError('unknown reference state')
        node=Node(actual_owner,kind,payload,tuple(children));logical_bytes=node.logical_bytes()
        self.work['record_parse_bytes']+=len(raw);self.work['logical_hash_bytes']+=len(logical_bytes)
        if sha(logical_bytes)!=ref.logical:raise ValueError('logical binding differs')
        if record:self.consumed[(ref,owner)]=(ref,owner)
        return node
    def head(self):
        path=self.root/'HEAD'
        if not path.exists():return None
        raw=path.read_bytes();self.work['head_read_bytes']+=len(raw)
        value=json.loads(raw)
        if set(value)!={'revision','snapshot'}:raise ValueError('bad HEAD')
        return Pin(**value)._published()  # Single saved HEAD is the authority.
    @contextlib.contextmanager
    def lock(self):
        with (self.root/'writer.lock').open('a+b') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            try:yield
            finally:fcntl.flock(lock,fcntl.LOCK_UN)
    def _stage_root(self,ref,owner):
        if not ref.proven(owner):raise ValueError('unproved publication root')
        self.read(ref,owner)
        raw=envelope(ref,owner);pin=Pin(ref.logical,sha(raw))._published();self.work['root_hash_bytes']+=len(raw)
        self.immutable(self.root/'roots'/(pin.snapshot+'.json'),raw)
        return pin
    def _prepare_selection(self,pin):return pin.wire()
    def _check_selection(self,value):pass
    def _final_guard(self):
        final={**self.consumed,**{(r,o):(r,o) for r,o in self.pending}}
        for produced,scope in final.values():self.read(produced,scope,record=False)
    def _install_head(self,value):
        # One actual HEAD writer, shared by the original identity controls and
        # the root-archive contract. No mapping is published on its own.
        fd,temp=tempfile.mkstemp(dir=self.root)
        try:
            with os.fdopen(fd,'wb') as out:
                head=canonical(value);out.write(head);out.flush();os.fsync(out.fileno());self.work['file_syncs']+=1
                self.work['head_write_bytes']+=len(head);self.work['written_bytes']+=len(head)
            os.replace(temp,self.root/'HEAD');self.sync_dir(self.root)
        finally:Path(temp).unlink(missing_ok=True)
    def publish(self,ref,owner,expected,*,fault=None):
        pin=self._stage_root(ref,owner)
        if fault:fault('root_durable')
        selection=self._prepare_selection(pin)
        if fault:fault('selection_staged')
        with self.lock():
            if self.head()!=expected:raise ValueError('stale physical HEAD')
            self._check_selection(selection)
            self._final_guard()
            if fault:fault('before_head')
            self._install_head(selection)
            if fault:fault('head_published')
        self.pending.clear();self.consumed.clear()
        return pin
    def open(self,pin,owner):
        if not isinstance(pin,Pin):raise ValueError('exact physical snapshot pin required')
        raw=(self.root/'roots'/(pin.snapshot+'.json')).read_bytes();self.work['root_read_bytes']+=len(raw)
        self.work['root_hash_bytes']+=len(raw)
        if sha(raw)!=pin.snapshot:raise ValueError('root binding differs')
        try:
            if raw[:5]!=b'ROOT1':raise ValueError('wrong root version')
            size=int.from_bytes(raw[5:7],'big');at=7+size
            actual=raw[7:at].decode();logical=raw[at:at+32].hex();at+=32
            if len(raw)!=at+SLOT.size:raise ValueError('wrong root extent')
            flag,child,physical,offset,length,pack,total,generation=SLOT.unpack_from(raw,at)
            if actual!=owner or logical!=pin.revision:raise ValueError('wrong logical revision or owner')
            if flag!=2 or child.hex()!=logical:raise ValueError('root logical identity differs')
            ref=Ref(logical,physical.hex(),offset,length,pack.hex(),total,generation)
            if pin.approved:ref=ref._accepted(owner)
        except (struct.error,UnicodeError) as exc:raise ValueError('bad root envelope') from exc
        self.read(ref,owner)
        return ref


def leaf(owner,key,value):return Node(owner,1,key.to_bytes(4,'big')+value)
def branch(owner,children):return Node(owner,0,b'',tuple(children))

def lookup(store,root,owner,key):
    for depth in range(32):
        node=store.read(root,owner)
        if node.kind!=0 or node.payload or len(node.children)!=2:raise ValueError('unclassified route')
        root=node.children[(key>>(31-depth))&1]
        if root is None:return None
    node=store.read(root,owner)
    if node.kind!=1 or node.children or node.payload[:4]!=key.to_bytes(4,'big'):raise ValueError('wrong source coordinate')
    return node.payload[4:]


def change(store,root,owner,key,value,*,generation):
    pack=Pack(store,generation);path=[];current=root
    for depth in range(32):
        node=store.read(current,owner) if current is not None else branch(owner,(None,None))
        if node.kind!=0 or node.payload or len(node.children)!=2:raise ValueError('unclassified route')
        digit=(key>>(31-depth))&1;path.append((node.children,digit));current=node.children[digit]
    result=None if value is None else pack.put(leaf(owner,key,value))
    for children,digit in reversed(path):
        children=list(children);children[digit]=result
        result=None if children==[None,None] else pack.put(branch(owner,children))
    if result is None:raise ValueError('empty root outside this proof')
    return pack.seal(result)
