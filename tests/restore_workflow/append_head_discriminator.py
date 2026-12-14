"""Disposable two-cell file protocol. No production imports or format adoption.

One DATA file, direct independently hashed extents, one authoritative HEAD.
The archive is deliberately <=3 entries: this cannot qualify an index/store.
"""
from dataclasses import dataclass
import hashlib,json,os
from pathlib import Path


def wire(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def digest(raw):return hashlib.sha256(raw).hexdigest()
def logical(values):return digest(wire({k:v.hex() for k,v in sorted(values.items())}))


@dataclass(frozen=True)
class Ref:
    offset:int
    size:int
    sha256:str
    def row(self):return [self.offset,self.size,self.sha256]
    @classmethod
    def read(cls,row):
        if not isinstance(row,list) or len(row)!=3:raise ValueError('extent shape')
        result=cls(*row)
        if type(result.offset) is not int or type(result.size) is not int or result.offset<0 or not 0<result.size<=4096:raise ValueError('extent bounds')
        return result


@dataclass(frozen=True)
class Proposal:
    before:bytes|None
    pin:tuple
    snapshot:Ref
    archive:Ref


class Probe:
    def __init__(self,root,*,create=False):
        self.root=Path(root);self.data=self.root/'DATA';self.head=self.root/'HEAD'
        self.cost={'append_bytes':0,'head_bytes':0,'read_bytes':0,'data_syncs':0,'head_syncs':0,'directory_syncs':0}
        if create:
            self.root.mkdir();self.data.write_bytes(b'')
            with self.data.open('rb') as f:os.fsync(f.fileno())
            self.sync_dir() # Bootstrap name durability, outside publication cost.
            self.cost['directory_syncs']=0
    def sync_dir(self):
        fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd);self.cost['directory_syncs']+=1
        finally:os.close(fd)
    def append(self,value):
        raw=wire(value)
        with self.data.open('ab') as f:
            offset=f.tell();f.write(raw);f.flush()
        self.cost['append_bytes']+=len(raw)
        return Ref(offset,len(raw),digest(raw))
    def extent(self,ref):
        # Fresh path open, never a cached builder object or whole-file hash.
        ref=Ref.read(ref.row())
        fd=os.open(self.data,os.O_RDONLY|os.O_NOFOLLOW)
        try:raw=os.pread(fd,ref.size,ref.offset)
        finally:os.close(fd)
        self.cost['read_bytes']+=len(raw)
        if len(raw)!=ref.size or digest(raw)!=ref.sha256:raise ValueError('extent bytes differ')
        return json.loads(raw)
    def head_raw(self):return self.head.read_bytes() if self.head.exists() else None
    def entries(self,head=None):
        head=self.head_raw() if head is None else head
        if head is None:return []
        h=json.loads(head)
        if h['owner']!='main':raise ValueError('owner')
        row=self.extent(Ref.read(h['archive']))
        if row['kind']!='committed' or len(row['entries'])>3:raise ValueError('archive shape')
        return row['entries']
    def snapshot(self,pin,ref):
        if ref.sha256!=pin[1]:raise ValueError('exact snapshot pin')
        root=self.extent(ref)
        if root['owner']!='main' or set(root['cells'])!={'a','b'}:raise ValueError('source ownership')
        values={};closure=[ref]
        for key,row in root['cells'].items():
            child=Ref.read(row);leaf=self.extent(child);closure.append(child)
            if leaf['owner']!='main' or leaf['key']!=key:raise ValueError('leaf owner/key')
            values[key]=bytes.fromhex(leaf['value'])
        if logical(values)!=pin[0] or root['logical']!=pin[0]:raise ValueError('logical state differs')
        return values,closure
    def open(self,selection):
        entries=self.entries()
        # Logical callers select the first committed representation. Exact
        # callers select the precise pair. DATA presence is not commitment.
        match=next((e for e in entries if (e['pin'][0]==selection if isinstance(selection,str) else tuple(e['pin'])==selection)),None)
        if match is None:raise ValueError('not committed')
        return self.snapshot(tuple(match['pin']),Ref.read(match['snapshot']))[0]
    def prepare(self,values,order=('a','b')):
        before=self.head_raw();entries=self.entries(before)
        if len(entries)>=3:raise ValueError('tiny discriminator only')
        refs={k:self.append({'owner':'main','key':k,'value':values[k].hex()}) for k in order}
        ref=self.append({'owner':'main','logical':logical(values),'cells':{k:r.row() for k,r in refs.items()}})
        pin=(logical(values),ref.sha256)
        archive=self.append({'kind':'committed','entries':entries+[{'pin':list(pin),'snapshot':ref.row()}]})
        return Proposal(before,pin,ref,archive)
    def publish(self,proposal,*,gate=lambda phase:None,omit_data_sync=False):
        gate('data_appended')
        if not omit_data_sync:
            with self.data.open('rb') as f:os.fsync(f.fileno())
            self.cost['data_syncs']+=1
        gate('data_synced')
        raw=wire({'owner':'main','current':list(proposal.pin),'archive':proposal.archive.row()})
        pending=self.root/'HEAD.pending';pending.write_bytes(raw);self.cost['head_bytes']+=len(raw)
        gate('head_written')
        with pending.open('rb') as f:os.fsync(f.fileno())
        self.cost['head_syncs']+=1;gate('head_synced')
        if self.head_raw()!=proposal.before:raise ValueError('stale HEAD')
        old=self.entries(proposal.before)
        if proposal.before is not None:
            pin=tuple(json.loads(proposal.before)['current']);entry=next(e for e in old if tuple(e['pin'])==pin)
            self.snapshot(pin,Ref.read(entry['snapshot'])) # Actually consumed preimage.
        self.snapshot(proposal.pin,proposal.snapshot)
        actual=self.extent(proposal.archive)
        expected=old+[{'pin':list(proposal.pin),'snapshot':proposal.snapshot.row()}]
        if actual!={'kind':'committed','entries':expected}:raise ValueError('archive binding')
        gate('checked')
        os.replace(pending,self.head);gate('replaced')
        self.sync_dir();gate('directory_synced')
        return proposal.pin
