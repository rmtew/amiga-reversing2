"""Disposable two-cell file protocol. No production imports or format adoption.

One DATA file, direct independently hashed extents, one authoritative HEAD.
The archive is deliberately <=3 entries: this cannot qualify an index/store.
"""
from dataclasses import dataclass
import hashlib,json,os
from contextlib import contextmanager
import time,tempfile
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

# Connected feasibility discriminator only. Not a proposed Restore encoding.
# Canonical compressed binary routes: keys <=96 bytes, route <=16 branches,
# extent <=4096 bytes. No whole DATA scan, locator map or warm object cache.
@dataclass(frozen=True)
class Link:
    ref:Ref
    logical:str
    height:int=0
    def row(self):return self.ref.row()+[self.logical,self.height]
    @classmethod
    def read(cls,row):
        if not isinstance(row,list) or len(row)!=5:raise ValueError('link shape')
        if type(row[4]) is not int or not 0<=row[4]<=16:raise ValueError('route bound')
        return cls(Ref.read(row[:3]),row[3],row[4])


@dataclass(frozen=True)
class Edit:
    before:bytes
    claims:dict
    ranges:tuple
    changes:dict


def bits(key):
    if not isinstance(key,bytes) or not 0<len(key)<=96:raise ValueError('key bounds')
    # Prefix-free and lexicographically ordered, including short/long names.
    return ''.join('1'+format(b,'08b') for b in key)+'0'


def common(a,b):
    return a[:next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))]


class IndexedProbe(Probe):
    """Disposable primary tree + committed selection tree in the same DATA/HEAD.

    Logical nodes omit physical placement. Every edge contains both identities.
    Full node bytes are freshly authenticated, then meaning is checked. Builders
    retain only a changed path; there is no persistent derived lookup authority.
    Sole intended writers coordinate through the DATA advisory lock. External
    post-check mutation is NOT prevented; authenticated readers must refuse it.
    """
    def __init__(self,*a,**kw):
        super().__init__(*a,**kw)
        self.cost.update(nodes=0,routes=0,max_depth=0,hash_bytes=0,parse_bytes=0,
                         logical_hash_bytes=0,written_nodes=0,payload_reads=0,
                         validation_bytes=0,head_read_bytes=0,index_read_bytes=0,
                         index_written_bytes=0,payload_bytes=0,reserved_bytes=0,reservations=0,
                         unwritten_reserved_bytes=0,abandoned_bytes=0,retries=0,
                         reservation_locks=0,publication_locks=0,
                         reservation_wait_seconds=0.0,reservation_held_seconds=0.0,
                         publication_wait_seconds=0.0,publication_held_seconds=0.0)
        self.payload_keys=[]
        self.consumed={};self.written={};self.locked=False;self.lock_kind=None
        self.lock_cost={k:0 for k in self.cost};self.reservations=[]
        self.reservation_gate=lambda ref:None;self.pending=None;self.reservation_ceiling=None;self.staged_pin=None;self.payload_refs={}
    @contextmanager
    def coordinated_lock(self,kind):
        import fcntl
        with self.data.open('r+b') as guard:
            started=time.monotonic();fcntl.flock(guard,fcntl.LOCK_EX)
            acquired=time.monotonic();self.cost[kind+'_wait_seconds']+=acquired-started
            before=dict(self.cost);self.cost[kind+'_locks']+=1;self.lock_kind=kind
            if kind=='publication':self.locked=True
            try:yield guard
            finally:
                self.cost[kind+'_held_seconds']+=time.monotonic()-acquired
                for key,value in self.cost.items():
                    if key!='max_depth':self.lock_cost[key]+=value-before[key]
                self.locked=False;self.lock_kind=None;fcntl.flock(guard,fcntl.LOCK_UN)
    def append(self,value):
        if self.lock_kind is not None:raise AssertionError('construction under coordinated lock')
        raw=wire(value)
        if not 0<len(raw)<=4096:raise ValueError('extent bounds')
        if self.reservation_ceiling is not None and self.cost['reserved_bytes']+len(raw)>self.reservation_ceiling:
            raise ValueError('reservation budget')
        # One O(1) reservation: extend EOF while coordinated, then write only
        # our disjoint range outside both reservation and publication locks.
        with self.coordinated_lock('reservation') as f:
            offset=os.fstat(f.fileno()).st_size
            if offset>2**63-1-len(raw):raise ValueError('offset bounds')
            os.ftruncate(f.fileno(),offset+len(raw))
            self.cost['reserved_bytes']+=len(raw);self.cost['reservations']+=1
        ref=Ref(offset,len(raw),digest(raw));self.reservations.append(ref)
        self.cost['hash_bytes']+=ref.size
        written=0
        try:
            self.reservation_gate(ref)
            fd=os.open(self.data,os.O_WRONLY|os.O_NOFOLLOW)
            try:
                while written<len(raw):
                    count=os.pwrite(fd,raw[written:],offset+written)
                    if count<=0:raise OSError('short extent write')
                    written+=count;self.cost['append_bytes']+=count
                    if value.get('t')!='value':self.cost['index_written_bytes']+=count
            finally:os.close(fd)
        except BaseException:
            self.cost['unwritten_reserved_bytes']+=len(raw)-written
            raise
        self.written[ref]=True;self.cost['written_nodes']+=1
        if value.get('t')=='value':self.payload_refs[ref]=bytes.fromhex(value['k'])
        return ref
    def extent(self,ref):
        if self.lock_kind is not None:raise AssertionError('decode under coordinated lock')
        value=super().extent(ref)
        self.consumed[ref]=True
        self.cost['hash_bytes']+=ref.size;self.cost['parse_bytes']+=ref.size
        if value.get('t')=='value':
            self.cost['payload_bytes']+=ref.size;self.payload_keys.append(bytes.fromhex(value['k']))
            self.payload_refs[ref]=bytes.fromhex(value['k'])
        else:self.cost['index_read_bytes']+=ref.size
        return value
    def head_raw(self):
        raw=super().head_raw()
        self.cost['head_read_bytes']+=len(raw or b'')
        return raw
    def state(self,raw=None):
        raw=self.head_raw() if raw is None else raw
        if raw is None:return None,None
        row=json.loads(raw)
        if set(row)!={'v','current','tree','history'} or row['v']!=1:raise ValueError('HEAD schema')
        tree=Link.read(row['tree']);history=Link.read(row['history'])
        if tuple(row['current'])!=(tree.logical,tree.ref.sha256):raise ValueError('HEAD pin')
        return tree,history
    def node(self,link,depth=0):
        if depth>16:raise ValueError('route bound')
        self.cost['nodes']+=1;self.cost['max_depth']=max(self.cost['max_depth'],depth)
        row=self.extent(link.ref)
        if row.get('t')=='leaf' and set(row)=={'t','k','v'}:
            key=bytes.fromhex(row['k']);bits(key)
            value=Ref.read(row['v']);meaning={'t':'leaf','k':row['k'],'v':value.sha256}
            if link.height!=0:raise ValueError('height binding')
        elif row.get('t')=='branch' and set(row)=={'t','p','a','b'}:
            if len(row['p'])>865 or set(row['p'])-{'0','1'}:raise ValueError('prefix shape')
            a,b=Link.read(row['a']),Link.read(row['b'])
            if link.height!=1+max(a.height,b.height):raise ValueError('height binding')
            meaning={'t':'branch','p':row['p'],'a':[a.logical,a.height],'b':[b.logical,b.height]}
        else:raise ValueError('node schema')
        raw=wire(meaning);self.cost['logical_hash_bytes']+=len(raw)
        if digest(raw)!=link.logical:raise ValueError('logical binding')
        return row
    def logical_digest(self,value):
        raw=wire(value);self.cost['logical_hash_bytes']+=len(raw)
        return digest(raw)
    def leaf(self,key,value):
        bits(key)
        if not isinstance(value,bytes) or len(value)>1024:raise ValueError('value bounds')
        payload=self.append({'t':'value','k':key.hex(),'v':value.hex()})
        row={'t':'leaf','k':key.hex(),'v':payload.row()}
        return Link(self.append(row),self.logical_digest({'t':'leaf','k':row['k'],'v':payload.sha256}))
    def value(self,row):
        value=self.extent(Ref.read(row['v']))
        if set(value)!={'t','k','v'} or value['t']!='value' or value['k']!=row['k']:raise ValueError('payload ownership')
        return bytes.fromhex(value['v'])
    def branch(self,p,a,b):
        height=1+max(a.height,b.height)
        if height>16:raise ValueError('route bound')
        row={'t':'branch','p':p,'a':a.row(),'b':b.row()}
        return Link(self.append(row),self.logical_digest({'t':'branch','p':p,'a':[a.logical,a.height],'b':[b.logical,b.height]}),height)
    def point(self,tree,key):
        target=bits(key);depth=0;self.cost['routes']+=1
        while tree is not None:
            row=self.node(tree,depth)
            if row['t']=='leaf':
                if bytes.fromhex(row['k'])!=key:return None
                self.cost['payload_reads']+=1
                return self.value(row)
            p=row['p']
            if not target.startswith(p):return None
            tree=Link.read(row['b' if target[len(p)]=='1' else 'a']);depth+=1
        return None
    def interval(self,tree,lo,hi,*,limit=8):
        if lo>=hi:raise ValueError('range order')
        lower,upper=bits(lo),bits(hi);out=[];self.cost['routes']+=1
        def visit(link,depth):
            if link is None:return
            row=self.node(link,depth)
            if row['t']=='leaf':
                key=bytes.fromhex(row['k'])
                if lo<=key<hi:
                    out.append((key,self.value(row)));self.cost['payload_reads']+=1
                    if len(out)>limit:raise ValueError('range result bound')
            else:
                p=row['p']
                # A subtree's encoded keys lie within its prefix interval.
                for bit,child in [('0','a'),('1','b')]:
                    prefix=p+bit
                    if prefix+'1'*866>=lower and prefix<upper:visit(Link.read(row[child]),depth+1)
        visit(tree,0)
        return out
    def update(self,tree,key,value,depth=0):
        if depth>16:raise ValueError('route bound')
        if tree is None:return None if value is None else self.leaf(key,value)
        row=self.node(tree,depth);target=bits(key)
        p=bits(bytes.fromhex(row['k'])) if row['t']=='leaf' else row['p']
        shared=common(p,target)
        if shared!=p:
            if value is None:return tree
            new=self.leaf(key,value)
            return self.branch(shared,new,tree) if target[len(shared)]=='0' else self.branch(shared,tree,new)
        if row['t']=='leaf':
            if value is None:return None
            if self.value(row)==value:return tree
            return self.leaf(key,value)
        side='b' if target[len(p)]=='1' else 'a';other='a' if side=='b' else 'b'
        child=self.update(Link.read(row[side]),key,value,depth+1)
        if child is None:return Link.read(row[other])
        if child.row()==row[side]:return tree
        return self.branch(p,child,Link.read(row[other])) if side=='a' else self.branch(p,Link.read(row[other]),child)
    def prepare_edit(self,changes,*,reads=(),ranges=()):
        before=self.head_raw();tree,_=self.state(before)
        claims={k:self.point(tree,k) for k in set(reads)|set(changes)}
        claimed_ranges=tuple((lo,hi,tuple(self.interval(tree,lo,hi))) for lo,hi in ranges)
        return Edit(before,claims,claimed_ranges,dict(changes))
    def selection(self,selection):
        _,history=self.state()
        key=b'L'+selection.encode() if isinstance(selection,str) else b'S'+selection[1].encode()
        value=self.point(history,key)
        if value is None:raise ValueError('not committed')
        self.cost['parse_bytes']+=len(value) # decode the selected history payload too
        row=json.loads(value);link=Link.read(row['tree'])
        if row['pin']!=[link.logical,link.ref.sha256]:raise ValueError('archive pin binding')
        if (link.logical!=selection if isinstance(selection,str) else tuple(row['pin'])!=selection):raise ValueError('exact pin')
        return link
    def read_point(self,selection,key):return self.point(self.selection(selection),key)
    def read_range(self,selection,lo,hi):return self.interval(self.selection(selection),lo,hi)
    def commit(self,edit,*,gate=lambda phase:None):
        from tests.restore_workflow.index_budget import BUDGET
        if self.reservation_ceiling is not None:raise ValueError('nested transaction')
        self.reservation_ceiling=self.cost['reserved_bytes']+BUDGET.write_bytes
        try:return self.commit_attempts(edit,gate=gate)
        finally:self.reservation_ceiling=None
    def commit_attempts(self,edit,*,gate=lambda phase:None):
        # Finite retries; every discarded build, reservation, sync and final
        # verification remains charged. Never redo semantic work under lock.
        for attempt in range(3):
            start=self.cost['reserved_bytes']
            try:proposal=self.stage(edit,gate=gate)
            except BaseException:
                self.cost['abandoned_bytes']+=self.cost['reserved_bytes']-start
                if self.pending is not None:self.pending.unlink(missing_ok=True)
                raise
            try:accepted=self.publish_staged(proposal,gate=gate)
            except BaseException:
                self.discard(proposal);raise
            if accepted:return proposal['pin']
            self.discard(proposal);self.cost['retries']+=1
        raise ValueError('HEAD contention retry bound')
    def discard(self,proposal):
        self.cost['abandoned_bytes']+=proposal['reserved_bytes']
        if proposal['pending'] is not None:proposal['pending'].unlink(missing_ok=True)
    def stage(self,edit,*,gate=lambda phase:None):
        if self.locked:raise AssertionError('stage under publication lock')
        self.consumed={};self.written={};self.pending=None;self.payload_refs={};start=self.cost['reserved_bytes']
        before=self.head_raw();tree,history=self.state(before)
        for key,value in edit.claims.items():
            if self.point(tree,key)!=value:raise ValueError('dependency conflict')
        for lo,hi,expected in edit.ranges:
            if tuple(self.interval(tree,lo,hi))!=expected:raise ValueError('namespace conflict')
        for key,value in sorted(edit.changes.items()):tree=self.update(tree,key,value)
        if tree is None:raise ValueError('empty fixture tree')
        pin=(tree.logical,tree.ref.sha256);entry=wire({'pin':pin,'tree':tree.row()})
        first=b'L'+pin[0].encode();exact=b'S'+pin[1].encode()
        if self.point(history,first) is None:history=self.update(history,first,entry)
        history=self.update(history,exact,entry);self.staged_pin=pin
        gate('data_appended')
        with self.data.open('rb') as f:os.fsync(f.fileno())
        self.cost['data_syncs']+=1;gate('data_synced')
        raw=wire({'v':1,'current':pin,'tree':tree.row(),'history':history.row()})
        if len(raw)>512:raise ValueError('HEAD bound')
        return {'before':before,'pin':pin,'raw':raw,'pending':None,
                'refs':tuple(self.consumed.keys()|self.written.keys()),
                'reserved_bytes':self.cost['reserved_bytes']-start}
    def verify_bytes(self,ref):
        # No JSON reconstruction or routing: exact sealed consumed/new spans.
        fd=os.open(self.data,os.O_RDONLY|os.O_NOFOLLOW)
        try:raw=os.pread(fd,ref.size,ref.offset)
        finally:os.close(fd)
        self.cost['read_bytes']+=len(raw);self.cost['hash_bytes']+=len(raw)
        self.cost['validation_bytes']+=len(raw)
        if ref in self.payload_refs:
            self.cost['payload_bytes']+=len(raw);self.payload_keys.append(self.payload_refs[ref])
        else:self.cost['index_read_bytes']+=len(raw)
        if len(raw)!=ref.size or digest(raw)!=ref.sha256:raise ValueError('extent bytes differ')
    def publish_staged(self,proposal,*,gate=lambda phase:None):
        with self.coordinated_lock('publication'):
            if self.head_raw()!=proposal['before']:return False
            # Only the already encoded <=512-byte HEAD is written/synced here.
            # A stale candidate performs no HEAD write or durability barrier.
            fd,name=tempfile.mkstemp(prefix='HEAD.pending-',dir=self.root)
            proposal['pending']=self.pending=Path(name)
            with os.fdopen(fd,'wb') as f:
                f.write(proposal['raw']);f.flush();self.cost['head_bytes']+=len(proposal['raw']);gate('head_written')
                os.fsync(f.fileno())
            self.cost['head_syncs']+=1;gate('head_synced')
            raw=proposal['pending'].read_bytes();self.cost['head_read_bytes']+=len(raw)
            if raw!=proposal['raw']:raise ValueError('pending HEAD differs')
            for ref in proposal['refs']:self.verify_bytes(ref)
            gate('checked');os.replace(proposal['pending'],self.head);gate('replaced')
            self.sync_dir();gate('directory_synced')
            return True
