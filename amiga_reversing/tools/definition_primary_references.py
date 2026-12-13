"""Primary bounded record references, owned by the existing component root.

Logical JSON identities remain portable proof inputs. A reference also carries
its authenticated physical frame and sealed-set context; no runtime digest to
locator directory exists. Local children inherit the parent's immutable set.
Only a request-owned producer can hold an unsealed reference. It cannot pass a
publication guard until its data and name barriers complete.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import struct
import zlib
from dataclasses import dataclass

_ID=re.compile('[0-9a-f]{64}\\Z')
SCHEMA='restore-sealed-record-sets-v1'
REFERENCE='restore-primary-extent-v1'
MAX_RECORD=16*1024*1024
_ATTESTED=object()
_HEADER=struct.Struct('>4sIIH')
_LOCAL=struct.Struct('>Q32sQI')
_EXTERNAL=struct.Struct('>Q32sQI32sQI')


def digest(raw):return hashlib.sha256(raw).hexdigest()


_SOURCE=Path(__file__)
_SOURCE_SHA=digest(_SOURCE.read_bytes())


def require_current():
    from .definition_resources import read
    read(_SOURCE,sha256=_SOURCE_SHA,category='tool-source')


@dataclass(frozen=True,slots=True)
class Address:
    set_identity:str
    set_size:int
    offset:int
    length:int
    sha256:str
    generation:int

    def __post_init__(self):
        if (not _ID.fullmatch(self.set_identity) or not _ID.fullmatch(self.sha256)
            or any(type(v) is not int for v in (self.set_size,self.offset,self.length,self.generation))
            or self.generation<0 or self.offset<0 or self.length<=0 or self.offset+self.length>self.set_size):
            raise ValueError('invalid primary extent address')

    def record(self):return {k:getattr(self,k) for k in self.__slots__}


class Pending:
    """A one-shot operation lease; sealing drops its producer/buffer owner."""
    __slots__=('owner','resolved','entry')
    def __init__(self,owner,entry):
        object.__setattr__(self,'owner',owner);object.__setattr__(self,'resolved',None);object.__setattr__(self,'entry',entry)
    def __setattr__(self,*a):raise TypeError('closed primary lease')
    def resolve(self,address):
        if self.resolved is not None:raise ValueError('primary generation already resolved')
        object.__setattr__(self,'resolved',address);object.__setattr__(self,'owner',None)
    def address(self):
        if self.resolved is None:raise ValueError('unsealed primary generation')
        return self.resolved


class Identity(str):
    __slots__=('logical_size','binding','_attested')
    """Closed content identity with a primary physical reference, not a cache."""
    def __new__(cls,logical,logical_size,binding,*,_proof=None):
        if not isinstance(logical,str) or not _ID.fullmatch(logical) or type(logical_size) is not int or logical_size<0 or not isinstance(binding,(Address,Pending)):
            raise ValueError('invalid primary logical identity')
        obj=str.__new__(cls,logical)
        object.__setattr__(obj,'logical_size',logical_size);object.__setattr__(obj,'binding',binding)
        object.__setattr__(obj,'_attested',_proof is _ATTESTED)
        return obj
    def __setattr__(self,*a):raise TypeError('immutable primary identity')
    def __delattr__(self,*a):raise TypeError('immutable primary identity')
    def __deepcopy__(self,memo):return self
    @property
    def address(self):
        if isinstance(self.binding,Address):return self.binding
        return self.binding.address()


class EmptyIdentity(str):
    __slots__=()


class Page(bytes):
    """One contiguous digest vector with parent-owned child references."""
    def __new__(cls,children):
        if len(children)!=16:raise ValueError('invalid primary child vector')
        obj=bytes.__new__(cls,b''.join(bytes.fromhex(c) for c in children))
        from .definition_key_encoding import EMPTY
        object.__setattr__(obj,'children',tuple(EmptyIdentity(c) if c==EMPTY and not isinstance(c,Identity) else c for c in children));return obj
    def __setattr__(self,*a):raise TypeError('immutable primary page')
    def __delattr__(self,*a):raise TypeError('immutable primary page')
    def __deepcopy__(self,memo):return self


class PageText(str):
    __slots__=('children',)
    def __new__(cls,text,children):
        obj=str.__new__(cls,text);object.__setattr__(obj,'children',tuple(children));return obj
    def __setattr__(self,*a):raise TypeError('immutable primary page')
    def __delattr__(self,*a):raise TypeError('immutable primary page')
    def __deepcopy__(self,memo):return self


def _canonical(value):
    from .definition_checkpoint import canonical
    return canonical(value)


def _reference(identity,producer=None):
    if producer is not None and isinstance(identity.binding,Pending) and identity.binding.owner is producer:
        row=producer.entries[identity.binding.entry]
        return {'logical':str(identity),'size':identity.logical_size,'local':True,
                'offset':row[1],'length':len(row[0]),'sha256':row[3],'generation':producer.generation}
    if not identity._attested:
        if producer is None:raise ValueError('unattested primary root reference')
        raise ValueError('unattested primary input requires complete checked admission')
    return {'logical':str(identity),'size':identity.logical_size,'address':identity.address.record()}


def reference_slots(value,producer=None):
    """Borrow one closed value tree; allocate paths only for actual references."""
    slots=[]
    def visit(v,path):
        if isinstance(v,Identity):slots.append([path,_reference(v,producer)])
        elif isinstance(v,PageText):
            for n,child in enumerate(v.children):
                if isinstance(child,Identity):slots.append([path+[n],_reference(child,producer)])
        elif isinstance(v,dict):
            for k,x in v.items():visit(x,path+[k])
        elif isinstance(v,(list,tuple)):
            for n,x in enumerate(v):visit(x,path+[n])
    visit(value,[])
    return slots


def wire(value,producer=None):
    return {'schema':REFERENCE,'payload':value,'references':reference_slots(value,producer)}


def unwire(value,*,set_identity=None,set_size=None,generation=None,attested=False):
    if not isinstance(value,dict) or set(value)!={'schema','payload','references'} or value['schema']!=REFERENCE:
        raise ValueError('invalid primary record envelope')
    payload=value['payload'];seen=set();pages={}
    for path,ref in value['references']:
        key=tuple(path)
        if key in seen:raise ValueError('duplicate primary reference slot')
        seen.add(key)
        if ref.get('local'):
            if set_identity is None or ref['generation']!=generation:raise ValueError('unbound or stale primary generation')
            address=Address(set_identity,set_size,ref['offset'],ref['length'],ref['sha256'],generation)
        else:address=Address(**ref['address'])
        identity=Identity(ref['logical'],ref['size'],address,_proof=_ATTESTED if attested else None)
        at=payload
        for part in path[:-1]:at=at[part]
        if path and type(path[-1]) is int and isinstance(at,str):
            # A page's base64 string has sixteen schema-owned digest slots.
            prefix=tuple(path[:-1]);pages.setdefault(prefix,[at,{}])[1][path[-1]]=identity
        else:
            if not path:
                if at!=str(identity):raise ValueError('primary reference payload differs')
                payload=identity
            else:
                if at[path[-1]]!=str(identity):raise ValueError('primary reference payload differs')
                at[path[-1]]=identity
    import base64
    for path,(text,refs) in pages.items():
        raw=base64.b64decode(text,validate=True)
        if len(raw)!=512 or any(not 0<=n<16 for n in refs):raise ValueError('invalid primary page slots')
        children=[raw[n*32:n*32+32].hex() for n in range(16)]
        for n,identity in refs.items():
            if children[n]!=identity:raise ValueError('primary child identity differs')
            children[n]=identity
        at=payload
        for part in path[:-1]:at=at[part]
        at[path[-1]]=PageText(text,children)
    return payload


def _path_bytes(path):
    parts=[len(path).to_bytes(2,'big')]
    for part in path:
        if type(part) is int:
            if not 0<=part<1<<32:raise ValueError('primary slot coordinate outside uint32')
            parts.append(b'I'+part.to_bytes(4,'big'))
        elif type(part) is str:
            raw=part.encode('utf8')
            if len(raw)>65535:raise ValueError('primary slot field exceeds uint16')
            parts.append(b'S'+len(raw).to_bytes(2,'big')+raw)
        else:raise ValueError('invalid primary slot field')
    return b''.join(parts)


def encode(value,producer=None,*,payload=None):
    slots_source=reference_slots(value,producer)
    payload=_canonical(value) if payload is None else payload
    generation=producer.generation if producer is not None else 0
    slots=[]
    for at,ref in slots_source:
        slots.append(_path_bytes(at))
        if ref.get('local'):
            slots.append(b'L'+_LOCAL.pack(ref['size'],bytes.fromhex(ref['sha256']),ref['offset'],ref['length']))
        else:
            a=ref['address']
            slots.append(b'E'+_EXTERNAL.pack(ref['size'],bytes.fromhex(a['sha256']),a['offset'],a['length'],
                         bytes.fromhex(a['set_identity']),a['set_size'],a['generation']))
    body=_HEADER.pack(b'PRF1',generation,len(payload),len(slots)//2)+payload+b''.join(slots)
    if len(body)>MAX_RECORD:raise ValueError('primary record exceeds admitted bound')
    compressed=b'Z'+len(body).to_bytes(4,'big')+zlib.compress(body,6)
    return compressed if len(compressed)<len(body)+1 else b'R'+body


def _inflate(raw):
    if raw[:1]==b'Z':
        size=int.from_bytes(raw[1:5],'big')
        if size>MAX_RECORD:raise ValueError('oversized primary record')
        dec=zlib.decompressobj();body=dec.decompress(raw[5:],size+1)
        if len(body)!=size or not dec.eof or dec.unused_data:raise ValueError('invalid primary compressed frame')
    elif raw[:1]==b'R':body=raw[1:]
    else:raise ValueError('invalid primary frame')
    return body


def _decode_body(body,address,*,attested=False,identity=None,leaf_pool=False):
    try:
        magic,generation,size,count=_HEADER.unpack_from(body)
        if magic!=b'PRF1' or generation!=address.generation:raise ValueError('stale primary generation')
        from .definition_resources import parse_object,parsed,content_hash
        payload_raw=body[_HEADER.size:_HEADER.size+size]
        if identity is not None and not attested and (len(payload_raw)!=identity.logical_size or
                content_hash(payload_raw,category='primary-logical')!=identity):raise ValueError('primary logical content differs')
        payload=(parsed(payload_raw,identity=str(identity)) if leaf_pool and count==0 and attested else parse_object(payload_raw))
        at=_HEADER.size+size;slots=[]
        def take(n):
            nonlocal at
            if at+n>len(body):raise ValueError('truncated primary reference slots')
            value=body[at:at+n];at+=n;return value
        for _ in range(count):
            depth=int.from_bytes(take(2),'big');location=[]
            for _ in range(depth):
                kind=take(1)
                if kind==b'I':location.append(int.from_bytes(take(4),'big'))
                elif kind==b'S':location.append(take(int.from_bytes(take(2),'big')).decode('utf8'))
                else:raise ValueError('invalid primary slot path')
            value=payload
            for part in location[:-1]:value=value[part]
            if location and type(location[-1]) is int and isinstance(value,str):
                import base64
                vector=base64.b64decode(value,validate=True)
                logical=vector[location[-1]*32:location[-1]*32+32].hex()
            else:logical=value[location[-1]] if location else value
            kind=take(1)
            if kind==b'L':
                logical_size,physical,offset,length=_LOCAL.unpack(take(_LOCAL.size))
                ref={'logical':logical,'size':logical_size,'local':True,'sha256':physical.hex(),
                     'offset':offset,'length':length,'generation':generation}
            elif kind==b'E':
                logical_size,physical,offset,length,sealed,total,gen=_EXTERNAL.unpack(take(_EXTERNAL.size))
                ref={'logical':logical,'size':logical_size,'address':Address(sealed.hex(),total,offset,length,physical.hex(),gen).record()}
            else:raise ValueError('invalid primary reference kind')
            slots.append([location,ref])
        if at!=len(body):raise ValueError('extra primary reference bytes')
        return unwire({'schema':REFERENCE,'payload':payload,'references':slots},set_identity=address.set_identity,
                      set_size=address.set_size,generation=generation,attested=attested)
    except (IndexError,KeyError,struct.error,UnicodeError,TypeError) as error:
        raise ValueError('malformed primary record') from error



def decode(raw,address,*,attested=False):
    return _decode_body(_inflate(raw),address,attested=attested)


def path(root,address):return Path(root)/'record-sets'/(address.set_identity+'.records')


def read(root,identity,*,force=False,category='definition',parse=True):
    from . import definition_resources as resources
    require_current()
    if not isinstance(identity,Identity):raise ValueError('missing primary identity')
    if isinstance(identity.binding,Pending) and identity.binding.owner is not None:
        return identity.binding.owner.value(identity)
    address=identity.address
    raw=resources.read_extent(path(root,address),address,force=force,category=category)
    if not parse and identity._attested:return identity.logical_size
    frame=resources.current();key=(Path(root).absolute(),address,str(identity),identity.logical_size,identity._attested)
    cache=getattr(frame,'primary_decoded',None) if frame is not None and category!='index' else None
    if cache is None and frame is not None and category!='index':cache=frame.primary_decoded={}
    if cache is not None and key in cache:
        require_record_references(cache[key],category)
        return cache[key]
    body=_inflate(raw)
    try:count=_HEADER.unpack_from(body)[3]
    except struct.error as error:raise ValueError('truncated primary header') from error
    def build():
        value=resources.freeze(_decode_body(body,address,attested=identity._attested,identity=identity,
                                           leaf_pool=category!='index'))
        return value,resources.retained_size(value),None
    if category=='index' or count==0 or not identity._attested:
        value=build()[0]
    else:
        # Same existing bounded resource pool and ownership; no complete output
        # cache or independently authoritative locator table.
        with resources.POOL.lease(('primary-json',key),build) as value:pass
    require_record_references(value,category)
    if cache is not None:cache[key]=value
    return value



class Producer:
    """One operation-owned, child-first generation. No persisted locator map."""
    def __init__(self,root,*,generation=0):
        require_current()
        self.root=Path(root);self.generation=generation;self.entries=[];self._values=[];self.data=bytearray();self.sealed=False
        self.set_identity=None;self.set_size=None;self.identities={}
    def put(self,value,*,category="definition"):
        if self.sealed:raise ValueError('sealed primary generation cannot change')
        from .definition_resources import freeze
        value=freeze(value)
        require_record_references(value,category)
        raw=_canonical(value);logical=digest(raw)
        encoded=encode(value,self,payload=raw);physical=digest(encoded)
        if physical in self.identities:return self.identities[physical]
        offset=len(self.data);self.data.extend(encoded)
        identity=Identity(logical,len(raw),Pending(self,len(self.entries)),_proof=_ATTESTED)
        self.entries.append((encoded,offset,category,physical,identity));self._values.append(value)
        self.identities[physical]=identity
        return identity
    def value(self,identity):
        binding=identity.binding
        if not isinstance(binding,Pending) or binding.owner is not self or binding.entry>=len(self._values):raise ValueError('missing owned primary data')
        if self.entries[binding.entry][4] is not identity:raise ValueError('primary producer slot identity differs')
        value=self._values[binding.entry]
        if not getattr(value,'_proof_frozen',False) and digest(_canonical(value))!=identity:raise ValueError('owned primary data changed')
        return value
    def address(self,identity):
        if not self.sealed:raise ValueError('unsealed primary generation')
        binding=identity.binding
        if not isinstance(binding,Pending) or binding.entry>=len(self.entries):raise ValueError('missing owned primary data')
        entry=self.entries[binding.entry]
        if entry[4] is not identity:raise ValueError('primary producer slot identity differs')
        raw,offset=entry[0],entry[1]
        return Address(self.set_identity,self.set_size,offset,len(raw),entry[3],self.generation)
    def seal(self,*,fault=None):
        if self.sealed:return
        directory=self.root/'record-sets';directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.set_identity=digest(self.data);self.set_size=len(self.data)
        target=directory/(self.set_identity+'.records')
        def existing():
            if target.is_symlink() or not target.is_file():raise ValueError('invalid immutable set locator')
            if target.read_bytes()!=self.data:raise ValueError('immutable primary set changed')
        temp=None
        try:
            if target.exists():existing()
            else:
                fd,temp=tempfile.mkstemp(prefix='.pending-',dir=directory)
                with os.fdopen(fd,'wb') as out:
                    out.write(self.data)
                    if fault:fault('primary_data_written')
                    out.flush();os.fsync(out.fileno())
                if fault:fault('primary_data_durable')
                os.chmod(temp,0o400)
                # Install a complete, fsynced inode without replacing another
                # concurrent producer's identical immutable set/reader binding.
                # Unsupported filesystems refuse before any root publication.
                try:os.link(temp,target)
                except FileExistsError:existing()
            from .definition_components import _fsync_directory
            _fsync_directory(directory)
            if fault:fault('primary_name_durable')
            stat=target.stat();self.file_binding=(stat.st_dev,stat.st_ino,stat.st_size)
            self.sealed=True
            for identity in self.identities.values():identity.binding.resolve(self.address(identity))
            self._values.clear();self.data.clear()
        finally:
            if temp is not None:Path(temp).unlink(missing_ok=True)


def bind_root(root):
    require_current()
    from .definition_resources import current
    frame=current()
    if frame is not None:
        if not hasattr(frame,'primary_roots'):frame.primary_roots=set();frame.primary_producers={}
        frame.primary_roots.add(Path(root).absolute())


def active(root):
    from .definition_resources import current
    frame=current()
    return frame is not None and Path(root).absolute() in getattr(frame,'primary_roots',())


def put(root,value,*,category="definition"):
    from .definition_resources import current
    frame=current();root=Path(root).absolute()
    if frame is None or not active(root):raise ValueError('primary root not admitted')
    producer=frame.primary_producers.get(root)
    if producer is None or producer.sealed:
        producer=Producer(root,generation=0)
        frame.primary_producers[root]=producer
    require_record_references(value,category)
    identity=producer.put(value,category=category);frame.own_primary(identity)
    return {'sha256':identity,'size':identity.logical_size}


def require_record_references(value,category):
    if category=='index':return require_node_references(value)
    if category=='owner-metadata':
        group=value.get('fields',value)
        if group.get('kind')=='value':
            if not isinstance(group.get('object',{}).get('sha256'),Identity):raise ValueError('primary header lacks owned value')
        elif 'chunks' in group:
            if not isinstance(group['chunks'].get('index',{}).get('sha256'),Identity):raise ValueError('primary header lacks owned index')
        order=group.get('order')
        if isinstance(order,dict) and 'object' in order and not isinstance(order['object'].get('sha256'),Identity):raise ValueError('primary header lacks owned order')
    if category=='input-index' and isinstance(value,dict) and value.get('schema')=='restore-indexed-inputs-v2':
        for field in ('members','links','assembly_owners'):
            if field in value and not isinstance(value[field].get('sha256'),Identity):raise ValueError('primary input plan lacks owned index')


def require_node_references(value):
    from .definition_key_encoding import EMPTY
    if set(value)=={'children'}:
        children=value['children']
        if not isinstance(children,PageText) or any(c!=EMPTY and not isinstance(c,Identity) for c in children.children):
            raise ValueError('missing primary index child ownership')
    elif set(value)=={'run','next'} and not isinstance(value['next'],Identity):
        raise ValueError('missing primary run child ownership')


def seal(root):
    from .definition_resources import current
    frame=current();root=Path(root).absolute()
    producer=getattr(frame,'primary_producers',{}).get(root)
    if producer is not None:producer.seal()


def seal_root(manifest):
    from .definition_group_index import record
    logical=record(manifest);logical={k:v for k,v in logical.items() if k!='revision'}
    envelope=wire(logical)
    return {**manifest,'revision':digest(_canonical(envelope))}


def root_record(manifest):
    from .definition_group_index import record
    value=dict(record(manifest));revision=value.pop('revision')
    return {**wire(value),'revision':revision}


def open_root(value):
    if value.get('schema')!=REFERENCE:return value
    if set(value)!={'schema','payload','references','revision'}:raise ValueError('invalid primary root')
    envelope={k:v for k,v in value.items() if k!='revision'}
    if digest(_canonical(envelope))!=value['revision']:raise ValueError('primary root bytes differ')
    return {**unwire(envelope,attested=True),'revision':value['revision']}


# Read-only codec for authenticated older component descriptors. This is not a
# scanner on the edit path: the explicit migration consumes the complete old
# graph once, preserves all logical bytes, and emits primary capabilities.
_LEGACY_REF_EXTRAS={frozenset(x) for x in ((),('format',),('format','domain'),('start','end'),
    ('count','namespace'),('count','start','end','ordinal','section'),
    ('alias_of','count','start','end','ordinal','section'),('start','end','scope'),
    ('count','bucket','start','end'),('count','bucket'),
    ('ordinal','count'),('ordinal','count','meaning_sha256','references'),
    ('ordinal','count','start','end','types','bucket','assertion_id'))}


def migrate(current,*,expected_revision,fault=None,_stage=None):
    from . import definition_components as cc,definition_resources as resources
    from .definition_group_index import MetadataMap,CHUNKS
    from .definition_project_index import OwnerIndex,_node,EMPTY
    if expected_revision!=current.revision:raise ValueError('stale primary reference migration')
    if current.manifest.get('record_storage') is not None:raise ValueError('primary references already admitted')
    if not isinstance(current.manifest['groups'],MetadataMap):raise ValueError('legacy flat groups require checked indexed migration first')
    if _stage is not None:
        from .definition_projects import AdmissionOwnerStore
        if type(_stage) is not AdmissionOwnerStore or _stage.root!=current.store.root:raise ValueError('invalid canonical migration stage')
    current._fresh_export_subject(current.original);current.authenticate_objects()
    bind_root(current.store.root)
    memo={};visiting=set();root=current.store.root
    def object_ref(row,*,index=False):
        identity=row['sha256'];wire_size=row['size'];size=int(wire_size,16) if isinstance(wire_size,str) else wire_size
        if isinstance(identity,Identity):return dict(row)
        token=(identity,index)
        if token in memo:return {**row,'sha256':memo[token]['sha256']}
        if token in visiting:raise ValueError('cyclic legacy reference graph')
        visiting.add(token)
        if index:
            # Existing validated native index decoder owns page/run semantics.
            node=_node(root,identity,size=size)
            if node[0]=='empty':value={'empty':True}
            elif node[0]=='run':
                child=object_ref({'sha256':node[2],'size':_size(node[2])},index=True)
                value={'run':''.join(format(n,'x') for n in node[1]),'next':child['sha256']}
            elif node[0]=='page':
                from .definition_project_index import page_child
                import base64
                children=[]
                for n in range(16):
                    child=page_child(node[1],n)
                    children.append(child if child==EMPTY else object_ref({'sha256':child,'size':_size(child)},index=True)['sha256'])
                page=Page(children);value={'children':PageText(base64.b64encode(page).decode(),page.children)}
            else:value={'key':node[1],'value':transform(node[2])}
        else:value=transform(cc._read(root,{**row,'size':size}))
        result=put(root,value)
        if result['sha256']!=identity or result['size']!=size:
            raise ValueError('primary migration changed logical content; no proof refresh allowed')
        memo[token]=result;visiting.remove(token)
        return {**row,'sha256':result['sha256']}
    def _size(identity):
        # Only this authenticated legacy traversal lacks parent-carried sizes.
        # The exact bytes are validated here, once at explicit admission.
        path=root/'objects'/(identity+'.json')
        return len(resources.read(path,sha256=identity,category='index'))
    def transform(value,path=()):
        if isinstance(value,dict):
            if 'sha256' in value and 'size' in value:
                if path and path[-1]=='input' and dict(value)==current.manifest['header']['input']:return dict(value)
                extras=frozenset(set(value)-{'sha256','size'})
                if extras not in _LEGACY_REF_EXTRAS and not ('alias_of' in extras and extras-{'alias_of'} in _LEGACY_REF_EXTRAS):raise ValueError('unsupported legacy reference role at '+repr(path)+': '+repr(sorted(value)))
                return object_ref(value,index='format' in value)
            return {k:transform(v,path+(k,)) for k,v in value.items()}
        if isinstance(value,(list,tuple)):return [transform(v,path+(n,)) for n,v in enumerate(value)]
        return value
    groups={}
    for name,group in current.manifest['groups'].items():
        updated=dict(group)
        if group['kind']=='value':updated['object']=object_ref(group['object'])
        else:
            chunks=group['chunks']
            if not isinstance(chunks,MetadataMap):raise ValueError('legacy group lacks indexed owner closure')
            descriptor=object_ref(chunks.descriptor,index=True)
            updated['chunks']=MetadataMap(root,descriptor)
        order=cc.order_object(group)
        if order is not None:
            # Order is a primary object, distinct from a literal authored list.
            updated['order']={**group['order'],'object':object_ref(order)}
        groups[name]=updated
    old=current.manifest['groups']
    admitted=MetadataMap.create(root,groups,groups=True,domain=old.index.domain)
    if admitted.descriptor!=old.descriptor:raise ValueError('primary admission changed accepted group identity')
    candidate={**current.manifest,'groups':admitted,'record_storage':{'schema':SCHEMA}}
    if 'routine_attribution_index' in candidate:
        candidate['routine_attribution_index']={**candidate['routine_attribution_index'],
            'groups':admitted.descriptor,
            'index':object_ref(candidate['routine_attribution_index']['index'],index=True)}
    publisher=current.store if _stage is None else _stage
    with publisher._lock(exclusive=True):
        if _stage is None and current.store._head_unlocked()!=expected_revision:raise ValueError('stale primary reference publication')
        current._fresh_export_subject(current.original)
        candidate=cc._publish(publisher,candidate,fault=fault)
    return current._successor(candidate)
