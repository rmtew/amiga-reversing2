"""One combined counterfactual encoding for the existing store, test-only.

No alternate traversal, writer, solver or persisted lookup is supplied here.
Admission emits explicit version/domain descriptors; ordinary operations keep
using OwnerIndex, MetadataMap and the atomic component publisher.
"""
import contextlib
import contextvars
import functools
import re
import struct
from unittest.mock import patch

MAGIC=b'RSH\x00\x01'
FORMAT='definition-schema-keys-prototype-v1'
COORD=re.compile(r'([0-9a-f]{8}):([0-9a-f]{8})(.*)\Z')
CELL=re.compile(r'([0-9]{2}):([0-9a-f]{8})\Z')
# Explicit v1 source schema, not a table learned from the test fixture.
# Prefix entries end in /; their arbitrary suffix is encoded losslessly.
FAMILIES=tuple(sorted(('definitions/facts','definitions/label_requests','definitions/labels',
 'definitions/relative_dispatches','definitions/spans','legacy_audit','definitions','policy','source_globals',
 'record_projection_inputs','source_record_views','source_routine_inputs','source_expression_ownership','source_policy_inputs','review_notes','predicate_reviews/',
 *(f'policy/{k}' for k in ('absolute_code_labels','absolute_storage_slots','abstract_regions','bootblock',
 'custom_structs','data_block_layouts','entry_comments','entry_register_seeds','execution_views','function_summaries',
 'library','manual_data_references','manual_representations','manual_runtime_address_refs','resident','rsset_layout_regions',
 'rsset_use_site_bindings','seeded_code_entrypoints','seeded_code_labels','seeded_entities','suppressed_seeded_items',
 'target_equates','target_type')),'source_dependencies','source_dependency_rows',
 'source_globals/declarations','source_globals/expressions','source_globals/labels','source_globals/runtime_aliases',
 'source_globals/schema','source_presentation','source_routine_boundaries/','source_scope_epoch','source_selections',
 'source_type_inputs/')))
DOMAIN=contextvars.ContextVar('codec_comparison_domain',default='utf8')
WRITING=contextvars.ContextVar('codec_comparison_write',default=False)
CATEGORY=contextvars.ContextVar('codec_comparison_category',default=None)


def encode(value):
    """Natural widths, no dropped values or reserved padding."""
    if value is None:return b'n'
    if type(value) is bool:return b't' if value else b'f'
    if isinstance(value,int):return (b'i'+struct.pack('>q',value) if value<0 else b'u'+struct.pack('>Q',value))
    if isinstance(value,float):return b'd'+struct.pack('>d',value)
    if isinstance(value,str):
        if re.fullmatch('[0-9a-f]{64}',value):return b'h'+bytes.fromhex(value)
        raw=value.encode();return b's'+struct.pack('>I',len(raw))+raw
    if isinstance(value,(list,tuple)):
        return b'l'+struct.pack('>I',len(value))+b''.join(encode(v) for v in value)
    if isinstance(value,dict):
        return b'o'+struct.pack('>I',len(value))+b''.join(encode(k)+encode(value[k]) for k in sorted(value))
    raise TypeError(type(value))


def decode(raw):
    view=memoryview(raw);at=len(MAGIC)
    def take(n):
        nonlocal at
        if at+n>len(view):raise ValueError('truncated authenticated source header')
        v=view[at:at+n];at+=n;return v
    def item():
        tag=bytes(take(1))
        if tag==b'n':return None
        if tag in (b't',b'f'):return tag==b't'
        if tag in (b'i',b'u',b'd'):return struct.unpack({b'i':'>q',b'u':'>Q',b'd':'>d'}[tag],take(8))[0]
        if tag==b'h':return bytes(take(32)).hex()
        if tag==b'p':return {'page':bytes(take(512)).hex()}
        if tag==b's':return bytes(take(struct.unpack('>I',take(4))[0])).decode()
        if tag in (b'o',b'l'):
            count=struct.unpack('>I',take(4))[0]
            if count>len(view)-at:raise ValueError('invalid authenticated source header count')
            if tag==b'l':return [item() for _ in range(count)]
            out={};prior=None
            for _ in range(count):
                k=item()
                if not isinstance(k,str) or (prior is not None and k<=prior):raise ValueError('noncanonical source header key')
                out[k]=item();prior=k
            return out
        raise ValueError('unknown source header wire tag')
    value=item()
    if at!=len(view):raise ValueError('trailing authenticated source header bytes')
    return value


def family(key):
    for n,prefix in enumerate(FAMILIES,1):
        if key==prefix or (prefix.endswith('/') and key.startswith(prefix)):
            tail=key[len(prefix):]
            if prefix=='source_routine_boundaries/' and not re.fullmatch('[0-9a-f]{8}',tail):continue
            return n,tail
    return None


def domain_for(keys,groups=False):
    keys=list(keys)
    if groups and all(family(k) is not None for k in keys):return 'families'
    if keys and all(COORD.fullmatch(k) for k in keys):return 'coordinates'
    return 'utf8'


@contextlib.contextmanager
def combined_codec():
    import json
    from amiga_reversing.tools import definition_components as cc,definition_checkpoint as dc
    from amiga_reversing.tools import definition_project_index as index,definition_group_index as groups,definition_routine_index as routine
    old_route=index._route;old_canonical=dc.canonical;old_loads=json.loads;old_put=cc._put
    old_init=index.OwnerIndex.__init__;old_create=index.OwnerIndex.create.__func__
    old_map_create=groups.MetadataMap.create.__func__;old_prepare=routine.prepare
    def route(key):
        kind=DOMAIN.get()
        if kind=='utf8':return old_route(key)
        if kind=='coordinates':
            m=COORD.fullmatch(key)
            if not m:raise ValueError('coordinate key outside authenticated domain: '+key)
            raw=bytes.fromhex(m[1]+m[2]);tail=m[3]
            # Fixed coordinate fields followed by a prefix-free literal suffix.
            bits=[int(b) for byte in raw for b in f'{byte:08b}']
            from amiga_reversing.tools.definition_binary_index import _bits
            bits+=list(_bits(tail))
        elif kind=='intervals':
            m=CELL.fullmatch(key)
            if not m or int(m[1])>32:raise ValueError('interval key outside authenticated domain')
            raw=bytes([int(m[1])])+bytes.fromhex(m[2]);bits=[int(b) for byte in raw for b in f'{byte:08b}']
        elif kind=='families':
            value=family(key)
            if value is None:raise ValueError('source family outside authenticated domain: '+key)
            ordinal,tail=value
            raw=struct.pack('>H',ordinal);bits=[int(b) for byte in raw for b in f'{byte:08b}']
            from amiga_reversing.tools.definition_binary_index import _bits
            if FAMILIES[ordinal-1]=='source_routine_boundaries/':
                if not re.fullmatch('[0-9a-f]{8}',tail):raise ValueError('invalid routine coordinate key')
                bits.extend(int(b) for byte in bytes.fromhex(tail) for b in f'{byte:08b}')
            else:bits+=list(_bits(tail))
        else:raise ValueError('unknown authenticated key domain')
        return bytes(sum(bits[n+i]<<(3-i) for i in range(min(4,len(bits)-n))) for n in range(0,len(bits),4))
    def canonical(value):
        root=isinstance(value,dict) and value.get('schema')==cc.SCHEMA and 'groups' in value
        if value=={'empty':True}:return old_canonical(value)
        if CATEGORY.get() in ('index','owner-metadata') or root:
            if isinstance(value,dict) and set(value)=={'page'}:return MAGIC+b'p'+bytes.fromhex(value['page'])
            return MAGIC+encode(value)
        return old_canonical(value)
    def loads(raw,*args,**kwargs):
        if isinstance(raw,(bytes,bytearray)) and raw.startswith(MAGIC):return decode(raw)
        return old_loads(raw,*args,**kwargs)
    def put(root,value,**kwargs):
        token=CATEGORY.set(kwargs.get('category','definition'))
        try:return old_put(root,value,**kwargs)
        finally:CATEGORY.reset(token)
    def init(self,root,descriptor):
        tagged=descriptor.get('format')==FORMAT
        kind=descriptor.get('key_domain') if tagged else DOMAIN.get() if WRITING.get() else 'utf8'
        if kind not in ('utf8','coordinates','families','intervals'):raise ValueError('invalid authenticated domain')
        ordinary={k:v for k,v in descriptor.items() if k!='key_domain'}
        if tagged:ordinary['format']=index.FORMAT
        old_init(self,root,ordinary)
        self.key_domain=kind
        if tagged or WRITING.get():self.descriptor={**ordinary,'format':FORMAT,'key_domain':kind}
    class DomainDepth:
        # The real prototype needs an instance-owned geometry argument in the
        # shared helpers. This context-local test stand-in does not race a
        # module integer between foreground and background threads.
        def value(self):return 3 if DOMAIN.get()=='utf8' else index.MAX_DEPTH
        def __lt__(self,x):return self.value()<x
        def __le__(self,x):return self.value()<=x
        def __gt__(self,x):return self.value()>x
        def __ge__(self,x):return self.value()>=x
        def __sub__(self,x):return self.value()-x
        def __rsub__(self,x):return x-self.value()
    @contextlib.contextmanager
    def routing(kind,writing=False):
        token=DOMAIN.set(kind);write=WRITING.set(writing)
        try:yield
        finally:DOMAIN.reset(token);WRITING.reset(write)
    def wrap(method,name):
        if name=='__iter__':
            @functools.wraps(method)
            def iterate(self):
                with routing(self.key_domain):yield from method(self)
            return iterate
        @functools.wraps(method)
        def call(self,*a,**kw):
            with routing(self.key_domain,name in ('with_value','without_value')):
                if name=='__getitem__':
                    try:route(a[0])
                    except ValueError:raise KeyError(a[0]) from None
                return method(self,*a,**kw)
        return call
    def create(cls,root,items):
        with routing(DOMAIN.get(),True):return old_create(cls,root,items)
    def map_create(cls,root,values,*,groups=False):
        with routing(domain_for(values,groups),True):return old_map_create(cls,root,values,groups=groups)
    def prepare(*args,**kwargs):
        # An empty interval index needs its schema domain before its first key.
        with routing('intervals',True):return old_prepare(*args,**kwargs)
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(dc,'canonical',canonical));stack.enter_context(patch.object(json,'loads',loads))
        stack.enter_context(patch.object(cc,'_put',put));stack.enter_context(patch.object(index,'_store',put))
        stack.enter_context(patch.object(index,'DIRECTORY_DEPTH',DomainDepth()))
        stack.enter_context(patch.object(index,'_route',route));stack.enter_context(patch.object(index.OwnerIndex,'__init__',init))
        stack.enter_context(patch.object(index.OwnerIndex,'create',classmethod(create)))
        stack.enter_context(patch.object(groups.MetadataMap,'create',classmethod(map_create)))
        stack.enter_context(patch.object(routine,'prepare',prepare))
        for name in ('__getitem__','__iter__','changed_keys','floor','with_value','without_value'):
            stack.enter_context(patch.object(index.OwnerIndex,name,wrap(getattr(index.OwnerIndex,name),name)))
        yield
