"""Primary owned source sites on the existing authenticated component store.

This codec is a source-program representation, not a family alias: one hot
record owns a native instruction/body and all expression slots at its site.
Cold solver dependencies have independent records and do not enter emission.
Legacy family DTOs are produced only at the explicit full interchange boundary.
"""
from collections import defaultdict
from pathlib import Path
import hashlib
import ctypes as C
from dataclasses import dataclass

_SOURCE=Path(__file__)
_SOURCE_SHA=hashlib.sha256(_SOURCE.read_bytes()).hexdigest()

from . import definition_checkpoint as dc
from . import definition_components as cc

GROUP='accepted_source_program'
PROOFS='accepted_source_dependencies'
SCHEMA='accepted-source-sites-v1'
KINDS=('instruction','platform_opcode','relocation_anchor','relocation','structured_data','string','bytes','reserve')
LEGACY=frozenset(('source_selections','source_globals/expressions','source_dependency_rows'))
IDENTITY=frozenset(('identifier_contribution','source_symbol_row','complete_source_definition','schema','binding_schema','binding_uses','binding_coverage'))
BODY=frozenset(('selected_owner','fragment_context_owner','relocation'))


def require_current():
    # One authenticated implementation image per existing operation lifetime;
    # the same frame rereads its bytes at publication. No stat/watch shortcut.
    from .definition_resources import read
    read(_SOURCE,sha256=_SOURCE_SHA,category='tool-source')


def key(section,offset):
    if type(section) is not int or type(offset) is not int or not 0<=section<2**32 or not 0<=offset<2**32:
        raise ValueError('invalid accepted source coordinate')
    return f'{section:08x}:{offset:08x}'


def _payload(unit,expressions):
    """Validate one typed site without a serialize/copy/parse round trip."""
    kind=unit['kind']
    if kind not in KINDS or unit.get('unsupported'):
        raise ValueError('unknown accepted source producer')
    allowed={'section_index','source_offset','source_size','kind','instruction_definition',
             'selected_owner','fragment_context_owner','relocation','identifier_contribution','source_symbol_row','complete_source_definition','schema','binding_schema','binding_uses','binding_coverage'}
    if set(unit)-allowed:raise ValueError('unclassified accepted source cell fields: '+','.join(sorted(set(unit)-allowed)))
    if unit.get('schema') not in (None,'restore-source-selection-review-v1'):raise ValueError('unknown source selection schema')
    if kind=='instruction':
        d=unit.get('instruction_definition',{})
        if (d.get('source_section_index',0),d.get('source_offset',0),d.get('source_size',0))!=(unit['section_index'],unit['source_offset'],unit['source_size']):
            raise ValueError('instruction source owner differs')
        if not unit.get('instruction_definition') or unit.get('selected_owner') or unit.get('fragment_context_owner') or unit.get('relocation'):
            raise ValueError('unsupported accepted instruction ownership')
        payload=unit['instruction_definition']
    else:
        payload={k:unit[k] for k in ('selected_owner','fragment_context_owner','relocation') if k in unit}
    # One source coordinate owns every expression at that site, including an
    # explicit empty list. Native expression ordinal is never the site key.
    if any(r.get('source_section_index',0)!=unit['section_index'] or not unit['source_offset']<=r.get('source_offset',0)<unit['source_offset']+unit['source_size'] for r in expressions):
        raise ValueError('source expression escapes its owned site')
    return payload


def cell(unit,expressions):
    """Typed field encoding; no embedded legacy family, text or original bytes."""
    payload=_payload(unit,expressions)
    return [unit['section_index'],unit['source_offset'],unit['source_size'],KINDS.index(unit['kind'])+1,payload,
            list(expressions),{k:unit[k] for k in IDENTITY if k in unit}]


def unit(value):
    if not isinstance(value,(list,tuple)) or len(value)!=7:
        raise ValueError('invalid accepted source cell')
    section,offset,size,kind,payload,expressions,identity=value
    key(section,offset)
    if type(size) is not int or size<=0 or size>2**32-offset or type(kind) is not int or not 1<=kind<=len(KINDS):
        raise ValueError('invalid accepted source span')
    if not isinstance(identity,dict) or set(identity)-IDENTITY or not isinstance(payload,dict):
        raise ValueError('unknown accepted source cell identity/payload')
    if kind!=1 and set(payload)-BODY:raise ValueError('unknown accepted body payload')
    row={'section_index':section,'source_offset':offset,'source_size':size,'kind':KINDS[kind-1],**{k:v for k,v in identity.items() if k not in ('binding_schema','binding_uses','binding_coverage')}}
    if kind==1:row['instruction_definition']=payload
    else:row.update(payload)
    _payload(row,expressions)
    return row


def expression_order(row):
    """Existing native producer phases, checked at complete admission.

    Static source expressions retain native producer identity. Instruction
    operands follow source/operand order, so adding/removing a local operand
    does not renumber an unrelated producer or require a global order table.
    This is emission order only, never semantic proof identity.
    """
    if row['kind']==1:
        return (1,row.get('source_section_index',0),row.get('source_offset',0),row.get('operand_index',0))
    from .source_definition_records import expression_producer
    expression_producer(row,required=True)
    if type(row.get('source_symbol_row')) is not int:
        raise ValueError('static expression lacks native producer identity')
    return (0,row['source_symbol_row'])


def layout(document,put,*,owned):
    """Checked full producer/admission serialization. Not an ordinary scan."""
    require_current()
    from .source_definition_records import require_owned_body_output,OwnedOutputReplacement
    require_owned_body_output(document,{'owned_body_output':owned})
    OwnedOutputReplacement._coverage(document['source_selections'],document['input']['size'])
    native_expressions=document['source_globals']['expressions']
    if native_expressions!=sorted(native_expressions,key=expression_order):
        raise ValueError('native expression producer order needs wider admission')
    expressions=sorted(native_expressions,key=lambda r:(r.get('source_section_index',0),r.get('source_offset',0)))
    cursor=0;chunks={};next_id=max((r.get('source_symbol_row',-1) for r in expressions),default=-1)+1
    for row in document['source_selections']:
        k=key(row['section_index'],row['source_offset'])
        if k in chunks:raise ValueError('overlapping accepted source sites')
        owned=[]
        while cursor<len(expressions):
            e=expressions[cursor];coord=(e.get('source_section_index',0),e.get('source_offset',0))
            if coord>=(row['section_index'],row['source_offset']+row['source_size']):break
            if coord<(row['section_index'],row['source_offset']):raise ValueError('native expression has no owned source range')
            owned.append(e);cursor+=1
        value=cell(row,owned)
        descriptor={**put(value),'start':value[1],'end':value[1]+value[2]}
        if row['kind']=='instruction' and 'source_symbol_row' in row:
            slots={f"{r['kind']}:{r.get('operand_index',0)}":r['source_symbol_row'] for r in owned}
            for operand in range(4):
                if f'1:{operand}' not in slots:slots[f'1:{operand}']=next_id;next_id+=1
            if next_id>=2**32:raise ValueError('source use identity capacity exceeded')
            descriptor.update(source_site_size=row['source_size'],source_symbol_rows=slots)
        chunks[k]=descriptor
    if cursor!=len(expressions):raise ValueError('native source expression lacks body ownership')
    return {'path':[GROUP],'kind':'paged-list','schema':SCHEMA,'page_size':1,'count':len(chunks),'chunks':chunks}


def present(current):return GROUP in current.manifest['groups']


def require_header(group, name):
    if (group.get('schema')!=SCHEMA or group.get('path')!=[name] or
            group.get('kind')!='paged-list' or group.get('page_size')!=1):
        raise ValueError('unknown accepted source program schema')
    if name==PROOFS and type(group.get('complete')) is not bool:
        raise ValueError('unknown native observation coverage')


def read(current,descriptor):
    require_current()
    value=current._chunk(GROUP,descriptor)
    row=unit(value)
    if descriptor['start']!=row['source_offset'] or descriptor['end']!=row['source_offset']+row['source_size']:
        raise ValueError('accepted source descriptor/body binding differs')
    return value


def at(current,offset):
    require_current()
    group=current.manifest['groups'][GROUP]
    require_header(group,GROUP)
    descriptor=group['chunks'].floor(key(0,offset))
    if descriptor is None or not descriptor['start']<=offset<descriptor['end']:
        raise ValueError('missing accepted source ownership')
    value=read(current,descriptor)
    if value[0]!=0:raise ValueError('wrong accepted source section')
    return key(value[0],value[1]),descriptor,value


@dataclass(frozen=True,slots=True)
class SourceRead:
    """Borrow typed cells from one owner and exact physical generation.

    This is operation-owned selection, not a cache or a current-evidence claim.
    Current endpoints finish with their HEAD/input guard; frozen consumers keep
    their committed pin and finish with the existing frozen-input guard.
    Bodies remain owned by the immutable reader, with no DTO repacking here.
    """
    current:object
    frame:object
    owner:str
    revision:str
    pin:object

    @classmethod
    def open(cls,current):
        from .definition_resources import current as frame
        require_current();require_header(current.manifest['groups'][GROUP],GROUP)
        return cls(current,frame(),current.manifest['header']['member'],current.revision,current.root_binding)

    def require(self):
        from .definition_resources import current as frame
        if frame() is not self.frame:raise ValueError('accepted source read lifetime ended')
        if (self.owner!=self.current.manifest['header']['member'] or self.revision!=self.current.revision or
                self.pin!=self.current.root_binding):raise ValueError('accepted source read owner/generation changed')

    def point(self,offset):
        self.require()
        if type(offset) is not int or not 0<=offset<len(self.current.raw):raise ValueError('accepted source coordinate outside owner')
        result=at(self.current,offset)
        if result[2][1]+result[2][2]>len(self.current.raw):raise ValueError('accepted source extent outside owner')
        return result

    def range(self,start,end,*,exact_start=False):
        self.require()
        if type(start) is not int or type(end) is not int or not 0<=start<end<=len(self.current.raw):
            raise ValueError('accepted source requires an owner-local half-open range')
        offset=start;first=True
        while offset<end:
            selected=self.point(offset);value=selected[2]
            if value[1]!=offset and (not first or exact_start):raise ValueError('selected accepted source boundary differs')
            yield selected
            offset=value[1]+value[2];first=False

    def records(self):
        """Explicit complete/frozen enumeration, not an ordinary point read."""
        self.require()
        for name,descriptor in self.current.manifest['groups'][GROUP]['chunks'].items():
            self.require();value=read(self.current,descriptor)
            if name!=key(value[0],value[1]):raise ValueError('accepted source key/owner differs')
            yield name,descriptor,value


def window(current,start,end):
    """Actual span walk; holes and non-head starts refuse, never invent empty."""
    rows=[];offset=start
    while offset<end:
        k,d,value=at(current,offset)
        if value[1]!=offset:raise ValueError('selected accepted source boundary differs')
        rows.append((k,d,value));offset=d['end']
    return rows


def interchange(current,group=None):
    """Full frozen emitter/old interchange only; no ordinary selected caller."""
    proposed=group is not None
    group=current.manifest['groups'][GROUP] if group is None else group
    require_header(group,GROUP)
    selections=[];expressions=[]
    # Explicit producer validation may supply its proposed group. It is not a
    # committed/current read and must not silently substitute the old cells.
    records=((None,d,read(current,d)) for d in group['chunks'].values()) if proposed else SourceRead.open(current).records()
    for _,_,value in records:
        selections.append(unit(value));expressions.extend(value[5])
    selections.sort(key=lambda r:(r['section_index'],r['source_offset']))
    expressions.sort(key=expression_order)
    from .source_definition_records import OwnedOutputReplacement
    OwnedOutputReplacement._coverage(selections,current.manifest['header']['input']['size'])
    if len(selections)!=group['count']:raise ValueError('incomplete accepted source program')
    return selections,expressions


def dependency_layout(document,put,*,path=None):
    """Cold sparse native observations, with authenticated complete absence.

    Completeness covers the stored observation contribution, not an empty
    memory/call effect. Those unknown domains remain explicit native records
    and region boundary definitions. No forensic history is retained.
    """
    rows=defaultdict(list)
    consumers={key(u['section_index'],u['source_offset']) for u in document['source_selections'] if u['kind']=='instruction'}
    provenance=document.get('source_dependencies',{})
    for observation in provenance.get('rows',[]):
        k=key(observation.get('section',0),observation['consumer'])
        if k not in consumers:raise ValueError('dependency has no accepted consumer owner')
        rows[k].append(observation)
    chunks={k:{**put([int(k[:8],16),int(k[9:],16),True,value]),'start':int(k[9:],16),'end':int(k[9:],16)+1}
            for k,value in rows.items()}
    complete=provenance.get('schema')=='restore-source-dependencies-v1' and not provenance.get('observed_inputs_unavailable',False)
    return {'path':path or [PROOFS],'kind':'paged-list','schema':SCHEMA,'complete':complete,
            'scope':[0,document['input']['size']],'page_size':1,'count':len(chunks),'chunks':chunks}


def observations(current,descriptor,*,fresh=False,name=PROOFS,group=None):
    require_current()
    group=current.manifest['groups'][name] if group is None else group
    if name==PROOFS:require_header(group,PROOFS)
    elif (name!='source_dependency_rows' or group.get('path')!=['source_dependencies','rows'] or group.get('schema')!=SCHEMA or group.get('kind')!='paged-list' or type(group.get('complete')) is not bool):
        raise ValueError('unknown accepted dependency site encoding')
    if group.get('scope')!=[0,current.manifest['header']['input']['size']]:raise ValueError('wrong native observation scope')
    value=cc._read(current.store.root,descriptor) if fresh else current._chunk(name,descriptor)
    return observation_rows(descriptor,value)


def observation_authority(current,provenance):
    """Recognize committed per-site evidence, not a refreshed family digest.

    Full and selected publishers replace these native contributions atomically
    with their policy/input claims. A current reader still authenticates its
    selected body and finishes its independent input/HEAD guard. Missing or
    incomplete coverage is never interpreted as an empty observation.
    """
    if provenance.get('primary_contributions')!='accepted-physical-participant-v1':return False
    group=current.manifest['groups'].get(PROOFS)
    if group is None:raise ValueError('accepted observation authority missing')
    require_header(group,PROOFS)
    header=current.manifest['header']
    if (group.get('complete') is not True or group.get('scope')!=[0,header['input']['size']] or
            provenance.get('input')!=header['input'] or provenance.get('backend_sha256')!=header['backend_sha256']):
        raise ValueError('accepted observation authority incomplete or foreign')
    return True


def observation_rows(descriptor,value):
    """Same typed validation for a fetched or operation-owned contribution."""
    if (not isinstance(value,(tuple,list)) or len(value)!=4 or value[2] is not True or
            value[1]!=descriptor['start'] or descriptor['end']!=value[1]+1 or
            any(key(r.get('section',0),r['consumer'])!=key(value[0],value[1]) for r in value[3])):
        raise ValueError('incomplete or misbound accepted source dependency')
    return value[3]


def prepare_replace(current,updates,before_expressions,after_expressions,*,working_set=None):
    """Complete replacement of each affected site's native source contribution."""
    require_current()
    from .definition_mutation_batch import Payloads,GroupMutation
    payloads=Payloads(current);records={}
    group=current.manifest['groups'][GROUP];cells={};expected={};old=defaultdict(list);new=defaultdict(list)
    for rows,target in ((before_expressions,old),(after_expressions,new)):
        for r in rows:target[key(r.get('source_section_index',0),r.get('source_offset',0))].append(r)
    for offset,row in updates.items():
        k,desc,value=at(current,offset) if working_set is None else working_set.at(current,offset)
        if row['source_offset']!=value[1] or row['source_size']!=value[2]:
            raise ValueError('changed body topology requires complete range replacement')
        if sorted(value[5],key=dc.canonical)!=sorted(old.pop(k,[]),key=dc.canonical):
            raise ValueError('owned expression preimage differs')
        replacement=cell(row,new.pop(k,[]));expected[k]=desc
        if replacement!=value:
            records[k]={'before':value,'after':replacement}
            cells[k]={**desc,**payloads(replacement)}
    if old or new:raise ValueError('expression output escapes affected source')
    header={k:v for k,v in group.items() if k!='chunks'}
    return GroupMutation.prepare(current,GROUP,header,cells,(),expected,records,payloads,working_set=working_set),expected



def replace(current,updates,before_expressions,after_expressions):
    prepared,expected=prepare_replace(current,updates,before_expressions,after_expressions)
    return prepared.materialize(current),expected


def owned_body_proof(document):
    """Explicit full admission validates the actual accepted native program."""
    from . import source_definition_records as sr
    dll=dc.cb._platform_file_dll(dc.ROOT)
    p,keep=sr.prepare_program(dll,document)
    generated=sr.AcceptedProgramInput({k:document[k] for k in ('member','input','context','backend_sha256')},
        p.globals,p.instructions,p.instruction_count,keep).capture(dll)
    return {'scope':generated.get('body_scope'),'units':generated.get('body_units',[]),
            'binding':sr.body_output_binding(document)}


def project_interchange(current,document,*,dependencies=True):
    require_current()
    if not present(current):return
    selections,expressions=interchange(current)
    document['source_selections']=selections
    document.setdefault('source_globals',{})['expressions']=expressions
    if dependencies and PROOFS in current.manifest['groups']:
        rows=[]
        for descriptor in current.manifest['groups'][PROOFS]['chunks'].values():rows.extend(observations(current,descriptor))
        document.setdefault('source_dependencies',{})['rows']=rows


def admit(store,document,groups):
    """Replace old writable families once, at the authenticated root migration."""
    require_current()
    if GROUP in groups:raise ValueError('accepted program admission already present')
    proof=owned_body_proof(document)
    hot=layout(document,lambda v:cc._put(store.root,v),owned=proof)
    cold=dependency_layout(document,lambda v:cc._put(store.root,v))
    removed=set(groups)&LEGACY
    delta={GROUP:hot,PROOFS:cold}
    return groups.changed(delta,removed) if hasattr(groups,'changed') else {k:v for k,v in groups.items() if k not in removed}|delta


def source_site(current,section,offset):
    require_current()
    group=current.manifest['groups'][GROUP]
    require_header(group,GROUP)
    return group['chunks'].get(key(section,offset))


def site_expressions(current,descriptor):return read(current,descriptor)[5]


def verify_sites(current,expected):
    if any(source_site(current,int(k.split(':')[-2],16),int(k.split(':')[-1],16))!=d for k,d in expected.items()):
        raise cc.DefinitionDependencyConflict(['accepted source site'])


def canonical_observation_types(rows,producer_types,owner):
    """Bind actual producer ABI slots to accepted authored subjects."""
    from amiga_reversing.disasm.authored_subjects import require,resolve
    names=[r['name'] for r in producer_types];result=[]
    if len(names)!=len(set(names)):raise ValueError('ambiguous producer type identities')
    authored=any(r.get('authored_subject') for r in producer_types)
    if authored:
        for value in producer_types:require(value.get('authored_subject'),owner)
    for row in rows:
        number=row.get('resolved_type',0);ref=row.get('resolved_nominal')
        if type(number) is not int or not 0<=number<=65535:raise ValueError('invalid native observation type slot')
        if ref is not None:
            if number!=0 or ref.get('owner')!=owner:raise ValueError('unknown or wrong-owner nominal observation')
            if authored:
                if set(ref)!={'owner','subject'}:raise ValueError('nominal observation lacks authored subject')
                resolve(producer_types,ref['subject'],owner)
            elif set(ref)!={'owner','name'} or ref['name'] not in names:raise ValueError('unknown nominal observation')
        elif number>=32768:
            slot=number-32768
            if slot>=len(names):raise ValueError('unbound producer native type slot')
            ref={'owner':owner,'subject':producer_types[slot]['authored_subject']} if authored else {'owner':owner,'name':names[slot]}
            row={**row,'resolved_type':0,'resolved_nominal':ref}
        result.append(row)
    return result


def native_observation_types(rows,types,owner):
    """Checked operation-local ABI lowering; spelling cannot rebind a subject."""
    from amiga_reversing.disasm.authored_subjects import resolve
    names=[r['name'] for r in types];positions={name:n for n,name in enumerate(names)}
    if len(names)!=len(positions):raise ValueError('ambiguous native type table')
    authored=any(r.get('authored_subject') for r in types);result=[]
    for row in rows:
        ref=row.get('resolved_nominal')
        if type(row.get('resolved_type',0)) is not int or not 0<=row.get('resolved_type',0)<=65535:raise ValueError('invalid persisted native type slot')
        if ref is not None:
            if row.get('resolved_type')!=0 or ref.get('owner')!=owner:raise ValueError('unknown or wrong-owner nominal observation')
            if authored:
                if set(ref)!={'owner','subject'}:raise ValueError('nominal observation lacks authored subject')
                index,_=resolve(types,ref['subject'],owner)
            else:
                if set(ref)!={'owner','name'} or ref['name'] not in positions:raise ValueError('unknown nominal observation')
                index=positions[ref['name']]
            row={k:v for k,v in row.items() if k!='resolved_nominal'}
            row['resolved_type']=32768+index
        elif row.get('resolved_type',0)>=32768:raise ValueError('unqualified persisted native type slot')
        result.append(row)
    return result


class ObservationBoundaryMismatch(ValueError):
    """The selected entry does not reproduce its accepted model preimage."""


class AcceptedGenerationInputs:
    """One complete selected preimage owned by a semantic operation.

    The generation's authenticated range/absence frontier bounds this input.
    Native input, source replacement and observation replacement borrow the
    same typed records. It never authorizes another root, owner or request;
    rebase and final fresh bytes remain independent publication obligations.
    """
    def __init__(self,current,owner):
        owner.require(current,owner.marker)
        self._initialize(current,owner.record['claims']['cells'],owner.source_selection,owner)
    def _initialize(self,current,coverage,selection,owner=None):
        from . import definition_resources as resources
        self.current=current;self.frame=resources.current();self.owner=owner
        self.tree=current.tree;self.binding=current.root_binding;self.canonical_owner=current.owner
        self.selection=selection;self.records={};self.descriptors={};self.logical_records={}
        self.coverage=coverage
        self.work={'source_records':0,'observation_records':0,'absent_records':0}
    @classmethod
    def selected(cls,current,spans):
        """Borrow selected primary records; this grants no closure permission.

        The caller's accepted boundaries and final dependency guard authorize
        the operation. This handoff owns only exact-root selection/materialized
        preimages, shared by native input and replacement, never another root.
        """
        from .definition_policy_records import interval_prefixes
        from .definition_append_current import rk
        size=current.manifest['header']['input']['size']
        if not spans or any(type(a) is not int or type(b) is not int or not 0<=a<b<=size for a,b in spans):
            raise ValueError('selected working input extent differs')
        coverage={group:{'00000000:'+p.removesuffix(':'):{} for a,b in spans for p in interval_prefixes(a,b)} for group in (GROUP,PROOFS)}
        for group in coverage:require_header(current.manifest['groups'][group],group)
        selection=current.store.select_ranges(current.tree,[rk(current.owner,group,p) for group,keys in coverage.items() for p in keys])
        value=cls.__new__(cls);value._initialize(current,coverage,selection)
        return value
    def require(self,current):
        from . import definition_resources as resources
        if (current is not self.current or resources.current() is not self.frame or
                current.tree is not self.tree or current.root_binding!=self.binding or current.owner!=self.canonical_owner):
            raise ValueError('accepted working input owner/root/lifetime differs')
    def acquire(self,current,group,k):
        self.require(current);token=(group,k)
        if token in self.records:return self.descriptors[token],self.records[token]
        if group not in self.coverage or not any(k.startswith(prefix) for prefix in self.coverage[group]):
            raise ValueError('unowned accepted working input')
        from .definition_append_current import rk
        full=rk(current.owner,group,k)
        ref=self.selection.find(current.store,current.tree,full)
        if ref is None:descriptor=value=logical=None;self.work['absent_records']+=1
        else:
            header=current.store.primary_header(full,ref)[0]
            descriptor=current.manifest['groups'][group]['chunks'].selected_descriptor(k,header,self.selection)
            logical=current.store.value(full,ref)
            if 'alias_of' in logical['header']:raise ValueError('accepted source input is not a primary')
            value=logical['body']
            if group==GROUP:
                from .definition_binding_program import resolve
                value=resolve(current,value)
            self.work['source_records' if group==GROUP else 'observation_records']+=1
        self.descriptors[token]=descriptor;self.records[token]=value;self.logical_records[token]=logical
        return descriptor,value
    def logical_claim(self,current,group,k):
        self.acquire(current,group,k)
        return self.logical_records[group,k]
    def at(self,current,offset):
        k=key(0,offset);descriptor,value=self.acquire(current,GROUP,k)
        if value is None or value[1]!=offset:raise ValueError('missing accepted working source head')
        row=unit(value)
        if descriptor['start']!=offset or descriptor['end']!=offset+row['source_size']:
            raise ValueError('accepted working source span differs')
        return k,descriptor,value
    def units(self,current,start,end):
        self.require(current);result=[];offset=start
        while offset<end:
            _,_,value=self.at(current,offset);row=unit(value);result.append(row);offset+=row['source_size']
        if offset!=end:raise ValueError('accepted working input interval differs')
        return result


def prepare_observations(current,contributions,kinds,*,working_set=None):
    require_current()
    group=current.manifest['groups'][PROOFS];require_header(group,PROOFS)
    if group.get('scope')!=[0,current.manifest['header']['input']['size']]:raise ValueError('wrong native observation scope')
    from .definition_mutation_batch import Payloads,GroupMutation
    payloads=Payloads(current);records={}
    changes={};expected={}
    for start,end,before,after in contributions:
        old=defaultdict(list);new=defaultdict(list)
        for rows,target in ((before,old),(after,new)):
            for row in rows:
                if start<=row['consumer']<end and row['kind'] in kinds:target[key(row.get('section',0),row['consumer'])].append(row)
        for k in old.keys()|new.keys():
            descriptor,value=(group['chunks'].get(k),None) if working_set is None else working_set.acquire(current,PROOFS,k)
            if descriptor is None and group.get('complete') is not True:
                raise ValueError('source dependency has unknown absence')
            expected[k]=descriptor;rows=(observations(current,descriptor) if working_set is None else observation_rows(descriptor,value)) if descriptor is not None else []
            if sorted((r for r in rows if r['kind'] in kinds),key=dc.canonical)!=sorted(old[k],key=dc.canonical):
                raise ObservationBoundaryMismatch('owned converged model differs from baseline')
            candidate=[r for r in rows if r['kind'] not in kinds]+new[k]
            if sorted(rows,key=dc.canonical)!=sorted(candidate,key=dc.canonical):
                value=[int(k[:8],16),int(k[9:],16),True,candidate]
                records[k]={'before':[int(k[:8],16),int(k[9:],16),True,rows] if descriptor is not None else None,'after':value}
                changes[k]={**(descriptor or {'start':int(k[9:],16),'end':int(k[9:],16)+1}),**payloads(value)}
    header={k:v for k,v in group.items() if k!='chunks'}
    header['count']+=sum(d is None for k,d in expected.items() if k in changes)
    return GroupMutation.prepare(current,PROOFS,header,changes,(),expected,records,payloads,working_set=working_set),expected


def replace_observations(current,contributions,kinds):
    prepared,expected=prepare_observations(current,contributions,kinds)
    return prepared.materialize(current),expected


def require_region_source_site(current, unit):
    """Complete-empty is owned evidence; an absent/changed site is not."""
    from .definition_type_scopes import WiderAnalysisRequired
    if not present(current):
        raise WiderAnalysisRequired('owned source program needs explicit admission')
    descriptor=source_site(current,unit['section_index'],unit['source_offset'])
    if descriptor is None or descriptor.get('source_site_size')!=unit['source_size'] or set(descriptor.get('source_symbol_rows',{}))!={f'1:{n}' for n in range(4)}:
        raise WiderAnalysisRequired('complete primary source ownership needs admission')
    return descriptor


class SelectedSourceInputs:
    """Operation-owned stable source records and one native binding.

    The input graph is collected in rounds (sites -> uses -> symbols -> alias
    and label/declaration owners). Nothing is inferred or retained globally.
    Full canonical records and the existing native slot resolver remain the
    only spelling/meaning authority. All backing files stay in the final frame.
    """
    def __init__(self,current,units,types,dll,*,owned_units=None,working_set=None):
        from . import source_symbol_program as symbols
        from . import definition_components as cc,definition_type_scopes as scopes
        from . import source_definition_records as sr
        require_current()
        self.canonical=hasattr(current,'manifest') and symbols.GROUP in current.manifest['groups']
        if not self.canonical:
            self._resolved(current,units,dll,working_set=working_set)
            return
        self.current=current;self.group=current.manifest['groups'][symbols.GROUP];symbols.require_header(self.group)
        self.units=sorted(units,key=lambda r:r['source_offset'])
        self.positions={u['source_symbol_row']:n for n,u in enumerate(self.units)}
        self.by_offset={u['source_offset']:u for u in self.units}
        if len(self.positions)!=len(self.units) or len(self.by_offset)!=len(self.units):raise ValueError('ambiguous selected source identity')
        self.sites={};self.expressions=[];self.uses={};self.use_descriptors={};self.symbols={};self.symbol_descriptors={};self.names={};labels=[]
        primary_source=present(current)
        if not primary_source:raise scopes.WiderAnalysisRequired('owned source program needs explicit admission')
        for unit in self.units if owned_units is None else owned_units:
            key=f"field:{unit['section_index']:08x}:{unit['source_offset']:08x}"
            d=source_site(current,unit['section_index'],unit['source_offset'])
            if (d is None
                    or d.get('source_site_size')!=unit['source_size'] or set(d.get('source_symbol_rows',{}))!={f'1:{n}' for n in range(4)}):
                raise scopes.WiderAnalysisRequired('complete region expression ownership needs admission')
            self.sites[key]=d;self.expressions.extend(site_expressions(current,d))
        declarations=[];decl_ids=[];self.declaration_records={};table=current.manifest['groups']['source_globals/declarations']
        if self.group['header'].get('declaration_identity')!=symbols.DECLARATION_IDENTITY:
            raise scopes.WiderAnalysisRequired('stable declaration claims require checked identity admission')
        type_group=current.manifest['groups']['policy/custom_structs'];self.nominal_type_ids=[]
        for value in types:
            type_id=type_group['chunks'][value['name']]['ordinal']+1;self.nominal_type_ids.append(type_id)
            for field in [0]+[f['offset']+1 for f in value['fields']]:
                key=f'nominal:{type_id}:{field}:0';d=table['chunks'].get(key)
                if d is None:raise scopes.WiderAnalysisRequired('nominal declaration import missing')
                rows=current._chunk('source_globals/declarations',d)
                claim=f'n:{type_id:08x}:{field:08x}'
                if len(rows)!=1 or symbols.declaration_key(rows[0])!=claim:
                    raise ValueError('declaration owner claim differs')
                decl_ids.append(claim);declarations.append(rows[0]);self.declaration_records[key]=(d,rows[0])
        keys={(4,u['source_symbol_row']) for u in self.units}|{(2,n) for n in decl_ids}
        keys.update((1,n) for d in self.sites.values() for n in d['source_symbol_rows'].values())
        self._read_uses(keys)
        self._read_symbols({u['symbol'] for rows in self.uses.values() for u in rows})
        label_group=current.manifest['groups']['source_globals/labels']
        for offset in sorted({s['offset'] for s in self.symbols.values() if s['origin']==1}):
            d=label_group['chunks'].get(f'00000000:{offset:08x}')
            rows=[] if d is None else [r for _,r in current._chunk('source_globals/labels',d) if r.get('source_offset',0)==offset]
            if len(rows)!=1 or type(rows[0].get('source_symbol_row')) is not int:
                raise ValueError('canonical label owner is ambiguous')
            labels.append(rows[0])
        self._read_uses({(3,r['source_symbol_row']) for r in labels})
        self._read_symbols({u['symbol'] for rows in self.uses.values() for u in rows})
        physical=[]
        for row in self.expressions:
            imported=[self.symbols[u['symbol']] for u in self.uses[(1,row['source_symbol_row'])]]
            if imported and all(s['origin']==1 for s in imported):
                if not row.get('has_target'):raise scopes.WiderAnalysisRequired('physical source import lacks exact target')
                physical.append(row)
            elif not imported or any(s['origin']!=2 for s in imported):
                raise scopes.WiderAnalysisRequired('mixed source expression import needs broader ownership')
        ids=sorted(self.symbols);local={index:n for n,index in enumerate(ids)}
        declaration_positions={row:n for n,row in enumerate(decl_ids)}
        definitions=[]
        for index in ids:
            symbol=self.symbols[index]
            if symbol['origin']==2:
                if symbol.get('declaration_key') not in declaration_positions:
                    raise scopes.WiderAnalysisRequired('nominal symbol declaration lies outside selected inputs')
                symbol=symbols._native_symbol(symbol,declaration_positions)
            definitions.append(symbol)
        records=[(4,self.units),(1,physical),(3,labels)]
        refs=[]
        for kind,rows in records:
            refs.extend({**u,'row':n,'symbol':local[u['symbol']]} for n,row in enumerate(rows)
                for u in self.uses[(kind,row['source_symbol_row'])])
        refs.extend({**u,'row':n,'symbol':local[u['symbol']]} for n,row in enumerate(decl_ids) for u in self.uses[(2,row)])
        self.ins=(sr.Instruction*len(self.units))(*(sr.instruction(u['instruction_definition'],_unresolved_symbols=True) for u in self.units))
        self.g,self.keep=sr.borrow_source_globals({'labels':labels,'expressions':physical,'declarations':declarations})
        syms=(symbols.Symbol*len(definitions))(*(sr._record(symbols.Symbol,symbols._native_symbol(r)) for r in definitions))
        uses=(symbols.Use*len(refs))(*(sr._record(symbols.Use,r) for r in refs))
        function=dll.m68k_render_source_symbol_slots_resolve
        function.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(symbols.Symbol),C.c_size_t,C.POINTER(symbols.Use),C.c_size_t];function.restype=C.c_int
        if function(C.byref(self.g),self.ins,len(self.units),syms,len(syms),uses,len(uses)):
            raise ValueError('canonical selected input binding refused')
        self.keep=(*self.keep,self.ins,syms,uses);self.physical=physical;self.labels=labels
        self.work={'instructions':len(self.units),'expression_sites':len(self.sites),'use_slots':len(self.uses),
            'symbols':len(self.symbols),'declarations':len(declarations),'declaration_prefix_rows':0,
            'native_slot_resolver_calls':1,'row_json_roundtrips':0,'slice_copy_bytes':0,
            'ffi_owned_bytes':sum(C.sizeof(v) for v in self.keep)}

    def _resolved(self,current,units,dll,*,working_set=None):
        """The same FFI contract from complete named cells, without a symbol DTO.

        Physical expressions are accepted input; nominal expressions are the
        solver's output. Names/absence and cells remain exact publication claims.
        """
        from . import source_definition_records as sr,definition_physical_policy as policy
        from .definition_type_scopes import WiderAnalysisRequired
        self.current=current;self.units=sorted(units,key=lambda u:u['source_offset'])
        self.by_offset={u['source_offset']:u for u in self.units}
        self.positions={u['source_offset']:n for n,u in enumerate(self.units)}
        if len(self.by_offset)!=len(self.units):raise ValueError('ambiguous accepted source identity')
        self.site_descriptors={};self.physical=[];accepted_cells={}
        document=current if isinstance(current,dict) else None
        admitted={};by_site=defaultdict(list)
        if document is not None:
            offsets=set(self.by_offset)
            for row in document['source_selections']:
                if row['section_index']==0 and row['source_offset'] in offsets:
                    if row['source_offset'] in admitted:raise ValueError('ambiguous native admission source')
                    admitted[row['source_offset']]=row
            for row in document['source_globals']['expressions']:
                if row.get('source_section_index',0)==0 and row.get('source_offset',0) in offsets:
                    by_site[row.get('source_offset',0)].append(row)
        for u in self.units:
            if document is None:
                k,d,value=at(current,u['source_offset']) if working_set is None else working_set.at(current,u['source_offset'])
                if unit(value)!=u:raise ValueError('accepted region cell preimage differs')
                self.site_descriptors[k]=d;expressions=value[5];accepted_cells[k]=value
            else:
                if admitted.get(u['source_offset'])!=u:raise ValueError('native admission source preimage differs')
                expressions=by_site[u['source_offset']]
            for e in expressions:
                if e.get('kind')!=1:raise WiderAnalysisRequired('non-instruction source expression needs wider ownership')
                if e.get('has_target'):
                    if e.get('source_section_index',0)!=0 or e.get('source_offset',0)!=u['source_offset']:
                        raise ValueError('physical expression owner differs')
                    self.physical.append(e)
        names={e.get('target_symbol') for e in self.physical if e.get('target_symbol')}
        self.namespace=None if document is not None else policy.namespace_claim(current,names)
        if self.namespace is not None:policy.check_namespace(current,self.namespace)
        from .definition_binding_program import operation_inputs
        self.binding_inputs=operation_inputs(current) if document is None and getattr(current.store,'backend',None)=='append-first' else None
        self.labels=[];self.label_sites={};self.output_domains=0
        if self.binding_inputs is not None:
            labels,sites=self.binding_inputs.selected_imports(accepted_cells)
            keys=sorted(labels);positions={k:n for n,k in enumerate(keys)}
            self.labels=[labels[k] for k in keys]
            self.label_sites={offset:{positions[k] for k in selected} for offset,selected in sites.items()}
            self.output_domains=9 # Native expressions/instructions, not global naming coverage.
        self.ins=(sr.Instruction*len(self.units))(*(sr.instruction(u['instruction_definition']) for u in self.units))
        self.g,self.keep=sr.borrow_source_globals({'expressions':self.physical,'labels':self.labels,'declarations':[]})
        self.nominal_type_ids=None
        self.work={'instructions':len(self.units),'expression_sites':len(self.units),'physical_expressions':len(self.physical),
            'row_json_roundtrips':0,'slice_copy_bytes':0,'native_slot_resolver_calls':0,
            'ffi_owned_bytes':sum(C.sizeof(v) for v in self.keep)+C.sizeof(self.ins)}

    def _read_uses(self,keys):
        from . import source_symbol_program as symbols
        for kind,row in sorted(keys-self.uses.keys()):
            d=self.group['chunks'].get(symbols.use_key(kind,row))
            rows=[] if d is None else self.current._chunk(symbols.GROUP,d)
            if d is not None and (len(rows)!=d['count'] or any(u['kind']!=kind or u['row']!=row for u in rows)):
                raise ValueError('canonical use record differs')
            self.uses[kind,row]=rows;self.use_descriptors[kind,row]=d

    def _read_symbols(self,ids):
        from . import source_symbol_program as symbols
        for index in sorted(ids-self.symbols.keys()):
            d=self.group['chunks'][f's:{index:08x}'];rows=self.current._chunk(symbols.GROUP,d)
            if d.get('symbol')!=index or len(rows)!=1:raise ValueError('canonical symbol identity differs')
            symbol=rows[0]
            if self.group['chunks'].get('n:'+symbol['name'])!=d:raise ValueError('canonical namespace alias differs')
            if symbol['name'] in self.names:raise ValueError('ambiguous canonical namespace')
            self.symbols[index]=symbol;self.names[symbol['name']]=index
            self.symbol_descriptors[f's:{index:08x}']=d;self.symbol_descriptors['n:'+symbol['name']]=d

    def use_rows(self,kind,row):
        if (kind,row) not in self.uses:raise ValueError('uncollected canonical use owner')
        return self.uses[kind,row]

    def _slice(self,array,positions):
        positions=list(positions);cls=type(array)._type_;n=len(positions)
        if n and positions==list(range(positions[0],positions[0]+n)):
            return (cls*n).from_buffer(array,positions[0]*C.sizeof(cls))
        result=(cls*n)(*(array[p] for p in positions));self.work['slice_copy_bytes']+=C.sizeof(result)
        return result

    def discard_transfer_buffers(self):
        """End the synchronous FFI lifetime, retaining only authenticated records."""
        if self.ins is None:return 0
        size=self.work['ffi_owned_bytes']
        self.ins=None;self.g=None;self.keep=()
        self.work['released_transfer_bytes']=size
        return size

    def instructions(self,units):
        require_current()
        if self.ins is None:raise ValueError('selected transfer buffer lifetime ended')
        for u in units:
            if self.by_offset.get(u['source_offset'])!=u:raise ValueError('selected source preimage differs')
        return self._slice(self.ins,(self.positions[u['source_symbol_row'] if self.canonical else u['source_offset']] for u in units))

    def globals(self,units):
        require_current()
        if self.g is None:raise ValueError('selected transfer buffer lifetime ended')
        from . import source_definition_records as sr
        offsets={u['source_offset'] for u in units}
        positions=[n for n,r in enumerate(self.physical) if r.get('source_offset',0) in offsets]
        es=self._slice(self.keep[0],positions)
        if not self.canonical:
            g=sr.Globals();g.expressions=es;g.expression_count=len(es)
            selected=set().union(*(self.label_sites.get(offset,set()) for offset in offsets))
            labels=self._slice(self.keep[2],sorted(selected))
            g.labels=labels;g.label_count=len(labels)
            return g,(es,labels,g)
        ids={u['symbol'] for r in units for u in self.use_rows(4,r['source_symbol_row'])}
        ids.update(u['symbol'] for n in positions for u in self.use_rows(1,self.physical[n]['source_symbol_row']))
        targets={self.symbols[i]['offset'] for i in ids if self.symbols[i]['origin']==1}
        ls=self._slice(self.keep[2],[n for n,r in enumerate(self.labels) if r['source_offset'] in targets])
        g=sr.Globals();g.expressions=es;g.expression_count=len(es);g.labels=ls;g.label_count=len(ls)
        g.declarations=self.g.declarations;g.declaration_count=self.g.declaration_count
        return g,(es,ls,g)


def region_output(current,units_before,native,*,inputs=None):
    """Canonicalize one complete native region output, including empty uses.

    Source-site IDs are primary expression records/reservations admitted once;
    they are not global emission ordinals. Full hydration translates those IDs
    only at the existing native resolver boundary. No names are scanned/replaced.
    """
    from . import source_symbol_program as symbols
    from . import definition_components as cc,definition_type_scopes as scopes,definition_checkpoint as dc
    from .source_definition_records import require_accepted_owner
    require_current()
    require_accepted_owner(current)
    if inputs is not None and (inputs.current.store.root!=current.store.root or inputs.current.revision!=current.revision):
        raise ValueError('selected input owner/revision differs')
    if current.manifest['groups'][symbols.GROUP]['header']['schema']!=symbols.SCHEMA:
        raise scopes.WiderAnalysisRequired('stable region expressions require explicit source admission')
    primary_source=present(current)
    if not primary_source:raise scopes.WiderAnalysisRequired('owned source program needs explicit admission')
    expected={};count_delta=0
    for unit in units_before:
        descriptor=require_region_source_site(current,unit) if inputs is None else inputs.sites[f"field:{unit['section_index']:08x}:{unit['source_offset']:08x}"]
        expected[f"field:{unit['section_index']:08x}:{unit['source_offset']:08x}"]=descriptor
    def reserve(row):
        key=f"field:{row.get('source_section_index',0):08x}:{row.get('source_offset',0):08x}"
        descriptor=(source_site(current,row.get('source_section_index',0),row.get('source_offset',0))) if inputs is None else inputs.sites.get(key)
        slot=f"{row['kind']}:{row.get('operand_index',0)}"
        if descriptor is None or slot not in descriptor.get('source_symbol_rows',{}):
            raise scopes.WiderAnalysisRequired('complete region expression ownership needs admission')
        expected[key]=descriptor
        return descriptor['source_symbol_rows'][slot]
    if 'canonical_programs' not in native:
        raise scopes.WiderAnalysisRequired('region result lacks native canonical handoff')
    programs=native['canonical_programs'];before,after=programs
    if before['globals']['declarations']!=after['globals']['declarations']:
        raise scopes.WiderAnalysisRequired('region declaration replacement needs broader producer closure')
    # Every physical/nominal import must resolve to the same accepted identity.
    def import_ids(program):
        from . import source_symbol_program as symbols
        result={}
        for local,symbol in enumerate(program['symbols']):
            if inputs is None:
                descriptor=current.manifest['groups'][symbols.GROUP]['chunks'].get('n:'+symbol['name'])
                if descriptor is None:raise scopes.WiderAnalysisRequired('unadmitted region symbol definition')
                index=descriptor['symbol'];actual=symbols.read_symbol(current,index)
            else:
                if symbol['name'] not in inputs.names:raise scopes.WiderAnalysisRequired('unadmitted region symbol definition')
                index=inputs.names[symbol['name']];actual=inputs.symbols[index]
            fields=('origin','section','offset','declaration_kind')
            if any(actual[k]!=symbol[k] for k in fields):raise ValueError('region canonical import owner differs')
            result[local]=index
        return result
    def remap(program):
        ids=import_ids(program);rows=program['globals']['expressions']
        expressions=[{**row,'source_symbol_row':reserve(row)} for row in rows]
        uses={}
        for use in program['uses']:
            if use['kind'] not in (1,4):continue
            row=(expressions[use['row']]['source_symbol_row'] if use['kind']==1 else units_before[use['row']]['source_symbol_row'])
            value={**use,'row':row,'symbol':ids[use['symbol']]}
            uses.setdefault((use['kind'],row),[]).append(value)
        for unit in units_before:uses.setdefault((4,unit['source_symbol_row']),[])
        for row in expressions:uses.setdefault((1,row['source_symbol_row']),[])
        return expressions,uses
    be,bu=remap(before);ae,au=remap(after)
    actual_expressions=[row for descriptor in expected.values()
                        for row in (site_expressions(current,descriptor))]
    if sorted(map(dc.canonical,actual_expressions)) != sorted(map(dc.canonical,be)):
        raise ValueError('owned region expression baseline differs')
    # Complete-empty reservations are negative dependencies, not absent evidence.
    for unit in units_before:
        key=f"field:00000000:{unit['source_offset']:08x}"
        descriptor=(source_site(current,0,unit['source_offset'])) if inputs is None else inputs.sites.get(key)
        if descriptor is not None:
            for row_id in descriptor.get('source_symbol_rows',{}).values():
                bu.setdefault((1,row_id),[]);au.setdefault((1,row_id),[])
    for key in bu.keys()|au.keys():
        actual=symbols.owned_uses(current,*key) if inputs is None else inputs.use_rows(*key)
        if actual!=bu.get(key,[]):raise ValueError('owned region reference baseline differs')
        count_delta+=len(au.get(key,[]))-len(actual)
    for unit,canonical in zip(units_before,before['instructions'],strict=True):
        saved=symbols.source_unit_at(current,unit['source_offset'])[3][1] if inputs is None else inputs.by_offset[unit['source_offset']]
        if saved['instruction_definition']!=canonical:raise ValueError('owned canonical region baseline differs')
    uses={};removed=[]
    for kind,row_id in bu.keys()|au.keys():
        key=f'u:{kind:08x}:{row_id:08x}';values=au.get((kind,row_id),[])
        if values:uses[key]={**cc._put(current.store.root,values),'count':len(values)}
        elif (key in current.manifest['groups'][symbols.GROUP]['chunks'] if inputs is None else inputs.use_descriptors.get((kind,row_id)) is not None):removed.append(key)
    return {'instructions':after['instructions'],'baseline_expressions':be,'candidate_expressions':ae,
            'uses':uses,'removed_uses':removed,'use_delta':count_delta,'expression_dependencies':expected,
            'native_capture_work':[p['work'] for p in programs]}



def field_generation_handoff(current,regions):
    """Join affected producer views, never recapture/re-render or hydrate an owner.

    Native arrays remain owned by each synchronous region result. This only
    remaps selected symbol/use coordinates across disjoint results. Source and
    cold policy inputs stay separately authenticated; no new durable format.
    """
    require_current()
    if not regions:raise ValueError('empty accepted region handoff')
    pairs=[region.source_generations(current)[0] for region in regions]
    units={};inputs={};symbols_by_id={};symbol_descriptors={};uses={};use_descriptors={};sites={};expressions={};declaration_records={}
    for region in regions:
        source=region.source_inputs
        for row in region.selected:
            offset=row['source_offset']
            if offset in units:raise ValueError('overlapping field region ownership')
            units[offset]=row;inputs[offset]=source
        symbols_by_id.update(source.symbols);symbol_descriptors.update(source.symbol_descriptors)
        uses.update(source.uses);use_descriptors.update(source.use_descriptors)
        sites.update(source.sites);declaration_records.update(source.declaration_records)
        for row in source.expressions:expressions.setdefault(row.get('source_offset',0),[]).append(row)
    def joined(phase):
        result={'globals':{},'instructions':[],'symbols':[],'uses':[],
                'work':{'producer_generations':len(pairs),'native_handoff':True,
                    'regions':[pair[phase]['work'] for pair in pairs]}}
        tables={name:{} for name in ('declarations','labels')};symbol_ids={};shared_uses={}
        for pair in pairs:
            program=pair[phase];g=program['globals'];maps={}
            for name in ('declarations','labels'):
                rows=result['globals'].setdefault(name,[]);mapping={}
                for index,row in enumerate(g.get(name,[])):
                    identity=dc.canonical(row)
                    if identity not in tables[name]:tables[name][identity]=len(rows);rows.append(row)
                    mapping[index]=tables[name][identity]
                maps[name]=mapping
            for name,value in g.items():
                if name in ('declarations','labels','expressions'):continue
                if name in result['globals'] and result['globals'][name]!=value:
                    raise ValueError('region generation global contracts differ')
                result['globals'][name]=value
            ids={}
            for index,symbol in enumerate(program['symbols']):
                value=dict(symbol)
                if value['origin']==2:value['declaration_ordinal']=maps['declarations'][value['declaration_ordinal']]
                identity=tuple(value[k] for k in ('origin','section','offset','declaration_kind'))
                if identity in symbol_ids:
                    target=symbol_ids[identity]
                    if result['symbols'][target]!=value:raise ValueError('ambiguous region symbol contribution')
                else:target=len(result['symbols']);symbol_ids[identity]=target;result['symbols'].append(value)
                ids[index]=target
            ins_base=len(result['instructions']);exprs=result['globals'].setdefault('expressions',[]);expr_base=len(exprs)
            result['instructions'].extend(program['instructions']);exprs.extend(g.get('expressions',[]))
            local_shared={}
            for row in program['uses']:
                kind=row['kind'];position=row['row']
                if kind==1:position+=expr_base
                elif kind==2:position=maps['declarations'][position]
                elif kind==3:position=maps['labels'][position]
                elif kind==4:position+=ins_base
                else:raise ValueError('unknown region source use kind')
                mapped={**row,'row':position,'symbol':ids[row['symbol']]}
                if kind in (2,3):local_shared.setdefault((kind,position),[]).append(mapped)
                else:result['uses'].append(mapped)
            for identity,rows in local_shared.items():
                if identity in shared_uses:
                    if shared_uses[identity]!=rows:raise ValueError('shared declaration/label use contribution differs')
                else:shared_uses[identity]=rows;result['uses'].extend(rows)
        return result
    before,after=joined(0),joined(1)
    released=sum(region.source_inputs.discard_transfer_buffers() for region in regions)
    return {'before':before,'after':after,'units':list(units.values()),
        'declaration_records':declaration_records,'released_transfer_bytes':released,
        'inputs':inputs,'symbols':symbols_by_id,'symbol_descriptors':symbol_descriptors,
        'uses':uses,'use_descriptors':use_descriptors,'sites':sites,'expressions':expressions}
